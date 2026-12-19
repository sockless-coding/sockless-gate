using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Tests;

/// <summary>Answers like the API in Sockless Port (StackApi.cs there).</summary>
public sealed class FakePort : IAsyncDisposable
{
    public const string Token = "spt_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private readonly WebApplication _app;

    public string Url => _app.Urls.First();
    public ConcurrentQueue<string> Requests { get; } = [];
    public string? Refusal { get; set; }

    private FakePort()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        _app = builder.Build();
        _app.Urls.Add("http://127.0.0.1:0");
        _app.MapGet("/api/stack", (HttpRequest request) => Answer(request, """
            {"name":"sockless-gate","endpoint":"local","state":"running","deployed":"2026-12-01T10:00:00+00:00","problem":null,"canOperate":true,
             "services":[{"name":"traefik","image":"traefik:v3.7.23","running":1,"containers":1,"updateAvailable":false},{"name":"gate","image":"ghcr.io/example/gate:latest","running":0,"containers":1,"updateAvailable":true},{"name":"db","image":"postgres:18","running":1,"containers":1,"updateAvailable":null}],
             "lastJob":{"operation":"update","status":"failed","message":"The registry didn't answer.","started":"2026-12-19T10:00:00+00:00","finished":"2026-12-19T10:00:09+00:00"}}
            """, 200));
        _app.MapPost("/api/stack/{operation}", (HttpRequest request) =>
            Answer(request, """{"operation":"update","status":"running","message":null,"started":"2026-12-19T10:00:00+00:00","finished":null}""", 202));
    }

    private IResult Answer(HttpRequest request, string body, int status)
    {
        Requests.Enqueue($"{request.Method} {request.Path}");
        if (request.Headers.Authorization != $"Bearer {Token}")
            return Results.Json(new { message = "The token is missing or wrong." }, statusCode: 401);
        return Refusal is not null && request.Method == "POST" ? Results.Json(new { message = Refusal }, statusCode: 409) : Results.Text(body, "application/json", statusCode: status);
    }

    public static async Task<FakePort> StartAsync()
    {
        var fake = new FakePort();
        await fake._app.StartAsync();
        return fake;
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}

public sealed class PortTests(PostgresFixture postgres) : IAsyncLifetime
{
    private FakePort _port = null!;
    private GateApp _app = null!;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _port = await FakePort.StartAsync();
        _app = new(postgres.NewDatabase());
    }

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        await _port.DisposeAsync();
    }

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private Task<HttpResponseMessage> ConnectAsync(HttpClient admin, string? url = null, string token = FakePort.Token) =>
        admin.SubmitAsync("/services/port", new() { ["Input.Url"] = url ?? $"{_port.Url}/", ["Input.Token"] = token });

    [Fact]
    public async Task Containers_are_listed_updated_and_restarted_through_Port()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        Assert.Contains("/services/port", await admin.GetStringAsync("/services", Ct));
        var connected = await ConnectAsync(admin);
        Assert.True(connected.Headers.Location?.ToString() == "/services", await connected.TextAsync());

        var page = await (await admin.GetAsync("/services", Ct)).TextAsync();
        Assert.Contains("traefik:v3.7.23", page);
        Assert.Contains("Update available", page);
        Assert.Contains("The registry didn't answer.", page);

        Assert.Equal("/services", (await admin.SubmitAsync("/services", new() { ["operation"] = "update" }, "?handler=Containers")).Headers.Location?.ToString());
        Assert.Contains("POST /api/stack/update", _port.Requests);
        Assert.Equal(1, await QueryAsync(db => db.Audit.CountAsync(a => a.Action == "containers.update", Ct)));
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.SubmitAsync("/services", new() { ["operation"] = "down" }, "?handler=Containers")).StatusCode);

        _port.Refusal = "Something is already running on sockless-gate.";
        Assert.Contains("Something is already running", await (await admin.SubmitAsync("/services", new() { ["operation"] = "restart" }, "?handler=Containers")).TextAsync());
        Assert.Equal(0, await QueryAsync(db => db.Audit.CountAsync(a => a.Action == "containers.restart", Ct)));
    }

    [Fact]
    public async Task The_token_is_encrypted_never_shown_and_never_sent_to_another_address()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await ConnectAsync(admin);
        Assert.DoesNotContain(FakePort.Token, await QueryAsync(db => db.PortConnections.Select(c => c.ProtectedToken).SingleAsync(Ct)));
        foreach (var url in (string[])["/services/port", "/services", "/audit"])
            Assert.DoesNotContain(FakePort.Token, await admin.GetStringAsync(url, Ct));

        // The same address keeps the saved token. Another one needs it again.
        Assert.Equal("/services", (await ConnectAsync(admin, token: "")).Headers.Location?.ToString());
        await using var other = await FakePort.StartAsync();
        Assert.Contains("Enter the token again", await (await ConnectAsync(admin, other.Url, "")).TextAsync());
        Assert.Empty(other.Requests);

        await admin.SubmitAsync("/services/port", [], "?handler=Delete");
        Assert.Equal(0, await QueryAsync(db => db.PortConnections.CountAsync(Ct)));
    }

    [Fact]
    public async Task Mistakes_and_outages_are_explained()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        Assert.Contains("doesn't accept the token", await (await ConnectAsync(admin, token: "wrong")).TextAsync());
        Assert.Contains("can't be reached", await (await ConnectAsync(admin, "http://127.0.0.1:9")).TextAsync());
        Assert.Contains("Enter the address as", await (await ConnectAsync(admin, "ftp://port.example.com")).TextAsync());
        Assert.Equal(0, await QueryAsync(db => db.PortConnections.CountAsync(Ct)));

        await ConnectAsync(admin);
        await _port.DisposeAsync();
        var page = await admin.GetAsync("/services", Ct);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("can't be reached", await page.TextAsync());
    }

    [Fact]
    public async Task Only_admins_reach_the_connection()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        Assert.Equal("/access-denied", (await @operator.GetAsync("/services/port", Ct)).Headers.Location?.AbsolutePath);
        Assert.Equal("/access-denied", (await @operator.PostAsync("/services?handler=Containers", null, Ct)).Headers.Location?.AbsolutePath);
    }
}
