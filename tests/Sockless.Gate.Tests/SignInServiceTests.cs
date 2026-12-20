using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Tests;

public sealed class SignInServiceTests(PostgresFixture postgres) : IAsyncDisposable
{
    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private static Dictionary<string, string> Fields(string address = "http://192.0.2.40:9091/api/authz/forward-auth", string headers = "Remote-User\nRemote-Groups") =>
        new() { ["Input.Name"] = "Authelia", ["Input.Address"] = address, ["Input.ResponseHeaders"] = headers };

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    [Fact]
    public async Task A_host_can_ask_visitors_to_sign_in_except_on_some_paths()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var saved = await admin.SubmitAsync("/sign-in-services/new", Fields());
        Assert.True(saved.StatusCode == HttpStatusCode.Redirect, await saved.TextAsync());
        var id = await QueryAsync(db => db.SignInServices.Select(s => s.Id).SingleAsync(Ct));

        var @operator = await _app.SignedInAsync(Role.Operator);
        var fields = new Dictionary<string, string>(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.SignInServiceId"] = id.ToString() };
        var host = (await @operator.SubmitAsync("/hosts/new", fields)).Headers.Location!.ToString();
        await @operator.SubmitAsync($"{host}/routes/new", new() { ["Input.PathPrefix"] = "/api", ["Input.BackendUrl"] = "http://192.0.2.41", ["Input.SkipSignIn"] = "true" });

        var http = JsonDocument.Parse(await (await _app.GetConfigAsync()).Content.ReadAsStringAsync(Ct)).RootElement.GetProperty("http");
        string[] Chain(bool api) => [.. http.GetProperty("routers").EnumerateObject().Single(r => r.Value.GetProperty("rule").GetString()!.Contains("/api") == api)
            .Value.GetProperty("middlewares").EnumerateArray().Select(m => m.GetString()!)];
        Assert.Equal(["geo-enrich@file", "waf@file", "secure-headers@file", $"sign-in-{id:N}-clean", $"sign-in-{id:N}"], Chain(api: false));
        Assert.Equal(["geo-enrich@file", "waf@file", "secure-headers@file", $"sign-in-{id:N}-clean"], Chain(api: true));
        Assert.Equal("""{"address":"http://192.0.2.40:9091/api/authz/forward-auth","authResponseHeaders":["Remote-User","Remote-Groups"]}""",
            http.GetProperty("middlewares").GetProperty($"sign-in-{id:N}").GetProperty("forwardAuth").ToString());
        Assert.Contains("Authelia", await @operator.GetStringAsync(host, Ct));
        Assert.Contains("No sign-in", await @operator.GetStringAsync(host, Ct));

        Assert.Contains("still protects wiki", await (await admin.SubmitAsync($"/sign-in-services/{id}", [], "?handler=Delete")).TextAsync());
        fields["Input.SignInServiceId"] = Guid.NewGuid().ToString();
        Assert.Contains("no longer exists", await (await @operator.SubmitAsync($"{host}/edit", fields)).TextAsync());
        fields["Input.SignInServiceId"] = "";
        Assert.Equal(HttpStatusCode.Redirect, (await @operator.SubmitAsync($"{host}/edit", fields)).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync($"/sign-in-services/{id}", [], "?handler=Delete")).StatusCode);
        Assert.Empty(await QueryAsync(db => db.SignInServices.ToListAsync(Ct)));
    }

    [Theory]
    [InlineData("http://gate:8080/x", "Remote-User", "part of the proxy itself")]
    [InlineData("http://127.0.0.1/x", "Remote-User", "part of the proxy itself")]
    [InlineData("ftp://192.0.2.40", "Remote-User", "Enter the address as")]
    [InlineData("http://192.0.2.40/x", "X-Forwarded-For", "can't be used")]
    [InlineData("http://192.0.2.40/x", "X-Gate-Rules-Off", "can't be used")]
    [InlineData("http://192.0.2.40/x", "Remote_User", "can't be used")]
    [InlineData("http://192.0.2.40/x", "a b c d e f g h i j k", "at most 10")]
    public async Task Mistakes_are_explained(string address, string headers, string problem)
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        Assert.Contains(problem, await (await admin.SubmitAsync("/sign-in-services/new", Fields(address, headers))).TextAsync());
        Assert.Empty(await QueryAsync(db => db.SignInServices.ToListAsync(Ct)));
    }

    [Fact]
    public void Every_spelling_a_backend_could_mistake_for_the_header_is_removed() =>
        Assert.Equal(["Remote-User", "Remote_User", "Remote.User"], new SignInService { Name = "a", Address = "b", ResponseHeaders = ["Remote-User"] }.SpoofableHeaders());

    [Fact]
    public async Task Only_admins_manage_services()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        foreach (var url in (string[])["/sign-in-services", "/sign-in-services/new"])
            Assert.Equal("/access-denied", (await @operator.GetAsync(url, Ct)).Headers.Location?.AbsolutePath);
        Assert.Equal("/access-denied", (await @operator.PostAsync("/sign-in-services/new", null, Ct)).Headers.Location?.AbsolutePath);
        Assert.DoesNotContain("/sign-in-services", await @operator.GetStringAsync("/policies", Ct));
        Assert.Equal("/sign-in", (await _app.Browser().GetAsync("/sign-in-services", Ct)).Headers.Location?.AbsolutePath);
    }
}
