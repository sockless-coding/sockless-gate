using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Tests;

/// <summary>The list of hosts for other programs, and the tokens it takes.</summary>
public sealed partial class ProgramTests(PostgresFixture postgres) : IAsyncDisposable
{
    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private async Task<HttpResponseMessage> AskAsync(string? token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/hosts");
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await _app.Browser().SendAsync(request, Ct);
    }

    private static async Task<string> TokenAsync(HttpClient admin) =>
        Secret().Match(await (await admin.SubmitAsync("/users/programs", new() { ["name"] = "Sockless Nexus" })).TextAsync()).Value;

    [Fact]
    public async Task A_program_reads_every_host_and_where_it_leads()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var wiki = await admin.AddHostAsync("wiki.example.com");
        await admin.SubmitAsync($"{wiki}/routes/new", new() { ["Input.PathPrefix"] = "/admin", ["Input.BackendUrl"] = "http://192.0.2.41", ["Input.AccessPolicyId"] = AccessPolicy.LanOnlyId.ToString() });
        await admin.SubmitAsync("/hosts/new", BrowserExtensions.RedirectFields("old.example.com", "https://wiki.example.com/start"));
        await QueryAsync(db => db.Hosts.Where(h => h.RedirectTo != null).ExecuteUpdateAsync(h => h.SetProperty(x => x.RedirectTo, "https://wiki.example.com/start?key=made-up"), Ct));
        var token = await TokenAsync(admin);

        var answer = await AskAsync(token);
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Contains("no-store", answer.Headers.CacheControl?.ToString());
        var text = await answer.TextAsync();
        Assert.DoesNotContain("made-up", text);
        var hosts = JsonDocument.Parse(text).RootElement.GetProperty("hosts").EnumerateArray().ToDictionary(h => h.GetProperty("hostnames")[0].GetString()!);
        Assert.Equal(["old.example.com", "wiki.example.com"], hosts.Keys.Order(StringComparer.Ordinal));

        var host = hosts["wiki.example.com"];
        Assert.Equal(("http://192.0.2.40:8080", "Public", "Standard", true), (host.GetProperty("backend").GetString(), host.GetProperty("access").GetProperty("kind").GetString(), host.GetProperty("firewall").GetString(), host.GetProperty("enabled").GetBoolean()));
        var route = Assert.Single(host.GetProperty("routes").EnumerateArray());
        Assert.Equal(("/admin", "http://192.0.2.41", "LanOnly"), (route.GetProperty("path").GetString(), route.GetProperty("backend").GetString(), route.GetProperty("access").GetProperty("kind").GetString()));
        Assert.Equal((JsonValueKind.Null, "https://wiki.example.com/start"), (hosts["old.example.com"].GetProperty("backend").ValueKind, hosts["old.example.com"].GetProperty("redirectsTo").GetString()));
        Assert.NotNull((await QueryAsync(db => db.ApiTokens.SingleAsync(Ct))).LastUsedAt);
    }

    [Fact]
    public async Task Only_a_valid_token_opens_it_and_only_until_it_is_removed()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await admin.AddHostAsync("wiki.example.com");
        var token = await TokenAsync(admin);
        foreach (var wrong in (string?[])[null, "sgt_", $"sgt_{new string('0', 64)}", GateApp.ConfigKey])
        {
            var refused = await AskAsync(wrong);
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
            Assert.DoesNotContain("wiki", await refused.TextAsync());
        }

        // Shown once, and stored only as a hash.
        Assert.DoesNotContain(token, await admin.GetStringAsync("/users/programs", Ct));
        var stored = await QueryAsync(db => db.ApiTokens.SingleAsync(Ct));
        Assert.DoesNotContain(token, stored.Hash);
        // It opens nothing else.
        using var request = new HttpRequestMessage(HttpMethod.Get, "/hosts") { Headers = { Authorization = new("Bearer", token) } };
        Assert.Equal("/sign-in", (await _app.Browser().SendAsync(request, Ct)).Headers.Location?.AbsolutePath);

        await admin.SubmitAsync("/users/programs", new() { ["id"] = stored.Id.ToString() }, "?handler=Delete");
        Assert.Equal(HttpStatusCode.Unauthorized, (await AskAsync(token)).StatusCode);
        Assert.Equal(["program.added", "program.removed"], await QueryAsync(db => db.Audit.Where(a => a.Action.StartsWith("program.")).OrderBy(a => a.At).Select(a => a.Action).ToListAsync(Ct)));
    }

    /// <summary>An empty list would say that every site is gone.</summary>
    [Fact]
    public async Task A_new_database_is_an_error_and_not_an_empty_list()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await AskAsync(await TokenAsync(admin))).StatusCode);
    }

    [GeneratedRegex("sgt_[0-9a-f]{64}")]
    private static partial Regex Secret();
}
