using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Statistics;

namespace Sockless.Gate.Tests;

public sealed class StrictTrialTests(PostgresFixture postgres) : IAsyncLifetime
{
    private FakeCrowdSec _crowdSec = null!;
    private GateApp _app = null!;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _crowdSec = await FakeCrowdSec.StartAsync();
        _app = new(postgres.NewDatabase(), new()
        {
            ["Gate:CrowdSecApiUrl"] = _crowdSec.Url, ["Gate:CrowdSecMetricsUrl"] = $"{_crowdSec.Url}/metrics", ["Gate:CrowdSecPassword"] = FakeCrowdSec.Password,
        });
    }

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        await _crowdSec.DisposeAsync();
    }

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private Task<Dictionary<(string Path, string Rule), long>> MatchesAsync() =>
        QueryAsync(db => db.TrialMatches.ToDictionaryAsync(t => ValueTuple.Create(t.Path, t.Rule), t => t.Requests, Ct));

    private Task CollectAsync(DateTimeOffset now) => _app.Services.GetRequiredService<CollectStrictTrial>().CollectAsync(now, Ct);

    private static async Task<string> AddTryingHostAsync(HttpClient browser, string level = "StandardTryStrict")
    {
        var response = await browser.SubmitAsync("/hosts/new", new(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.FirewallLevel"] = level });
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, await response.TextAsync());
        return response.Headers.Location!.ToString();
    }

    [Fact]
    public async Task Reports_are_added_up_once_without_personal_data()
    {
        await AddTryingHostAsync(await _app.SignedInAsync(Role.Operator));
        var now = DateTimeOffset.UtcNow;
        string Tried(int id, string uri, string host = "wiki.example.com") => FakeCrowdSec.Tried(id, now, "198.51.100.7", uri, host);

        _crowdSec.Alerts = $"[{Tried(12, "/save?token=s3cret")},{Tried(11, "/share/Xk29fLq81mZp")},{Tried(10, "/save", "other.example.com")},{FakeCrowdSec.Owasp(now, "198.51.100.7")}]";
        await CollectAsync(now);
        await CollectAsync(now); // the same alerts again
        Assert.Equal(new() { [("/save", "")] = 1, [("/save", "941100")] = 1, [("/save", "941110")] = 1, [("/share/…", "")] = 1, [("/share/…", "941100")] = 1, [("/share/…", "941110")] = 1 }, await MatchesAsync());

        _crowdSec.Alerts = $"[{Tried(13, "/save")},{Tried(12, "/save")}]";
        await CollectAsync(now);
        Assert.Equal(2, (await MatchesAsync())[("/save", "")]);

        // CrowdSec was installed again, so its numbers start again.
        now = now.AddSeconds(5);
        _crowdSec.Alerts = $"[{Tried(1, "/save")}]";
        await CollectAsync(now);
        Assert.Equal(3, (await MatchesAsync())[("/save", "")]);
    }

    [Fact]
    public async Task Made_up_paths_are_counted_together()
    {
        await AddTryingHostAsync(await _app.SignedInAsync(Role.Operator));
        var now = DateTimeOffset.UtcNow;
        _crowdSec.Alerts = $"[{string.Join(',', Enumerable.Range(1, CollectStrictTrial.MaxPathsPerDay + 5).Select(i => FakeCrowdSec.Tried(i, now, "198.51.100.7", $"/p{i}")))}]";
        await CollectAsync(now);
        var matches = await MatchesAsync();
        Assert.Equal(5, matches[(TrialMatch.OtherPaths, "")]);
        Assert.Equal(CollectStrictTrial.MaxPathsPerDay + 1, matches.Keys.Select(k => k.Path).Distinct().Count());
    }

    [Fact]
    public async Task Hosts_that_try_nothing_cost_nothing()
    {
        await (await _app.SignedInAsync(Role.Operator)).AddHostAsync("wiki.example.com");
        _crowdSec.Alerts = $"[{FakeCrowdSec.Tried(1, DateTimeOffset.UtcNow, "198.51.100.7", "/save")}]";
        await CollectAsync(DateTimeOffset.UtcNow);
        Assert.Empty(await MatchesAsync());
    }

    [Fact]
    public async Task A_report_never_explains_a_blocked_request()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await AddTryingHostAsync(@operator);
        var router = await QueryAsync(async db => (await db.Hosts.SingleAsync(Ct)).RouterName);
        var now = DateTimeOffset.UtcNow;
        _crowdSec.Alerts = $"[{FakeCrowdSec.Tried(1, now, "198.51.100.7", "/save")}]";
        await File.AppendAllLinesAsync(_app.AccessLogPath, [Log.Line(router, now, 403, null, "/save", method: "POST", headers: ("downstream_X-Gate-Remediation", "ban"))], Ct);
        while (await _app.Services.GetRequiredService<CollectStatistics>().CollectAsync(now, Ct)) { }
        await _app.Services.GetRequiredService<MatchFirewallRules>().MatchAsync(now, Ct);
        Assert.Null(await QueryAsync(db => db.BlockedRequests.Select(b => b.Rule).SingleAsync(Ct)));
    }

    [Fact]
    public async Task An_admin_makes_an_exception_from_a_report_and_switches()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var host = await AddTryingHostAsync(admin, "StandardTryStrictNextcloud");
        Assert.Contains($"{host}/strict-trial", await admin.GetStringAsync(host, Ct));
        _crowdSec.Alerts = $"[{FakeCrowdSec.Tried(1, DateTimeOffset.UtcNow, "198.51.100.7", "/save")},{FakeCrowdSec.Tried(2, DateTimeOffset.UtcNow, "198.51.100.7", "/share/Xk29fLq81mZp")}]";
        await CollectAsync(DateTimeOffset.UtcNow);

        var page = WebUtility.HtmlDecode(await admin.GetStringAsync($"{host}/strict-trial", Ct));
        Assert.Contains("Script Tag Vector", page);
        Assert.Contains("too busy to try Strict on 3 of 40 requests", page); // of the Nextcloud listener only
        Assert.DoesNotContain("198.51.100.7", page);
        Assert.Contains("value=\"/share\"", await admin.GetStringAsync($"{host}/exceptions?trial=%2Fshare%2F%E2%80%A6", Ct));

        var link = $"{host}/exceptions?trial=%2Fsave";
        var form = await admin.GetStringAsync(link, Ct);
        Assert.Contains("value=\"941100, 941110\"", form);
        Assert.Contains("value=\"/save\"", form);
        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync(link, new() { ["Input.Rules"] = "941100, 941110", ["Input.PathPrefix"] = "/save" })).StatusCode);
        Assert.Contains("Script Tag Vector", await admin.GetStringAsync($"{host}/exceptions", Ct)); // the description is kept
        page = await admin.GetStringAsync($"{host}/strict-trial", Ct);
        Assert.DoesNotContain(">/save<", page);
        Assert.Contains("/share/", page);
        Assert.Contains("waf-try-strict-nextcloud-with-exceptions@file", await (await _app.GetConfigAsync()).Content.ReadAsStringAsync(Ct));

        Assert.Equal(host, (await admin.SubmitAsync($"{host}/strict-trial", [])).Headers.Location?.ToString());
        Assert.Equal(FirewallLevel.StrictNextcloud, await QueryAsync(db => db.Hosts.Select(h => h.FirewallLevel).SingleAsync(Ct)));
        Assert.Contains("isn't trying Strict now", WebUtility.HtmlDecode(await admin.GetStringAsync($"{host}/strict-trial", Ct)));
    }

    [Fact]
    public async Task Viewers_see_nothing_of_it_and_operators_cannot_make_exceptions()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var viewer = await _app.SignedInAsync(Role.Viewer);
        var host = await AddTryingHostAsync(@operator);
        _crowdSec.Alerts = $"[{FakeCrowdSec.Tried(1, DateTimeOffset.UtcNow, "198.51.100.7", "/save")}]";
        await CollectAsync(DateTimeOffset.UtcNow);

        Assert.DoesNotContain("strict-trial", await viewer.GetStringAsync(host, Ct));
        Assert.Equal("/access-denied", (await viewer.GetAsync($"{host}/strict-trial", Ct)).Headers.Location?.AbsolutePath);
        Assert.Equal("/access-denied", (await viewer.PostAsync($"{host}/strict-trial", null, Ct)).Headers.Location?.AbsolutePath);
        var page = await @operator.GetStringAsync($"{host}/strict-trial", Ct);
        Assert.Contains("/save", page);
        Assert.DoesNotContain("/exceptions", page);
    }

    [Fact]
    public async Task An_outage_of_crowdsec_is_explained()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var host = await AddTryingHostAsync(@operator);
        await _crowdSec.DisposeAsync();
        await CollectAsync(DateTimeOffset.UtcNow);
        Assert.Contains("may be incomplete", await @operator.GetStringAsync($"{host}/strict-trial", Ct));
    }
}
