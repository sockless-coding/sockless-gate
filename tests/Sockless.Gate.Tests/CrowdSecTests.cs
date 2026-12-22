using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Statistics;
using Sockless.Gate.Integrations.CrowdSec;

namespace Sockless.Gate.Tests;

/// <summary>Answers like CrowdSec 1.8.3 does, with alerts in the form it really returns.</summary>
public sealed class FakeCrowdSec : IAsyncDisposable
{
    public const string Password = "crowdsec-password";

    private readonly WebApplication _app;
    private int _token;

    public string Url => _app.Urls.First();
    public string Alerts { get; set; } = "null";
    public string Added { get; private set; } = "";
    public ConcurrentQueue<string> Requests { get; } = [];

    /// <summary>Makes the current token invalid, as after a reinstall of CrowdSec.</summary>
    public void RevokeTokens() => Interlocked.Increment(ref _token);

    private FakeCrowdSec()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        _app = builder.Build();
        _app.Urls.Add("http://127.0.0.1:0");
        _app.MapPost("/v1/watchers/login", (LoginRequest login, HttpRequest request) =>
        {
            Requests.Enqueue("login");
            return login is { machine_id: "gate", password: Password } && request.Headers.UserAgent.ToString().Split('/').Length == 2
                ? Results.Json(new { code = 200, expire = DateTimeOffset.UtcNow.AddHours(1), token = $"token-{_token}" }) : Results.Json(new { code = 401 }, statusCode: 401);
        });
        _app.MapGet("/v1/alerts", (HttpRequest request) => Answer(request, Alerts));
        _app.MapPost("/v1/alerts", async (HttpRequest request) =>
        {
            Added = await new StreamReader(request.Body).ReadToEndAsync();
            return Answer(request, """["5"]""");
        });
        _app.MapGet("/metrics", () => """
            # TYPE cs_appsec_reqs_total counter
            cs_appsec_reqs_total{appsec_engine="try-strict",source="10.0.0.2"} 7
            cs_appsec_reqs_total{appsec_engine="try-strict-nextcloud",source="10.0.0.2"} 30
            cs_appsec_reqs_total{appsec_engine="try-strict-nextcloud",source="10.0.0.3"} 10
            cs_appsec_outofband_dropped_total{appsec_engine="try-strict-nextcloud",source="10.0.0.2"} 3
            """);
        _app.MapDelete("/v1/decisions", (HttpRequest request) => Answer(request, """{"nbDeleted":"1"}"""));
    }

    private IResult Answer(HttpRequest request, string body)
    {
        if (request.Headers.Authorization != $"Bearer token-{_token}")
            return Results.Json(new { code = 401 }, statusCode: 401);
        Requests.Enqueue($"{request.Method} {request.Path}{request.QueryString}");
        return Results.Text(body, "application/json");
    }

    public static async Task<FakeCrowdSec> StartAsync()
    {
        var fake = new FakeCrowdSec();
        await fake._app.StartAsync();
        return fake;
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private sealed record LoginRequest(string machine_id, string password);

    public static string Owasp(DateTimeOffset at, string ip) => $$"""
        {"kind":"waf","created_at":"{{at:O}}","start_at":"{{at.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}}","scenario":"anomaly score block: xss: 20, anomaly: 20, ","decisions":null,
         "source":{"ip":"{{ip}}","scope":"Ip","value":"{{ip}}"},"meta":[{"key":"method","value":"[\"POST\"]"}],"events":[
          {"meta":[{"key":"rule_name","value":"native_rule:901340"},{"key":"message","value":"Enabling body inspection"},{"key":"uri","value":"/save?token=s3cret"},{"key":"matched_zones","value":"REQBODY_PROCESSOR"},{"key":"data"},{"key":"target_fqdn","value":"wiki.example.com:8443"}]},
          {"meta":[{"key":"rule_name","value":"native_rule:941110"},{"key":"message","value":"XSS Filter - Category 1: Script Tag Vector"},{"key":"uri","value":"/save?token=s3cret"},{"key":"matched_zones","value":"ARGS.text"},{"key":"data","value":"Matched Data: <script> my secret note"},{"key":"target_fqdn","value":"wiki.example.com:8443"}]},
          {"meta":[{"key":"rule_name","value":"native_rule:949110"},{"key":"message","value":"Inbound Anomaly Score Exceeded"},{"key":"uri","value":"/save?token=s3cret"},{"key":"matched_zones","value":"TX.blocking_inbound_anomaly_score"},{"key":"target_fqdn","value":"wiki.example.com:8443"}]}]}
        """;

    /// <summary>A request Standard let through and Strict would have refused.</summary>
    public static string Tried(int id, DateTimeOffset at, string ip, string uri, string host = "wiki.example.com") => $$"""
        {"id":{{id}},"kind":"waf","created_at":"{{at:O}}","start_at":"{{at.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}}","scenario":"anomaly score out-of-band: xss: 20, anomaly: 20, ",
         "message":"WAF out-of-band match: anomaly score out-of-band: xss: 20, anomaly: 20,  from {{ip}} (10.0.0.2)","decisions":null,
         "source":{"ip":"{{ip}}","scope":"Ip","value":"{{ip}}"},"meta":[{"key":"method","value":"[\"POST\"]"}],"events":[
          {"meta":[{"key":"rule_name","value":"native_rule:901340"},{"key":"message","value":"Enabling body inspection"},{"key":"uri","value":"{{uri}}"},{"key":"matched_zones","value":"REQBODY_PROCESSOR"},{"key":"target_fqdn","value":"{{host}}"}]},
          {"meta":[{"key":"rule_name","value":"native_rule:941100"},{"key":"message","value":"XSS Attack Detected via libinjection"},{"key":"uri","value":"{{uri}}"},{"key":"matched_zones","value":"ARGS.text"},{"key":"target_fqdn","value":"{{host}}"}]},
          {"meta":[{"key":"rule_name","value":"native_rule:941110"},{"key":"message","value":"XSS Filter - Category 1: Script Tag Vector"},{"key":"uri","value":"{{uri}}"},{"key":"matched_zones","value":"ARGS.text"},{"key":"data","value":"Matched Data: <script> my secret note"},{"key":"target_fqdn","value":"{{host}}"}]},
          {"meta":[{"key":"rule_name","value":"native_rule:949110"},{"key":"message","value":"Inbound Anomaly Score Exceeded"},{"key":"uri","value":"{{uri}}"},{"key":"matched_zones","value":"TX.blocking_inbound_anomaly_score"},{"key":"target_fqdn","value":"{{host}}"}]}]}
        """;

    public static string Ban(string scope, string value, string scenario, string duration, string country = "SE", string origin = "crowdsec") => $$"""
        {"kind":"crowdsec","created_at":"2026-12-18T19:56:08Z","start_at":"2026-12-18T19:56:07Z","scenario":"{{scenario}}","events":null,"meta":null,"source":{"ip":"{{value}}","scope":"{{scope}}","value":"{{value}}","cn":"{{country}}"},
         "decisions":[{"duration":"{{duration}}","id":4,"origin":"{{origin}}","scenario":"{{scenario}}","scope":"{{scope}}","simulated":false,"type":"ban","value":"{{value}}"}]}
        """;
}

public sealed class CrowdSecTests(PostgresFixture postgres) : IAsyncLifetime
{
    private FakeCrowdSec _crowdSec = null!;
    private GateApp _app = null!;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _crowdSec = await FakeCrowdSec.StartAsync();
        _app = new(postgres.NewDatabase(), new() { ["Gate:CrowdSecApiUrl"] = _crowdSec.Url, ["Gate:CrowdSecPassword"] = FakeCrowdSec.Password });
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

    [Fact]
    public async Task Lists_bans_and_lifts_one()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        Assert.Contains("Nobody is banned", await @operator.GetStringAsync("/bans", Ct));

        _crowdSec.Alerts = $"[{FakeCrowdSec.Ban("Ip", "198.51.100.7", "crowdsecurity/appsec-vpatch", "3h59m56s")},{FakeCrowdSec.Ban("Ip", "198.51.100.7", "manual", "1h0m0s")},"
            + $"{FakeCrowdSec.Ban("Range", "203.0.113.0/24", "manual", "72h0m0s", "")},{FakeCrowdSec.Ban("Ip", "192.0.2.9", "ended", "-5m0s")}]";
        _crowdSec.RevokeTokens();
        var page = WebUtility.HtmlDecode(await @operator.GetStringAsync("/bans", Ct));
        Assert.Contains("Tried several known exploits", page);
        Assert.Contains("Sweden", page);
        Assert.Contains("3 hours", page);
        Assert.Contains("203.0.113.0/24", page);
        Assert.DoesNotContain("192.0.2.9", page);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(page, "Lift the ban of 198.51.100.7"));

        var lifted = await @operator.SubmitAsync("/bans", new() { ["scope"] = "Range", ["value"] = "203.0.113.0/24" }, "?handler=Lift");
        Assert.Equal("/bans", lifted.Headers.Location?.ToString());
        Assert.Contains("DELETE /v1/decisions?scopes=Range&value=203.0.113.0%2F24", _crowdSec.Requests);
        Assert.Equal("203.0.113.x", await QueryAsync(db => db.Audit.Where(a => a.Action == "ban.lifted").Select(a => a.Target).SingleAsync(Ct)));
    }

    [Theory]
    [InlineData("Ip", "")]
    [InlineData("Ip", "everyone")]
    [InlineData("", "198.51.100.7")]
    [InlineData("Country", "SE")]
    [InlineData("Range", "203.0.113.0")]
    public async Task Never_lifts_anything_but_one_address_or_range(string scope, string value)
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        _crowdSec.Alerts = $"[{FakeCrowdSec.Ban("Ip", "198.51.100.7", "manual", "1h0m0s")}]";
        var response = await @operator.SubmitAsync("/bans", new() { ["scope"] = scope, ["value"] = value }, "?handler=Lift");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.DoesNotContain(_crowdSec.Requests, r => r.StartsWith("DELETE"));
    }

    [Theory]
    [InlineData("198.51.100.7", "Ip", "198.51.100.7", "198.51.100.x")]
    [InlineData("203.0.113.9/24", "Range", "203.0.113.0/24", "203.0.113.x")]
    [InlineData("2001:DB8:1:2::/64", "Range", "2001:db8:1:2::/64", "2001:db8:1::x")]
    public async Task Bans_an_address_or_range(string typed, string scope, string value, string audited)
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var response = await @operator.SubmitAsync("/bans/new", new() { ["Input.Address"] = typed, ["Input.Hours"] = "168", ["Input.Reason"] = "Guesses passwords" });
        Assert.True(response.Headers.Location?.ToString() == "/bans", await response.TextAsync());

        var alert = System.Text.Json.JsonDocument.Parse(_crowdSec.Added).RootElement[0];
        var decision = alert.GetProperty("decisions")[0];
        Assert.Equal((scope, value, "168h", "ban"), (decision.GetProperty("scope").GetString(), decision.GetProperty("value").GetString(),
            decision.GetProperty("duration").GetString(), decision.GetProperty("type").GetString()));
        Assert.Equal("Guesses passwords", alert.GetProperty("scenario").GetString());
        Assert.Equal(audited, await QueryAsync(db => db.Audit.Where(a => a.Action == "ban.added").Select(a => a.Target).SingleAsync(Ct)));
    }

    [Theory]
    [InlineData("", "24", "Enter an address or range.")]
    [InlineData("everyone", "24", "not an IP address")]
    [InlineData("0.0.0.0/0", "24", "covers too many addresses")]
    [InlineData("192.168.1.20", "24", "would lock out your own devices")]
    [InlineData("198.51.100.7 198.51.100.8", "24", "one address or range at a time")]
    [InlineData("198.51.100.7", "999999", "Choose how long")]
    public async Task Refuses_bans_that_make_no_sense(string address, string hours, string message)
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        Assert.Contains(message, await (await @operator.SubmitAsync("/bans/new", new() { ["Input.Address"] = address, ["Input.Hours"] = hours })).TextAsync());
        Assert.Equal("", _crowdSec.Added);
    }

    [Fact]
    public async Task Viewers_cannot_see_or_lift_bans()
    {
        var viewer = await _app.SignedInAsync(Role.Viewer);
        Assert.Equal("/access-denied", (await viewer.GetAsync("/bans", Ct)).Headers.Location?.AbsolutePath);
        Assert.Equal("/access-denied", (await viewer.PostAsync("/bans?handler=Lift", null, Ct)).Headers.Location?.AbsolutePath);
        Assert.DoesNotContain("href=\"/bans\"", await viewer.GetStringAsync("/overview", Ct));
    }

    [Fact]
    public async Task An_outage_of_crowdsec_is_explained()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await _crowdSec.DisposeAsync();
        Assert.Contains("CrowdSec can't be reached", WebUtility.HtmlDecode(await @operator.GetStringAsync("/bans", Ct)));
    }

    [Fact]
    public async Task Blocked_requests_get_their_rule_without_content_or_query_string()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        var router = await QueryAsync(async db => (await db.Hosts.SingleAsync(Ct)).RouterName);
        var now = DateTimeOffset.UtcNow;
        _crowdSec.Alerts = $"[{FakeCrowdSec.Owasp(now, "198.51.100.7")}]";
        (string, string) refused = ("downstream_X-Gate-Remediation", "ban");
        await File.AppendAllLinesAsync(_app.AccessLogPath,
        [
            Log.Line(router, now, 403, null, "/save?token=s3cret", method: "POST", headers: refused),
            Log.Line(router, now, 403, null, "/other", method: "POST", headers: refused),
        ], Ct);
        while (await _app.Services.GetRequiredService<CollectStatistics>().CollectAsync(now, Ct)) { }
        await _app.Services.GetRequiredService<MatchFirewallRules>().MatchAsync(now, Ct);

        var rules = await QueryAsync(db => db.BlockedRequests.ToDictionaryAsync(b => b.Path, b => b.Rule, Ct));
        Assert.Equal("XSS Filter - Category 1: Script Tag Vector [941110] in ARGS.text", rules["/save"]);
        Assert.Null(rules["/other"]);

        var page = await @operator.GetStringAsync("/blocked", Ct);
        Assert.Contains("Script Tag Vector [941110]", page);
        Assert.DoesNotContain("s3cret", page);
        Assert.DoesNotContain("secret note", page);
    }

    [Fact]
    public void Each_record_explains_one_request_close_to_it_in_time()
    {
        var host = Guid.NewGuid();
        var at = DateTimeOffset.UtcNow;
        BlockedRequest Request(double seconds, string ip = "198.51.100.7", string path = "/a") =>
            new() { HostId = host, At = at.AddSeconds(seconds), ClientIp = ip, Method = "GET", Path = path, Outcome = Outcome.Firewall };
        FirewallMatch Match(double seconds, string rule, string hostname = "wiki.example.com") => new(at.AddSeconds(seconds), "198.51.100.7", hostname, "GET", "/a", rule);

        BlockedRequest[] requests = [Request(0), Request(5), Request(6), Request(5, ip: "198.51.100.8"), Request(5, path: "/b"), Request(600)];
        MatchFirewallRules.Assign(requests, [Match(-0.5, "first"), Match(5, "second"), Match(6, "elsewhere", "shop.example.com")], new Dictionary<Guid, List<string>> { [host] = ["wiki.example.com"] });

        Assert.Equal(["first", "second", null, null, null, null], requests.Select(r => r.Rule));
    }

    [Theory]
    [InlineData("3h59m56s", 14396)]
    [InlineData("1m0.5s", 60.5)]
    [InlineData("250ms", 0.25)]
    [InlineData("-5m0s", 0)]
    [InlineData(null, 0)]
    public void Reads_go_durations(string? text, double seconds) => Assert.Equal(TimeSpan.FromSeconds(seconds), CrowdSecApi.ParseDuration(text));
}
