using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.AddressLookup;

namespace Sockless.Gate.Tests;

public sealed class AddressLookupTests(PostgresFixture postgres) : IAsyncLifetime
{
    private const string Url = "/blocked/address?address=";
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

    private static async Task<string> PageAsync(HttpClient browser, string address) =>
        WebUtility.HtmlDecode(await browser.GetStringAsync(Url + Uri.EscapeDataString(address), Ct));

    private async Task StoreAsync(Func<GateDbContext, Task> change)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        await change(db);
        await db.SaveChangesAsync(Ct);
    }

    private static BlockedRequest Refused(Guid host, string ip, Outcome outcome, string path = "/", string? rule = null, string country = "US") =>
        new() { HostId = host, At = DateTimeOffset.UtcNow, Outcome = outcome, ClientIp = ip, Country = country, Method = "GET", Path = path, Rule = rule };

    [Fact]
    public async Task Shows_every_ban_that_covers_the_address_and_no_other()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        Assert.Contains("198.51.100.7 is not banned", await PageAsync(@operator, " 198.51.100.7 "));

        // CrowdSec answers with whole lists, and with bans that were just lifted.
        _crowdSec.Alerts = $"[{FakeCrowdSec.Ban("Ip", "198.51.100.7", "crowdsecurity/http-probing", "90h0m0s", "", "CAPI")},{FakeCrowdSec.Ban("Ip", "198.51.100.8", "someone-else", "90h0m0s", "", "CAPI")},"
            + $"{FakeCrowdSec.Ban("Range", "198.51.100.0/24", "noisy network", "3h0m0s", "")},{FakeCrowdSec.Ban("Ip", "198.51.100.7", "just lifted", "-1m0s")}]";
        var page = await PageAsync(@operator, "198.51.100.7");
        Assert.Contains("198.51.100.7 is banned", page);
        Assert.Contains("Scanned for pages that don't exist", page);
        Assert.Contains("From a blocklist", page);
        Assert.Contains("noisy network", page);
        Assert.DoesNotContain("someone-else", page);
        Assert.DoesNotContain("just lifted", page);
        Assert.Contains("GET /v1/alerts?has_active_decision=true&include_capi=true&limit=50&ip=198.51.100.7", _crowdSec.Requests);

        // The button works from here.
        var form = page[page.IndexOf("<form method=\"post\" action=\"/bans?handler=Lift\"", StringComparison.Ordinal)..];
        var token = System.Text.RegularExpressions.Regex.Match(form, "__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var lifted = await @operator.PostAsync("/bans?handler=Lift",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["scope"] = "Ip", ["value"] = "198.51.100.7", ["__RequestVerificationToken"] = token }), Ct);
        Assert.Equal("/bans", lifted.Headers.Location?.ToString());
        Assert.Contains("DELETE /v1/decisions?scopes=Ip&value=198.51.100.7", _crowdSec.Requests);
    }

    [Fact]
    public async Task Groups_what_was_refused_and_leads_to_a_solution()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var @operator = await _app.SignedInAsync(Role.Operator);
        var host = await admin.AddHostAsync("wiki.example.com");
        var id = Guid.Parse(host.Split('/')[^1]);
        await StoreAsync(db =>
        {
            db.BlockedRequests.AddRange(
                Refused(id, "198.51.100.7", Outcome.Firewall, "/old", "XSS Filter [941110] in ARGS.text"), Refused(id, "198.51.100.7", Outcome.Firewall, "/save", "XSS Filter [941110] in ARGS.text"),
                Refused(id, "198.51.100.7", Outcome.RateLimited, "/login"), Refused(id, "198.51.100.70", Outcome.Firewall, "/neighbour"), Refused(id, "", Outcome.Firewall, "/nobody"),
                Refused(id, "2001:db8:1:2::5", Outcome.Firewall, "/six"), Refused(id, "2001:db8:1:3::5", Outcome.Firewall, "/other-six"), Refused(id, "fe80::1%4", Outcome.Firewall, "/link-local"));
            return Task.CompletedTask;
        });

        var page = await PageAsync(admin, "198.51.100.7");
        Assert.Contains("/save", page);
        Assert.DoesNotContain("/old", page); // the same reason, so only the last one
        Assert.Contains(">2</td>", page);
        Assert.Contains("Too many requests in a short time", page);
        Assert.Contains("United States", page);
        Assert.Contains($"{host}/exceptions?request=", page);
        foreach (var other in (string[])["/neighbour", "/nobody", "/six", "/link-local"])
            Assert.DoesNotContain(other, page);

        page = await PageAsync(@operator, "198.51.100.7");
        Assert.Contains("941110", page);
        Assert.DoesNotContain("/exceptions", page);

        // The address of an IPv6 visitor changes within its /64.
        page = await PageAsync(admin, "2001:db8:1:2:aaaa::9");
        Assert.Contains("/six", page);
        Assert.DoesNotContain("/other-six", page);
        Assert.Contains("2001:db8:1:2::/64", page);
    }

    [Fact]
    public async Task Leads_to_letting_the_address_in()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var host = await admin.AddHostAsync("wiki.example.com");
        var policy = new AccessPolicy { Name = "Only Sweden", Kind = AccessKind.AllowCountries, Countries = ["SE"] };
        await StoreAsync(async db =>
        {
            db.Add(policy);
            var stored = await db.Hosts.SingleAsync(Ct);
            stored.AccessPolicyId = policy.Id;
            db.BlockedRequests.Add(Refused(stored.Id, "198.51.100.7", Outcome.GeoBlocked));
        });

        var link = $"/policies/{policy.Id}/temporary?address=198.51.100.7";
        var page = await PageAsync(admin, "198.51.100.7");
        Assert.Contains("United States is refused. Only Sweden: only from SE.", page);
        Assert.Contains(link, page);
        Assert.Contains("value=\"198.51.100.7\"", await admin.GetStringAsync(link, Ct));

        page = await PageAsync(await _app.SignedInAsync(Role.Operator), "198.51.100.7");
        Assert.DoesNotContain("/policies/", page);
        Assert.Contains($"{host}/temporary", page);
        Assert.Contains("Depends on the country", await PageAsync(admin, "198.51.100.9"));
    }

    [Theory]
    [InlineData("everyone")]
    [InlineData("198.51.100.0/24")]
    [InlineData("198.51.100.7 198.51.100.8")]
    [InlineData("10.1")]
    public async Task Takes_one_address_only(string address)
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        Assert.Contains("Enter one IP address", await PageAsync(@operator, address));
        Assert.DoesNotContain(_crowdSec.Requests, r => r.StartsWith("GET /v1/alerts?has_active_decision=true&include_capi=true"));
    }

    [Fact]
    public async Task Viewers_cannot_look_up_addresses()
    {
        var viewer = await _app.SignedInAsync(Role.Viewer);
        Assert.Equal("/access-denied", (await viewer.GetAsync(Url + "198.51.100.7", Ct)).Headers.Location?.AbsolutePath);
        Assert.DoesNotContain("/blocked/address", await viewer.GetStringAsync("/blocked", Ct));
    }

    [Fact]
    public async Task Says_so_when_crowdsec_is_down()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        await _crowdSec.DisposeAsync();
        var page = await PageAsync(@operator, "198.51.100.7");
        Assert.Contains("CrowdSec can't be reached", page);
        Assert.Contains("this site refuses everyone until it is back", page);
        Assert.DoesNotContain("is not banned", page);
    }

    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static SiteAccess Site(AccessPolicy policy, string address = "198.51.100.7", string country = "US", bool banned = false, bool down = false, Action<ProxyHost>? change = null)
    {
        var host = new ProxyHost { Name = "wiki", Hostnames = ["wiki.example.com"], BackendUrl = "http://192.0.2.10", AccessPolicyId = policy.Id };
        change?.Invoke(host);
        return SiteAccess.Of(new() { Now = Now, Hosts = [host], Policies = [policy] }, new(IPAddress.Parse(address), country, banned, down))[0];
    }

    private static AccessPolicy Policy(AccessKind kind, params string[] countries) => new() { Name = "Test", Kind = kind, Countries = [.. countries] };

    [Theory]
    [InlineData(AccessKind.Public, "198.51.100.7", "US", Verdict.GetsIn)]
    [InlineData(AccessKind.LanOnly, "198.51.100.7", "SE", Verdict.Refused)]
    [InlineData(AccessKind.LanOnly, "192.168.1.20", "", Verdict.Depends)]
    [InlineData(AccessKind.AllowCountries, "198.51.100.7", "SE", Verdict.GetsIn)]
    [InlineData(AccessKind.AllowCountries, "198.51.100.7", "US", Verdict.Refused)]
    [InlineData(AccessKind.AllowCountries, "198.51.100.7", "", Verdict.Depends)]
    [InlineData(AccessKind.AllowCountries, "192.168.1.20", "", Verdict.GetsIn)]
    [InlineData(AccessKind.BlockCountries, "198.51.100.7", "SE", Verdict.Refused)]
    [InlineData(AccessKind.BlockCountries, "198.51.100.7", "US", Verdict.GetsIn)]
    public void Follows_the_access_policy(AccessKind kind, string address, string country, Verdict verdict) =>
        Assert.Equal(verdict, Site(Policy(kind, "SE"), address, country).Verdict);

    [Fact]
    public void Follows_what_applies_at_this_moment()
    {
        var policy = Policy(AccessKind.AllowCountries, "SE");
        policy.TemporaryRanges = [new("198.51.100.0/24", Now.AddHours(1))];
        Assert.Equal(Verdict.GetsIn, Site(policy).Verdict);
        policy.TemporaryRanges = [new("198.51.100.0/24", Now.AddHours(-1))];
        Assert.Equal(Verdict.Refused, Site(policy).Verdict);

        var open = Policy(AccessKind.Public);
        Assert.Equal(Verdict.Refused, Site(open, change: h => (h.Maintenance, h.MaintenanceUntil) = (true, Now.AddHours(1))).Verdict);
        Assert.Equal(Verdict.GetsIn, Site(open, change: h => (h.Maintenance, h.MaintenanceUntil) = (true, Now.AddHours(-1))).Verdict);
    }

    [Fact]
    public void Bans_and_outages_only_matter_where_the_firewall_is_on()
    {
        var open = Policy(AccessKind.Public);
        Assert.Equal(Verdict.Refused, Site(open, banned: true).Verdict);
        Assert.False(Site(open, banned: true).HostStops); // another policy wouldn't help
        Assert.True(Site(Policy(AccessKind.LanOnly), banned: true).HostStops);
        Assert.Equal(Verdict.GetsIn, Site(open, banned: true, change: h => h.WafEnabled = false).Verdict);
        Assert.Equal(Verdict.Refused, Site(open, down: true, change: h => h.CrowdSecOutage = OutageAction.Block).Verdict);
        Assert.Equal(Verdict.GetsIn, Site(open, down: true, change: h => h.CrowdSecOutage = OutageAction.Serve).Verdict);
        Assert.Equal(2, Site(Policy(AccessKind.LanOnly), banned: true).Reasons.Count);
    }
}
