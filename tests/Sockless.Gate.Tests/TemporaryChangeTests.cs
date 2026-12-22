using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.TemporaryChanges;

namespace Sockless.Gate.Tests;

public sealed class TemporaryChangeTests(PostgresFixture postgres) : IAsyncDisposable
{
    private const string Lan = "lan-only@file", Maintenance = "maintenance@file";

    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private Task<ProxyHost> HostAsync() => QueryAsync(db => db.Hosts.AsNoTracking().Include(h => h.Routes).SingleAsync(Ct));

    /// <summary>The middlewares of the host's own router, as Traefik gets them.</summary>
    private async Task<string[]> ChainAsync(string route = "")
    {
        var config = JsonNode.Parse(await (await _app.GetConfigAsync()).TextAsync())!;
        var routers = config["http"]!["routers"]!.AsObject();
        return [.. routers.Single(r => r.Value!["rule"]!.ToString().Contains("PathPrefix") == (route != "")).Value!["middlewares"]!.AsArray().Select(m => m!.ToString())];
    }

    private static async Task<HttpResponseMessage> DoneAsync(Task<HttpResponseMessage> submit)
    {
        var response = await submit;
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, await response.TextAsync());
        return response;
    }

    private static Dictionary<string, string> For(int hours, Guid policy) => new() { ["Input.TemporaryPolicyId"] = policy.ToString(), ["Input.Hours"] = hours.ToString() };

    private static async Task<string> LanHostAsync(HttpClient browser, bool waf = true)
    {
        var fields = new Dictionary<string, string>(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.AccessPolicyId"] = AccessPolicy.LanOnlyId.ToString(), ["Input.WafEnabled"] = waf ? "true" : "false" };
        return (await DoneAsync(browser.SubmitAsync("/hosts/new", fields))).Headers.Location!.ToString();
    }

    [Fact]
    public async Task Access_changes_for_a_while_and_ends_by_itself()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var url = await LanHostAsync(@operator);
        await @operator.SubmitAsync($"{url}/routes/new", new() { ["Input.PathPrefix"] = "/admin", ["Input.BackendUrl"] = "http://192.0.2.41", ["Input.AccessPolicyId"] = AccessPolicy.LanOnlyId.ToString() });
        Assert.Contains(Lan, await ChainAsync());

        await DoneAsync(@operator.SubmitAsync($"{url}/temporary", For(2, AccessPolicy.PublicId), "?handler=Access"));
        Assert.DoesNotContain(Lan, await ChainAsync());
        Assert.Contains("waf@file", await ChainAsync());
        Assert.Contains(Lan, await ChainAsync("/admin")); // it has a policy of its own
        var host = await HostAsync();
        Assert.Equal(AccessPolicy.LanOnlyId, host.AccessPolicyId);
        Assert.InRange(host.TemporaryPolicyUntil!.Value - DateTimeOffset.UtcNow, TimeSpan.FromMinutes(118), TimeSpan.FromHours(2));
        foreach (var page in (string[])[url, "/hosts", $"{url}/temporary"])
            Assert.Contains(TemporaryChange.Show(host.TemporaryPolicyUntil.Value), await @operator.GetStringAsync(page, Ct));
        Assert.Contains("temporary change", await @operator.GetStringAsync($"{url}/edit", Ct));

        // Later edits are not undone when it ends.
        await DoneAsync(@operator.SubmitAsync($"{url}/edit", new(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.AccessPolicyId"] = AccessPolicy.LanOnlyId.ToString(), ["Input.RateLimit"] = "Low" }));
        Assert.DoesNotContain(Lan, await ChainAsync());

        await QueryAsync(db => db.Hosts.ExecuteUpdateAsync(s => s.SetProperty(h => h.TemporaryPolicyUntil, DateTimeOffset.UtcNow.AddSeconds(-1)), Ct));
        Assert.Contains(Lan, await ChainAsync()); // nothing had to run for this
        Assert.DoesNotContain("Temporary access", await @operator.GetStringAsync(url, Ct));

        await _app.Services.GetRequiredService<EndTemporaryChanges>().ClearAsync(Ct);
        host = await HostAsync();
        Assert.Null(host.TemporaryPolicyId);
        Assert.Equal(RateLimit.Low, host.RateLimit);
        var ended = await QueryAsync(db => db.Audit.SingleAsync(a => a.Action == "host.temporary-ended", Ct));
        Assert.Equal("system", ended.Actor);
        await _app.Services.GetRequiredService<EndTemporaryChanges>().ClearAsync(Ct);
        Assert.Equal(1, await QueryAsync(db => db.Audit.CountAsync(a => a.Action == "host.temporary-ended", Ct)));
    }

    [Fact]
    public async Task A_temporary_policy_follows_the_same_rules()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var url = await LanHostAsync(admin, waf: false);
        async Task<string> RefusedAsync(Dictionary<string, string> fields, string handler = "Access")
        {
            var response = await admin.SubmitAsync($"{url}/temporary", fields, $"?handler={handler}");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await response.TextAsync();
        }

        Assert.Contains("WAF can only be turned off", await RefusedAsync(For(1, AccessPolicy.PublicId)));
        Assert.Contains("already", await RefusedAsync(For(1, AccessPolicy.LanOnlyId)));
        Assert.Contains("Choose an access policy", await RefusedAsync(For(1, Guid.NewGuid())));
        Assert.Contains("how long it lasts", await RefusedAsync(For(100_000, AccessPolicy.PublicId)));
        Assert.Contains("can't show a maintenance page", await RefusedAsync(new() { ["Input.Hours"] = "1" }, "Maintenance"));
        Assert.Contains(Lan, await ChainAsync());

        // Turning the WAF off while the site is open for a while is refused as well.
        await DoneAsync(admin.SubmitAsync($"{url}/edit", new(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.AccessPolicyId"] = AccessPolicy.LanOnlyId.ToString() }));
        await DoneAsync(admin.SubmitAsync($"{url}/temporary", For(1, AccessPolicy.PublicId), "?handler=Access"));
        var off = await admin.SubmitAsync($"{url}/edit", new(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.AccessPolicyId"] = AccessPolicy.LanOnlyId.ToString(), ["Input.WafEnabled"] = "false" });
        Assert.Contains("WAF can only be turned off", await off.TextAsync());

        await DoneAsync(admin.SubmitAsync($"{url}/temporary", [], "?handler=EndAccess"));
        Assert.Contains(Lan, await ChainAsync());

        await DoneAsync(admin.SubmitAsync($"{url}/edit", new(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.Enabled"] = "false" }));
        Assert.Contains("is turned off", await RefusedAsync(For(1, AccessPolicy.LanOnlyId)));
    }

    [Fact]
    public async Task Maintenance_can_end_by_itself_or_stay()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var url = await @operator.AddHostAsync("wiki.example.com");
        async Task StartAsync() => await DoneAsync(@operator.SubmitAsync($"{url}/temporary", new() { ["Input.Hours"] = "4" }, "?handler=Maintenance"));
        await StartAsync();
        Assert.Contains(Maintenance, await ChainAsync());

        // Saving other settings keeps the end.
        var fields = new Dictionary<string, string>(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.Maintenance"] = "true" };
        await DoneAsync(@operator.SubmitAsync($"{url}/edit", fields));
        Assert.NotNull((await HostAsync()).MaintenanceUntil);
        await QueryAsync(db => db.Hosts.ExecuteUpdateAsync(s => s.SetProperty(h => h.MaintenanceUntil, DateTimeOffset.UtcNow.AddSeconds(-1)), Ct));
        Assert.DoesNotContain(Maintenance, await ChainAsync());
        await _app.Services.GetRequiredService<EndTemporaryChanges>().ClearAsync(Ct);
        Assert.False((await HostAsync()).Maintenance);

        await StartAsync();
        await DoneAsync(@operator.SubmitAsync($"{url}/temporary", [], "?handler=EndMaintenance"));
        Assert.DoesNotContain(Maintenance, await ChainAsync());

        // Without an end, it stays and can't get one by accident.
        await DoneAsync(@operator.SubmitAsync($"{url}/edit", fields));
        Assert.Null((await HostAsync()).MaintenanceUntil);
        await _app.Services.GetRequiredService<EndTemporaryChanges>().ClearAsync(Ct);
        Assert.Contains(Maintenance, await ChainAsync());
        Assert.Contains("until someone ends it", await (await @operator.PostAsync($"{url}/temporary?handler=Maintenance", new FormUrlEncodedContent(
            new Dictionary<string, string> { ["Input.Hours"] = "1", ["__RequestVerificationToken"] = await TokenAsync(@operator, $"{url}/edit") }), Ct)).TextAsync());
    }

    private static async Task<string> TokenAsync(HttpClient browser, string url) =>
        System.Text.RegularExpressions.Regex.Match(await browser.GetStringAsync(url, Ct), """name="__RequestVerificationToken" type="hidden" value="([^"]+)""").Groups[1].Value;

    [Fact]
    public async Task An_address_gets_in_for_a_while()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await DoneAsync(admin.SubmitAsync("/policies/new", new() { ["Input.Name"] = "Sweden", ["Input.Countries"] = "SE", ["Input.AllowedRanges"] = "203.0.113.0/24" }));
        var policy = await QueryAsync(db => db.AccessPolicies.AsNoTracking().SingleAsync(p => p.Name == "Sweden", Ct));
        var url = await admin.AddHostAsync("wiki.example.com");
        await DoneAsync(admin.SubmitAsync($"{url}/edit", new(BrowserExtensions.HostFields("wiki.example.com")) { ["Input.AccessPolicyId"] = policy.Id.ToString() }));
        async Task<string> BlocksAsync()
        {
            var middlewares = JsonNode.Parse(await (await _app.GetConfigAsync()).TextAsync())!["http"]!["middlewares"]!.AsObject();
            return middlewares.Single(m => m.Key.StartsWith("geo-allow-se")).Value!["plugin"]!["geoblock"]!["allowedIPBlocks"]!.ToJsonString();
        }

        var temporary = $"/policies/{policy.Id}/temporary";
        foreach (var (address, problem) in new[] { ("192.168.1.5", "local network"), ("nonsense", "not an IP address"), ("203.0.113.0/24", "always gets in"), ("198.51.100.7 198.51.100.8", "one address or range at a time"), ("", "Enter an address") })
            Assert.Contains(problem, await (await admin.SubmitAsync(temporary, new() { ["Input.TemporaryRanges"] = address, ["Input.Hours"] = "24" })).TextAsync());

        foreach (var hours in (string[])["1", "72"]) // the second time only moves the end
            await DoneAsync(admin.SubmitAsync(temporary, new() { ["Input.TemporaryRanges"] = "198.51.100.7", ["Input.Hours"] = hours }));
        Assert.Equal("""["198.51.100.7/32","203.0.113.0/24"]""", await BlocksAsync());
        Assert.Contains("198.51.100.7/32", await admin.GetStringAsync(temporary, Ct));
        Assert.Contains("Partly temporary", await admin.GetStringAsync("/policies", Ct));

        // Others see that there is one, not which.
        var viewer = await _app.SignedInAsync(Role.Viewer);
        Assert.DoesNotContain("198.51.100", await viewer.GetStringAsync("/policies", Ct) + await viewer.GetStringAsync(url, Ct));

        await QueryAsync(async db =>
        {
            var saved = await db.AccessPolicies.SingleAsync(p => p.Id == policy.Id, Ct);
            Assert.InRange(Assert.Single(saved.TemporaryRanges).Until - DateTimeOffset.UtcNow, TimeSpan.FromHours(71), TimeSpan.FromHours(72));
            saved.TemporaryRanges = [saved.TemporaryRanges[0] with { Until = DateTimeOffset.UtcNow.AddSeconds(-1) }];
            return await db.SaveChangesAsync(Ct);
        });
        Assert.Equal("""["203.0.113.0/24"]""", await BlocksAsync());
        await _app.Services.GetRequiredService<EndTemporaryChanges>().ClearAsync(Ct);
        Assert.Empty((await QueryAsync(db => db.AccessPolicies.AsNoTracking().SingleAsync(p => p.Id == policy.Id, Ct))).TemporaryRanges);

        await DoneAsync(admin.SubmitAsync(temporary, new() { ["Input.TemporaryRanges"] = "198.51.100.7", ["Input.Hours"] = "1" }));
        await DoneAsync(admin.SubmitAsync(temporary, new() { ["range"] = "198.51.100.7/32" }, "?handler=End"));
        Assert.Equal("""["203.0.113.0/24"]""", await BlocksAsync());
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/policies/{AccessPolicy.PublicId}/temporary", Ct)).StatusCode);
    }

    [Fact]
    public async Task Undoing_a_change_does_not_bring_back_what_is_over()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var url = await LanHostAsync(admin);
        await DoneAsync(admin.SubmitAsync($"{url}/temporary", For(1, AccessPolicy.PublicId), "?handler=Access"));
        await QueryAsync(db => db.Hosts.ExecuteUpdateAsync(s => s.SetProperty(h => h.TemporaryPolicyUntil, DateTimeOffset.UtcNow.AddSeconds(-1)), Ct));
        await DoneAsync(admin.SubmitAsync($"{url}/delete", []));
        var entry = await QueryAsync(db => db.Audit.Where(a => a.Action == "host.deleted").MaxAsync(a => a.Id, Ct));
        await DoneAsync(admin.SubmitAsync($"/audit/{entry}/restore", []));
        Assert.Null((await HostAsync()).TemporaryPolicyId);
        Assert.Contains(Lan, await ChainAsync());
    }

    [Fact]
    public async Task A_policy_in_temporary_use_cannot_be_deleted()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await DoneAsync(admin.SubmitAsync("/policies/new", new() { ["Input.Name"] = "Sweden", ["Input.Countries"] = "SE" }));
        var policy = await QueryAsync(db => db.AccessPolicies.AsNoTracking().SingleAsync(p => p.Name == "Sweden", Ct));
        var url = await LanHostAsync(admin);
        await DoneAsync(admin.SubmitAsync($"{url}/temporary", For(1, policy.Id), "?handler=Access"));
        Assert.Contains("still used by", await (await admin.SubmitAsync($"/policies/{policy.Id}", [], "?handler=Delete")).TextAsync());
    }

    [Fact]
    public async Task Each_page_needs_its_role()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var url = await admin.AddHostAsync("wiki.example.com");
        await DoneAsync(admin.SubmitAsync("/policies/new", new() { ["Input.Name"] = "Sweden", ["Input.Countries"] = "SE" }));
        var policy = await QueryAsync(db => db.AccessPolicies.AsNoTracking().SingleAsync(p => p.Name == "Sweden", Ct));
        var viewer = await _app.SignedInAsync(Role.Viewer);
        var @operator = await _app.SignedInAsync(Role.Operator);
        foreach (var (browser, page) in new[] { (viewer, $"{url}/temporary"), (viewer, $"/policies/{policy.Id}/temporary"), (@operator, $"/policies/{policy.Id}/temporary") })
        {
            Assert.Equal("/access-denied", (await browser.GetAsync(page, Ct)).Headers.Location?.AbsolutePath);
            foreach (var handler in (string[])["", "?handler=Access", "?handler=Maintenance", "?handler=EndAccess", "?handler=EndMaintenance", "?handler=End"])
                Assert.Equal("/access-denied", (await browser.PostAsync(page + handler, null, Ct)).Headers.Location?.AbsolutePath);
        }

        Assert.DoesNotContain("/temporary", await viewer.GetStringAsync(url, Ct));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/hosts/{Guid.NewGuid()}/temporary", Ct)).StatusCode);
    }
}
