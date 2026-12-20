using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Audit;

namespace Sockless.Gate.Tests;

public sealed class RestoreVersionTests(PostgresFixture postgres) : IAsyncDisposable
{
    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private Task<long> LastEntryAsync(string action) => QueryAsync(db => db.Audit.Where(a => a.Action == action).MaxAsync(a => a.Id, Ct));
    private Task<ProxyHost> HostAsync() => QueryAsync(db => db.Hosts.Include(h => h.Routes).Include(h => h.Exceptions).SingleAsync(Ct));

    private static string Text(object snapshot) => JsonSerializer.Serialize(snapshot);

    private static async Task RestoreAsync(HttpClient admin, long entry)
    {
        var response = await admin.SubmitAsync($"/audit/{entry}/restore", []);
        Assert.True(response.Headers.Location?.ToString() == "/audit", await response.TextAsync());
    }

    [Fact]
    public async Task A_host_comes_back_completely_after_a_change_and_after_deletion()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var url = await admin.AddHostAsync("wiki.example.com");
        foreach (var path in (string[])["/api", "/old"])
            await admin.SubmitAsync($"{url}/routes/new", new() { ["Input.PathPrefix"] = path, ["Input.BackendUrl"] = "http://192.0.2.41", ["Input.RateLimit"] = "SignIn" });
        await admin.SubmitAsync($"{url}/exceptions", new() { ["Input.Rules"] = "942100", ["Input.PathPrefix"] = "/api" });
        var host = await HostAsync();
        Assert.Single(host.Exceptions);
        var original = Text(host.Snapshot());

        // Everything changes in several steps: the host itself, one route, and another one is gone.
        var fields = BrowserExtensions.RedirectFields("other.example.com", "new.example.com");
        (fields["Input.FirewallLevel"], fields["Input.Maintenance"], fields["Input.RateLimit"]) = ("Strict", "true", "Low");
        await admin.SubmitAsync($"{url}/edit", fields);
        var first = await LastEntryAsync("host.updated");
        await admin.SubmitAsync($"{url}/routes/{host.Routes.Single(r => r.PathPrefix == "/api").Id}", new() { ["Input.PathPrefix"] = "/v2", ["Input.BackendUrl"] = "http://192.0.2.99" });
        await admin.SubmitAsync($"{url}/routes/{host.Routes.Single(r => r.PathPrefix == "/old").Id}", [], "?handler=Delete");
        var changed = Text((await HostAsync()).Snapshot());

        var page = await (await admin.GetAsync($"/audit/{first}/restore", Ct)).TextAsync();
        Assert.Contains("other.example.com", page);
        Assert.Contains("wiki.example.com", page);
        Assert.Contains($"/audit/{first}/restore", await admin.GetStringAsync("/audit", Ct));
        await RestoreAsync(admin, first);
        Assert.Equal(original, Text((await HostAsync()).Snapshot()));
        Assert.Contains("nothing to restore", await admin.GetStringAsync($"/audit/{first}/restore", Ct));

        // Restoring can itself be undone.
        await RestoreAsync(admin, await LastEntryAsync("host.restored"));
        Assert.Equal(changed, Text((await HostAsync()).Snapshot()));
        await RestoreAsync(admin, first);

        await admin.SubmitAsync($"{url}/delete", []);
        Assert.Equal(0, await QueryAsync(db => db.Hosts.CountAsync(Ct)));
        Assert.Contains("It was deleted", await admin.GetStringAsync($"/audit/{await LastEntryAsync("host.deleted")}/restore", Ct));
        await RestoreAsync(admin, await LastEntryAsync("host.deleted"));
        Assert.Equal(original, Text((await HostAsync()).Snapshot()));
        Assert.Contains("wiki.example.com", await (await _app.GetConfigAsync()).TextAsync());
    }

    /// <summary>A setting that is missing from the snapshot would silently go back to its default.</summary>
    [Theory]
    [InlineData(typeof(ProxyHost))]
    [InlineData(typeof(HostRoute))]
    [InlineData(typeof(RuleException))]
    [InlineData(typeof(AccessPolicy))]
    [InlineData(typeof(SignInService))]
    [InlineData(typeof(FirewallRule))]
    public void Snapshots_have_every_stored_setting(Type type)
    {
        var item = System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(type);
        foreach (var list in type.GetProperties().Where(p => p.PropertyType.IsGenericType && p.PropertyType.GetGenericTypeDefinition() == typeof(List<>)))
            list.SetValue(item, Activator.CreateInstance(list.PropertyType));
        if (item is FirewallRule rule)
            rule.Name = "";
        var snapshot = JsonSerializer.SerializeToNode(type.GetMethod("Snapshot")!.Invoke(item, null))!.AsObject();

        Assert.All(type.GetProperties().Where(p => p.CanWrite && p.Name != "HostId"), p => Assert.True(snapshot.ContainsKey(p.Name), $"{type.Name}.{p.Name}"));
    }

    [Fact]
    public async Task Policies_services_and_rules_come_back_too()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await admin.SubmitAsync("/policies/new", new() { ["Input.Name"] = "Nordic", ["Input.Countries"] = "SE, DK", ["Input.AllowedRanges"] = "203.0.113.0/24" });
        await admin.SubmitAsync("/sign-in-services/new", new() { ["Input.Name"] = "Authelia", ["Input.Address"] = "http://192.0.2.40/x", ["Input.ResponseHeaders"] = "Remote-User" });
        await admin.SubmitAsync("/firewall-rules/new", new() { ["Input.Name"] = "Admin", ["Input.Conditions[0].Part"] = "Path", ["Input.Conditions[0].Match"] = "StartsWith", ["Input.Conditions[0].Value"] = "/old-admin" });

        var policy = await QueryAsync(db => db.AccessPolicies.SingleAsync(p => p.Name == "Nordic", Ct));
        var service = await QueryAsync(db => db.SignInServices.SingleAsync(Ct));
        var rule = await QueryAsync(db => db.FirewallRules.SingleAsync(Ct));
        foreach (var url in (string[])[$"/policies/{policy.Id}", $"/sign-in-services/{service.Id}", $"/firewall-rules/{rule.Id}"])
            await admin.SubmitAsync(url, [], "?handler=Delete");
        foreach (var kind in (string[])["policy", "sign-in-service", "firewall-rule"])
            await RestoreAsync(admin, await LastEntryAsync($"{kind}.deleted"));

        Assert.Equal(Text(policy.Snapshot()), Text((await QueryAsync(db => db.AccessPolicies.SingleAsync(p => p.Name == "Nordic", Ct))).Snapshot()));
        Assert.Equal(Text(service.Snapshot()), Text((await QueryAsync(db => db.SignInServices.SingleAsync(Ct))).Snapshot()));
        Assert.Equal(Text(rule.Snapshot()), Text((await QueryAsync(db => db.FirewallRules.SingleAsync(Ct))).Snapshot()));
    }

    [Fact]
    public async Task What_no_longer_fits_is_refused_with_the_reason()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var url = await admin.AddHostAsync("wiki.example.com");
        await admin.SubmitAsync($"{url}/delete", []);
        await admin.AddHostAsync("wiki.example.com");
        var entry = await LastEntryAsync("host.deleted");
        Assert.Contains("used more than once", await (await admin.SubmitAsync($"/audit/{entry}/restore", [])).TextAsync());
        Assert.Equal(1, await QueryAsync(db => db.Hosts.CountAsync(Ct)));
    }

    [Fact]
    public void Entries_that_do_not_say_what_they_are_about_cannot_be_restored()
    {
        Assert.Null(EarlierVersion.Of(AuditEntry.For("a", "host.created", "wiki", null, new { Id = Guid.NewGuid() })));
        Assert.Null(EarlierVersion.Of(AuditEntry.For("a", "host.updated", "wiki", new { Name = "wiki" }, null))); // from an older version of Gate
        Assert.Null(EarlierVersion.Of(AuditEntry.For("a", "certificate.deleted", "wiki", new { Id = Guid.NewGuid(), Name = "wiki" }, null)));
        Assert.Null(EarlierVersion.Of(AuditEntry.For("a", "policy.updated", "wiki", new { Id = "nonsense" }, null)));
    }

    [Fact]
    public async Task Only_admins_can_restore()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var url = await admin.AddHostAsync("wiki.example.com");
        await admin.SubmitAsync($"{url}/delete", []);
        var restore = $"/audit/{await LastEntryAsync("host.deleted")}/restore";
        var @operator = await _app.SignedInAsync(Role.Operator);
        Assert.Equal("/access-denied", (await @operator.GetAsync(restore, Ct)).Headers.Location?.AbsolutePath);
        Assert.Equal("/access-denied", (await @operator.PostAsync(restore, null, Ct)).Headers.Location?.AbsolutePath);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync("/audit/999999/restore", Ct)).StatusCode);
    }
}
