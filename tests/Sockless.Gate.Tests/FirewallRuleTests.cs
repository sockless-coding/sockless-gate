using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.FirewallRules;
using Sockless.Gate.Features.Statistics;

namespace Sockless.Gate.Tests;

public sealed class FirewallRuleTests(PostgresFixture postgres) : IAsyncDisposable
{
    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private static Dictionary<string, string> Fields(string value, string part = "Path", string match = "StartsWith") => new()
    {
        ["Input.Name"] = "Old admin page", ["Input.Enabled"] = "true",
        ["Input.Conditions[0].Part"] = part, ["Input.Conditions[0].Match"] = match, ["Input.Conditions[0].Value"] = value,
    };

    /// <summary>The rules CrowdSec would get now.</summary>
    private async Task<JsonElement[]> PublishedAsync()
    {
        await _app.Services.GetRequiredService<PublishFirewallRules>().PublishAsync(Ct);
        var wanted = Path.Combine(_app.CrowdSecSettingsPath, "wanted");
        var version = File.Exists(wanted) ? (await File.ReadAllTextAsync(wanted, Ct)).Split(' ')[0] : ServiceSettings.None;
        return version == ServiceSettings.None ? []
            : [.. Directory.GetFiles(Path.Combine(_app.CrowdSecSettingsPath, version)).Select(f => JsonDocument.Parse(File.ReadAllText(f)).RootElement)];
    }

    [Fact]
    public async Task A_rule_reaches_CrowdSec_until_it_is_turned_off_or_deleted()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var fields = Fields("/Old-Admin");
        fields["Input.Conditions[1].Value"] = ""; // the form sends every row, also unused ones
        (fields["Input.Conditions[2].Part"], fields["Input.Conditions[2].Header"], fields["Input.Conditions[2].Match"], fields["Input.Conditions[2].Value"]) = ("Header", "User-Agent", "Regex", "^Bot/[0-9]+");
        var saved = await admin.SubmitAsync("/firewall-rules/new", fields);
        Assert.True(saved.Headers.Location?.ToString() == "/firewall-rules", await saved.TextAsync());

        var rule = Assert.Single(await PublishedAsync());
        var id = await QueryAsync(db => db.FirewallRules.Select(r => r.Id).SingleAsync(Ct));
        Assert.Equal($"sockless-gate/custom-{id:N}", rule.GetProperty("name").GetString());
        var conditions = rule.GetProperty("rules")[0].GetProperty("and");
        Assert.Equal(2, conditions.GetArrayLength());
        Assert.Equal("""{"zones":["URI"],"match":{"type":"startsWith","value":"/old-admin"},"transform":["lowercase"]}""", conditions[0].GetRawText());
        Assert.Equal("""{"zones":["HEADERS"],"match":{"type":"regex","value":"^Bot/[0-9]\u002B"},"variables":["user-agent"]}""", conditions[1].GetRawText());
        Assert.Contains("Header User-Agent matches the regular expression", await (await admin.GetAsync("/firewall-rules", Ct)).TextAsync());

        fields["Input.Enabled"] = "false"; // what the form sends for an empty box
        await admin.SubmitAsync($"/firewall-rules/{id}", fields);
        Assert.Empty(await PublishedAsync());
        await admin.SubmitAsync($"/firewall-rules/{id}", [], "?handler=Delete");
        Assert.Equal(0, await QueryAsync(db => db.FirewallRules.CountAsync(Ct)));
        Assert.Equal(3, await QueryAsync(db => db.Audit.CountAsync(a => a.Action.StartsWith("firewall-rule."), Ct)));
    }

    [Fact]
    public async Task A_rule_for_one_host_never_widens_to_all()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var host = await admin.AddHostAsync("wiki.example.com");
        var fields = Fields("/private");
        fields["Input.HostIds"] = host["/hosts/".Length..];
        await admin.SubmitAsync("/firewall-rules/new", fields);
        var scope = Assert.Single(await PublishedAsync()).GetProperty("rules")[0].GetProperty("and")[1];
        Assert.Equal(@"^(wiki\.example\.com)(:[0-9]+)?$", scope.GetProperty("match").GetProperty("value").GetString());

        await admin.SubmitAsync($"{host}/delete", []);
        Assert.Empty(await PublishedAsync());
        Assert.Contains("its hosts were deleted", await (await admin.GetAsync("/firewall-rules", Ct)).TextAsync());

        fields["Input.HostIds"] = Guid.NewGuid().ToString();
        Assert.Contains("no longer exists", await (await admin.SubmitAsync("/firewall-rules/new", fields)).TextAsync());
    }

    [Theory]
    [InlineData("Path", "Contains", "", "at least one condition")]
    [InlineData("Path", "Contains", "a\" \"id:1,ctl:ruleEngine=Off", "can't contain")]
    [InlineData("Path", "Contains", "%{tx.score}", "can't contain")]
    [InlineData("Path", "Regex", "(", "not a regular expression")]
    [InlineData("Path", "Regex", "(?=a)b", "not a regular expression")]
    [InlineData("Header", "Contains", "x", "not the name of a header")]
    [InlineData("99", "Contains", "x", "")]
    public async Task Wrong_rules_are_refused(string part, string match, string value, string message)
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        Assert.Contains(message, await (await admin.SubmitAsync("/firewall-rules/new", Fields(value, part, match))).TextAsync());
        Assert.Equal(0, await QueryAsync(db => db.FirewallRules.CountAsync(Ct)));
    }

    [Fact]
    public async Task What_CrowdSec_refused_is_shown()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await admin.SubmitAsync("/firewall-rules/new", Fields("/old-admin"));
        await PublishedAsync();
        var version = (await File.ReadAllTextAsync(Path.Combine(_app.CrowdSecSettingsPath, "wanted"), Ct)).Split(' ')[0];
        await File.WriteAllTextAsync(Path.Combine(_app.CrowdSecStatusPath, "status"), $"state=running\nversion=none\nfailed={version}\nrequest=0\nsince=1766150000\nmessage=unknown zone = 'NOPE'\n", Ct);
        Assert.Contains("unknown zone = 'NOPE'", await (await admin.GetAsync("/firewall-rules", Ct)).TextAsync());
    }

    [Fact]
    public void Blocked_requests_name_the_rule_as_the_user_did()
    {
        var rule = new FirewallRule { Name = "Old admin page" };
        var names = new Dictionary<string, string> { [rule.ShortName] = rule.Name };
        Assert.Equal("Old admin page (your own rule); SQL attack [942100] in ARGS.q",
            MatchFirewallRules.NameOwnRules($"sockless-gate/{rule.ShortName} in URI; SQL attack [942100] in ARGS.q", names));
        Assert.Equal("A rule of your own that was deleted", MatchFirewallRules.NameOwnRules($"Text [sockless-gate/custom-{Guid.NewGuid():N}] in URI", names));
    }

    [Fact]
    public async Task Only_admins_manage_firewall_rules()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        foreach (var url in (string[])["/firewall-rules", "/firewall-rules/new"])
        {
            Assert.Equal((url, "/access-denied"), (url, (await @operator.GetAsync(url, Ct)).Headers.Location?.AbsolutePath));
            Assert.Equal((url, "/access-denied"), (url, (await @operator.PostAsync(url, null, Ct)).Headers.Location?.AbsolutePath));
        }
    }
}
