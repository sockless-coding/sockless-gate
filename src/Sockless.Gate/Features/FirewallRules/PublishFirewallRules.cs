using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.FirewallRules;

/// <summary>Hands the firewall rules made here to CrowdSec, where deploy/crowdsec/run.sh checks and loads them.</summary>
public sealed class PublishFirewallRules(
    IServiceScopeFactory scopes, DatabaseStartup database, [FromKeyedServices(ServiceSettings.CrowdSec)] ServiceSettings crowdSec, ILogger<PublishFirewallRules> logger)
    : BackgroundService
{
    public const string Prefix = "sockless-gate/";
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await database.Ready.WaitAsync(ct);
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try
            {
                await PublishAsync(ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogError(e, "Firewall rules could not be published; CrowdSec keeps the ones it has");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }

    public async Task PublishAsync(CancellationToken ct)
    {
        if (!crowdSec.IsAvailable)
            return;

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        var rules = await db.FirewallRules.AsNoTracking().Where(r => r.Enabled).ToListAsync(ct);
        var hosts = await db.Hosts.AsNoTracking().Select(h => new { h.Id, h.Hostnames }).ToDictionaryAsync(h => h.Id, h => h.Hostnames, ct);
        var files = Files(rules, hosts);
        if (await crowdSec.PublishAsync(files, ct))
            logger.LogInformation("Published {Count} firewall rule(s); CrowdSec checks and loads them", files.Count);
    }

    internal static Dictionary<string, string> Files(IEnumerable<FirewallRule> rules, IReadOnlyDictionary<Guid, List<string>> hosts)
    {
        var files = new Dictionary<string, string>();
        foreach (var rule in rules)
        {
            var conditions = rule.Conditions.Select(Condition).ToList();
            if (rule.HostIds.Count > 0)
            {
                // A rule for hosts that are all gone must not turn into a rule for every host.
                var names = rule.HostIds.SelectMany(id => hosts.GetValueOrDefault(id) ?? []).Distinct().Order(StringComparer.Ordinal).ToList();
                if (names.Count == 0)
                    continue;
                conditions.Add(new
                {
                    zones = new[] { "HEADERS" }, variables = new[] { "host" }, transform = new[] { "lowercase" },
                    match = new { type = "regex", value = $"^({string.Join('|', names.Select(Regex.Escape))})(:[0-9]+)?$" },
                });
            }

            // JSON is valid YAML.
            files[$"{rule.ShortName}.yaml"] = JsonSerializer.Serialize(new { name = Prefix + rule.ShortName, description = rule.Name, rules = new[] { new { and = conditions } } }) + "\n";
        }

        return files;
    }

    private static object Condition(RuleCondition condition)
    {
        // Regular expressions are used as they are. Everything else ignores case; methods are always in capitals.
        var (transform, value) = (condition.Match, condition.Part) switch
        {
            (RuleMatch.Regex, _) => (null, condition.Value),
            (_, RulePart.Method) => (null, condition.Value.ToUpperInvariant()),
            _ => (new[] { "lowercase" }, condition.Value.ToLowerInvariant()),
        };
        var type = condition.Match switch
        {
            RuleMatch.Contains => "contains", RuleMatch.Equals => "equals", RuleMatch.StartsWith => "startsWith", RuleMatch.EndsWith => "endsWith", _ => "regex",
        };
        var result = new Dictionary<string, object>
        {
            ["zones"] = new[] { condition.Part switch { RulePart.Path => "URI", RulePart.QueryValue => "ARGS", RulePart.FormValue => "BODY_ARGS", RulePart.Header => "HEADERS", _ => "METHOD" } },
            ["match"] = new { type, value },
        };
        if (condition.Part == RulePart.Header)
            result["variables"] = new[] { condition.Header.ToLowerInvariant() };
        if (transform is not null)
            result["transform"] = transform;
        return result;
    }
}
