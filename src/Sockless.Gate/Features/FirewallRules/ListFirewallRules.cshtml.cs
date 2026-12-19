using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.FirewallRules;

/// <summary>The firewall rules made here, and whether CrowdSec accepted them.</summary>
[Authorize(Capabilities.ManageFirewallRules)]
public sealed class ListFirewallRulesModel(GateDbContext db, [FromKeyedServices(ServiceSettings.CrowdSec)] ServiceSettings crowdSec) : PageModel
{
    public List<FirewallRule> Rules { get; private set; } = [];
    public Dictionary<Guid, string> Hosts { get; private set; } = [];
    public ServiceStatus? CrowdSec { get; private set; }
    public string Wanted { get; private set; } = "";
    public bool IsAvailable => crowdSec.IsAvailable;

    public async Task OnGetAsync(CancellationToken ct)
    {
        Rules = await db.FirewallRules.AsNoTracking().OrderBy(r => r.Name).ToListAsync(ct);
        Hosts = await db.Hosts.AsNoTracking().OrderBy(h => h.Name).ToDictionaryAsync(h => h.Id, h => h.Name, ct);
        (CrowdSec, Wanted) = (crowdSec.Read(), await crowdSec.WantedAsync(ct));
    }

    public string HostsOf(FirewallRule rule)
    {
        if (rule.HostIds.Count == 0)
            return "All hosts";
        var names = rule.HostIds.Select(id => Hosts.GetValueOrDefault(id)).OfType<string>().ToList();
        return names.Count == 0 ? "None: its hosts were deleted" : string.Join(", ", names);
    }

    public static string Describe(RuleCondition condition) =>
        $"{PartLabel(condition.Part)}{(condition.Part == RulePart.Header ? $" {condition.Header}" : "")} {MatchLabel(condition.Match)} {condition.Value}";

    public static string PartLabel(RulePart part) => part switch
    {
        RulePart.Path => "Path", RulePart.QueryValue => "Value in the address", RulePart.FormValue => "Submitted value", RulePart.Header => "Header", _ => "Method",
    };

    public static string MatchLabel(RuleMatch match) => match switch
    {
        RuleMatch.Contains => "contains", RuleMatch.Equals => "is", RuleMatch.StartsWith => "starts with", RuleMatch.EndsWith => "ends with", _ => "matches the regular expression",
    };
}
