using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.FirewallRules;

/// <summary>Adds, changes or removes a firewall rule. CrowdSec checks it before it is used.</summary>
[Authorize(Capabilities.ManageFirewallRules)]
public sealed class EditFirewallRuleModel(GateDbContext db, RoutingChange routing) : PageModel
{
    public sealed class ConditionInput
    {
        [EnumDataType(typeof(RulePart))] public RulePart Part { get; set; }
        [EnumDataType(typeof(RuleMatch))] public RuleMatch Match { get; set; }
        public string? Header { get; set; }
        public string? Value { get; set; }
    }

    public sealed class RuleInput
    {
        [Required(ErrorMessage = "Enter a name."), StringLength(80)]
        public string Name { get; set; } = "";
        public bool Enabled { get; set; } = true;
        public List<ConditionInput> Conditions { get; set; } = [];
        public List<Guid> HostIds { get; set; } = [];
    }

    [BindProperty(SupportsGet = true)] public Guid? Id { get; set; }
    [BindProperty] public RuleInput Input { get; set; } = new();
    public List<(Guid Id, string Name, bool Inspected)> Hosts { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Id is not null)
        {
            if (await db.FirewallRules.AsNoTracking().FirstOrDefaultAsync(r => r.Id == Id, ct) is not { } rule)
                return NotFound();
            Input = new()
            {
                Name = rule.Name, Enabled = rule.Enabled, HostIds = rule.HostIds,
                Conditions = [.. rule.Conditions.Select(c => new ConditionInput { Part = c.Part, Match = c.Match, Header = c.Header, Value = c.Value })],
            };
        }

        return await ShowAsync(ct);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!ModelState.IsValid)
            return await ShowAsync(ct);

        return await FinishAsync("Rule saved. CrowdSec checks and loads it within half a minute.", await routing.ApplyAsync(state =>
        {
            FirewallRule rule;
            object? before = null;
            if (Id is null)
            {
                state.FirewallRules.Add(rule = new() { Name = "" });
            }
            else
            {
                rule = Find(state);
                before = rule.Snapshot();
            }

            rule.Name = Input.Name.Trim();
            rule.Enabled = Input.Enabled;
            // Rows without a value are the unused ones.
            rule.Conditions = [.. Input.Conditions.Where(c => !string.IsNullOrWhiteSpace(c.Value))
                .Select(c => new RuleCondition(c.Part, c.Match, c.Value!.Trim(), c.Part == RulePart.Header ? (c.Header ?? "").Trim() : ""))];
            // An unknown host must not widen the rule to all hosts.
            if (Input.HostIds.Exists(id => !state.Hosts.Exists(h => h.Id == id)))
                throw new ChangeRejectedException("One of the hosts no longer exists. Check the selection and save again.", nameof(Input.HostIds));
            rule.HostIds = [.. Input.HostIds.Distinct()];
            return new(before is null ? "firewall-rule.created" : "firewall-rule.updated", rule.Name, before, rule.Snapshot());
        }, ct), ct);
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        ModelState.Clear();
        return await FinishAsync("Rule deleted. CrowdSec forgets it within half a minute.", await routing.ApplyAsync(state =>
        {
            var rule = Find(state);
            state.FirewallRules.Remove(rule);
            return new("firewall-rule.deleted", rule.Name, rule.Snapshot(), null);
        }, ct), ct);
    }

    private FirewallRule Find(RoutingState state) => state.FirewallRules.Find(r => r.Id == Id) ?? throw new ChangeRejectedException("This rule no longer exists.");

    private async Task<IActionResult> FinishAsync(string notice, IReadOnlyList<RuleViolation> violations, CancellationToken ct)
    {
        if (violations.Count > 0)
        {
            this.AddViolations(violations, Input);
            return await ShowAsync(ct);
        }

        this.Notify(notice);
        return Redirect("/firewall-rules");
    }

    private async Task<IActionResult> ShowAsync(CancellationToken ct)
    {
        while (Input.Conditions.Count < FirewallRule.MaxConditions)
            Input.Conditions.Add(new());
        Hosts = [.. (await db.Hosts.AsNoTracking().OrderBy(h => h.Name).Select(h => new { h.Id, h.Name, h.WafEnabled }).ToListAsync(ct)).Select(h => (h.Id, h.Name, h.WafEnabled))];
        return Page();
    }
}
