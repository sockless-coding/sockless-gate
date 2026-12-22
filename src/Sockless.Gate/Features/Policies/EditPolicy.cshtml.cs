using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Policies;

/// <summary>Adds, changes or removes a geo policy. The built-in policies can't be edited.</summary>
[Authorize(Capabilities.ManagePolicies)]
public sealed class EditPolicyModel(GateDbContext db, RoutingChange routing) : PageModel
{
    public sealed class PolicyInput
    {
        [Required(ErrorMessage = "Enter a name."), StringLength(60)]
        public string Name { get; set; } = "";
        public AccessKind Kind { get; set; } = AccessKind.AllowCountries;

        [Required(ErrorMessage = "Enter at least one country.")]
        public string Countries { get; set; } = "";

        public string? AllowedRanges { get; set; }
    }

    [BindProperty(SupportsGet = true)] public Guid? Id { get; set; }
    [BindProperty] public PolicyInput Input { get; set; } = new();

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Id is null)
            return Page();
        if (await db.AccessPolicies.AsNoTracking().FirstOrDefaultAsync(p => p.Id == Id, ct) is not { BuiltIn: false } policy)
            return NotFound();
        Input = new() { Name = policy.Name, Kind = policy.Kind, Countries = string.Join(", ", policy.Countries), AllowedRanges = string.Join("\n", policy.AllowedRanges) };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (Input.Kind is not (AccessKind.AllowCountries or AccessKind.BlockCountries))
            ModelState.AddModelError("Input.Kind", "Choose whether the countries are allowed or blocked.");
        if (!ModelState.IsValid)
            return Page();

        return Finish("Policy saved.", await routing.ApplyAsync(state =>
        {
            var name = Input.Name.Trim();
            if (state.Policies.Exists(p => p.Id != Id && string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)))
                throw new ChangeRejectedException($"A policy named '{name}' already exists.", nameof(Input.Name));

            AccessPolicy policy;
            object? before = null;
            if (Id is null)
            {
                state.Policies.Add(policy = new() { Name = name, Kind = Input.Kind });
            }
            else
            {
                policy = Editable(state);
                before = policy.Snapshot();
            }

            policy.Name = name;
            policy.Kind = Input.Kind;
            policy.Countries = CountryCodes.Parse(Input.Countries);
            policy.AllowedRanges = AddressRange.Parse(Input.AllowedRanges);
            return new(before is null ? "policy.created" : "policy.updated", name, before, policy.Snapshot());
        }, ct));
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        ModelState.Clear();
        return Finish("Policy deleted.", await routing.ApplyAsync(state =>
        {
            var policy = Editable(state);
            if (state.Hosts.Find(h => h.AccessPolicyId == Id || h.TemporaryPolicyId == Id || h.Routes.Exists(r => r.AccessPolicyId == Id)) is { } user)
                throw new ChangeRejectedException($"'{policy.Name}' is still used by {user.Name}. Give that host another policy first.");
            state.Policies.Remove(policy);
            return new("policy.deleted", policy.Name, policy.Snapshot(), null);
        }, ct));
    }

    private AccessPolicy Editable(RoutingState state) =>
        state.Policies.Find(p => p.Id == Id && !p.BuiltIn) ?? throw new ChangeRejectedException("This policy does not exist or can't be changed.");

    private IActionResult Finish(string notice, IReadOnlyList<RuleViolation> violations)
    {
        if (violations.Count > 0)
        {
            this.AddViolations(violations, Input);
            return Page();
        }

        this.Notify(notice);
        return Redirect("/policies");
    }
}
