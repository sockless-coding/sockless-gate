using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.TemporaryChanges;

/// <summary>Lets an address in through a geo policy for a while, whatever its country.</summary>
[Authorize(Capabilities.ManagePolicies)]
public sealed class AllowAddressModel(GateDbContext db, RoutingChange routing) : PageModel
{
    public sealed class AddressInput
    {
        [Required(ErrorMessage = "Enter an address or range.")]
        public string TemporaryRanges { get; set; } = "";
        public int Hours { get; set; } = 24;
    }

    [BindProperty(SupportsGet = true)] public Guid Id { get; set; }
    [BindProperty] public AddressInput Input { get; set; } = new();

    public AccessPolicy Policy { get; private set; } = null!;
    public List<TemporaryRange> Current { get; private set; } = [];
    public List<string> Hosts { get; private set; } = [];

    /// <param name="address">Filled in when someone looked up an address.</param>
    public async Task<IActionResult> OnGetAsync(string? address, CancellationToken ct)
    {
        Input.TemporaryRanges = address ?? "";
        return await LoadAsync(ct) ? Page() : NotFound();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();
        var entries = AddressRange.Parse(Input.TemporaryRanges);
        if (!TemporaryChange.IsDuration(Input.Hours))
            ModelState.AddModelError("Input.Hours", "Choose how long it lasts.");
        if (ModelState.IsValid && entries.Count != 1)
            ModelState.AddModelError("Input.TemporaryRanges", "Enter one address or range at a time.");
        return ModelState.IsValid
            ? await ChangeAsync("policy.temporary-address", (state, policy) =>
            {
                if (policy.AllowedRanges.Contains(entries[0]))
                    throw new ChangeRejectedException($"{entries[0]} always gets in through this policy.", nameof(Input.TemporaryRanges));
                var until = state.Now.AddHours(Input.Hours);
                policy.TemporaryRanges = [.. policy.TemporaryRanges.Where(r => r.Range != entries[0]), new(entries[0], until)];
                return $"{entries[0]} gets in until {TemporaryChange.Show(until)}.";
            }, ct)
            : Page();
    }

    public async Task<IActionResult> OnPostEndAsync(string range, CancellationToken ct)
    {
        ModelState.Clear();
        return await LoadAsync(ct)
            ? await ChangeAsync("policy.temporary-ended", (_, policy) =>
            {
                policy.TemporaryRanges = policy.TemporaryRanges.FindAll(r => r.Range != range);
                return "The address no longer gets in through this policy.";
            }, ct)
            : NotFound();
    }

    private async Task<IActionResult> ChangeAsync(string action, Func<RoutingState, AccessPolicy, string> change, CancellationToken ct)
    {
        var notice = "";
        var violations = await routing.ApplyAsync(state =>
        {
            var policy = state.Policies.Find(p => p.Id == Id && p.IsGeo) ?? throw new ChangeRejectedException("This policy no longer exists.");
            var before = policy.Snapshot();
            policy.RemoveEnded(state.Now);
            notice = change(state, policy);
            return new(action, policy.Name, before, policy.Snapshot());
        }, ct);
        if (violations.Count > 0)
        {
            this.AddViolations(violations, Input);
            return Page();
        }

        this.Notify(notice);
        return Redirect($"/policies/{Id}/temporary");
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        var state = await db.LoadRoutingAsync(ct);
        db.ChangeTracker.Clear();
        if (state.Policy(Id) is not { IsGeo: true } policy)
            return false;
        Policy = policy;
        Current = [.. policy.TemporaryRanges.Where(r => r.Until > state.Now).OrderBy(r => r.Until)];
        Hosts = [.. state.Hosts.Where(h => h.PolicyAt(state.Now) == Id || h.Routes.Exists(r => r.AccessPolicyId == Id)).Select(h => h.Name)];
        return true;
    }
}
