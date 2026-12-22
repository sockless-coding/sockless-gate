using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.TemporaryChanges;

/// <summary>Gives a host another access policy, or a maintenance page, that ends by itself.</summary>
[Authorize(Capabilities.ManageHosts)]
public sealed class ChangeHostModel(GateDbContext db, RoutingChange routing) : PageModel
{
    public sealed class ChangeInput
    {
        public Guid TemporaryPolicyId { get; set; }
        public int Hours { get; set; } = 2;
    }

    [BindProperty(SupportsGet = true)] public Guid Id { get; set; }
    [BindProperty] public ChangeInput Input { get; set; } = new();

    public ProxyHost Host { get; private set; } = null!;
    public RoutingState State { get; private set; } = null!;
    public AccessPolicy Normal => State.Policy(Host.AccessPolicyId)!;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct) => await LoadAsync(ct) ? Page() : NotFound();

    public Task<IActionResult> OnPostAccessAsync(CancellationToken ct) => ChangeAsync("host.temporary-access", (state, host) =>
    {
        RequireServed(host);
        var policy = state.Policy(Input.TemporaryPolicyId) ?? throw new ChangeRejectedException("Choose an access policy.", nameof(Input.TemporaryPolicyId));
        if (policy.Id == host.AccessPolicyId)
            throw new ChangeRejectedException($"{host.Name} has the policy '{policy.Name}' already.", nameof(Input.TemporaryPolicyId));
        (host.TemporaryPolicyId, host.TemporaryPolicyUntil) = (policy.Id, Until(state));
        return $"{policy.Name} applies to {host.Name} until {TemporaryChange.Show(Until(state))}.";
    }, ct);

    public Task<IActionResult> OnPostMaintenanceAsync(CancellationToken ct) => ChangeAsync("host.temporary-maintenance", (state, host) =>
    {
        RequireServed(host);
        if (host.InMaintenance(state.Now) && host.MaintenanceUntil is null)
            throw new ChangeRejectedException($"{host.Name} is in maintenance until someone ends it. Turn that off under Edit host first.");
        (host.Maintenance, host.MaintenanceUntil) = (true, Until(state));
        return $"{host.Name} is in maintenance until {TemporaryChange.Show(Until(state))}.";
    }, ct);

    public Task<IActionResult> OnPostEndAccessAsync(CancellationToken ct) => ChangeAsync("host.temporary-ended", (state, host) =>
    {
        (host.TemporaryPolicyId, host.TemporaryPolicyUntil) = (null, null);
        return $"{state.Policy(host.AccessPolicyId)!.Name} applies to {host.Name} again.";
    }, ct);

    public Task<IActionResult> OnPostEndMaintenanceAsync(CancellationToken ct) => ChangeAsync("host.temporary-ended", (_, host) =>
    {
        if (host.MaintenanceUntil is null)
            return $"{host.Name} has no temporary maintenance.";
        (host.Maintenance, host.MaintenanceUntil) = (false, null);
        return $"{host.Name} is no longer in maintenance.";
    }, ct);

    private static void RequireServed(ProxyHost host)
    {
        if (!host.Enabled)
            throw new ChangeRejectedException($"{host.Name} is turned off. Turn it on under Edit host first.");
    }

    private DateTimeOffset Until(RoutingState state) => TemporaryChange.IsDuration(Input.Hours)
        ? state.Now.AddHours(Input.Hours) : throw new ChangeRejectedException("Choose how long it lasts.", nameof(Input.Hours));

    private async Task<IActionResult> ChangeAsync(string action, Func<RoutingState, ProxyHost, string> change, CancellationToken ct)
    {
        if (!await db.Hosts.AnyAsync(h => h.Id == Id, ct))
            return NotFound();
        var notice = "";
        var violations = await routing.ApplyAsync(state =>
        {
            if (state.Hosts.Find(h => h.Id == Id) is not { } host)
                return null;
            var before = host.Snapshot();
            host.RemoveEnded(state.Now);
            notice = change(state, host);
            return new(action, host.Name, before, host.Snapshot());
        }, ct);
        if (violations.Count == 0)
        {
            this.Notify(notice);
            return Redirect($"/hosts/{Id}");
        }

        this.AddViolations(violations, Input, Id);
        return await LoadAsync(ct) ? Page() : NotFound();
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        db.ChangeTracker.Clear();
        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        State = await db.LoadRoutingAsync(ct);
        if (State.Hosts.Find(h => h.Id == Id) is not { } host)
            return false;
        Host = host;
        return true;
    }
}
