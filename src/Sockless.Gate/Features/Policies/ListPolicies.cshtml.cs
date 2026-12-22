using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Policies;

[Authorize(Capabilities.View)]
public sealed class ListPoliciesModel(GateDbContext db) : PageModel
{
    public List<(AccessPolicy Policy, List<string> Hosts)> Rows { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        var state = await db.LoadRoutingAsync(ct);
        Rows = [.. state.Policies.Select(p => (p, state.Hosts.Where(h => h.AccessPolicyId == p.Id || h.TemporaryPolicyId == p.Id || h.Routes.Exists(r => r.AccessPolicyId == p.Id)).Select(h => h.Name).ToList()))];
    }
}
