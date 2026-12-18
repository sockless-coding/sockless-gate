using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Hosts;

[Authorize(Capabilities.ManageHosts)]
public sealed class DeleteHostModel(GateDbContext db, RoutingChange routing) : PageModel
{
    [BindProperty(SupportsGet = true)] public Guid Id { get; set; }
    public ProxyHost Host { get; private set; } = null!;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == Id, ct) is not { } host)
            return NotFound();
        Host = host;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var violations = await routing.ApplyAsync(state =>
        {
            if (state.Hosts.Find(h => h.Id == Id) is not { } host)
                return null;
            state.Hosts.Remove(host);
            return new(AuditActions.HostDeleted, host.Name, host.Snapshot(), null);
        }, ct);

        if (violations.Count > 0)
        {
            this.AddViolations(violations, this);
            return await OnGetAsync(ct);
        }

        this.Notify("The host was deleted.");
        return Redirect("/hosts");
    }
}
