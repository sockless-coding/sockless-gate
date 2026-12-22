using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Hosts;

[Authorize(Capabilities.ManageHosts)]
public sealed class UpdateHostModel(GateDbContext db, RoutingChange routing) : HostFormPage(db)
{
    private readonly GateDbContext _db = db;

    [BindProperty(SupportsGet = true)] public Guid Id { get; set; }

    /// <summary>The form only has the normal settings, so it says when others apply.</summary>
    public bool HasTemporaryChange { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await _db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == Id, ct) is not { } host)
            return NotFound();
        Input = HostInput.From(host);
        HasTemporaryChange = host.HasTemporaryPolicy(DateTimeOffset.UtcNow) || (host.MaintenanceUntil is not null && host.InMaintenance(DateTimeOffset.UtcNow));
        await LoadChoicesAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await _db.Hosts.AnyAsync(h => h.Id == Id, ct))
            return NotFound();

        if (ModelState.IsValid)
        {
            var violations = await routing.ApplyAsync(state =>
            {
                if (state.Hosts.Find(h => h.Id == Id) is not { } host)
                    return null;
                var before = host.Snapshot();
                Input.ApplyTo(host);
                return new("host.updated", host.Name, before, host.Snapshot());
            }, ct);

            if (violations.Count == 0)
            {
                this.Notify("Changes saved. Traefik picks them up within a few seconds.");
                return Redirect($"/hosts/{Id}");
            }

            this.AddViolations(violations, Input, Id);
        }

        await LoadChoicesAsync(ct);
        return Page();
    }
}
