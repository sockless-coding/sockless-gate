using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Traefik;

namespace Sockless.Gate.Features.Hosts;

[Authorize(Capabilities.View)]
public sealed class GetHostModel(GateDbContext db, TraefikApi traefik) : PageModel
{
    public ProxyHost Host { get; private set; } = null!;
    public RoutingState State { get; private set; } = null!;
    public HostStatus Status { get; private set; } = null!;
    public Certificate? Uploaded { get; private set; }
    public List<Certificate> Competing { get; private set; } = [];
    public ServedCertificate? Served { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id, CancellationToken ct)
    {
        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        State = await db.LoadRoutingAsync(ct);
        if (State.Hosts.Find(h => h.Id == id) is not { } host)
            return NotFound();

        Host = host;
        Uploaded = host.CertificateSource == CertificateSource.Uploaded ? State.Certificate(host.CertificateId) : null;
        Competing = [.. State.CompetingCertificates(host)];

        var served = host.Enabled ? traefik.GetServedCertificateAsync(host.PrimaryHostname, ct) : Task.FromResult<ServedCertificate?>(null);
        Status = HostStatus.For(host, await traefik.GetOurRoutersAsync(ct));
        Served = await served;
        return Page();
    }
}
