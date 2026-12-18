using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Traefik;

namespace Sockless.Gate.Features.Certificates;

[Authorize(Capabilities.View)]
public sealed class ListCertificatesModel(GateDbContext db, TraefikApi traefik, IOptions<GateOptions> options) : PageModel
{
    public sealed record AcmeHost(ProxyHost Host, string Resolver, ServedCertificate? Served);

    public RoutingState State { get; private set; } = null!;
    public List<AcmeHost> Automatic { get; private set; } = [];
    public bool HasResolvers => options.Value.CertResolvers.Count > 0;

    public async Task OnGetAsync(CancellationToken ct)
    {
        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        State = await db.LoadRoutingAsync(ct);
        var labels = options.Value.CertResolvers.ToDictionary(r => r.Name, r => r.Label);
        Automatic = [.. await Task.WhenAll(State.Hosts.Where(h => h.Enabled && h.CertificateSource == CertificateSource.Acme).Select(async h =>
            new AcmeHost(h, labels.GetValueOrDefault(h.AcmeResolver!, h.AcmeResolver!), await traefik.GetServedCertificateAsync(h.PrimaryHostname, ct))))];
    }

    public static (string Label, string Tone) Expiry(DateTimeOffset notAfter)
    {
        var days = (int)Math.Floor((notAfter - DateTimeOffset.UtcNow).TotalDays);
        return days < 0 ? ("Expired", "danger") : days < Certificate.WarningPeriod.TotalDays ? ($"{days} days left", "warning") : ("Valid", "success");
    }
}
