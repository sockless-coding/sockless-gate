using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Traefik;

namespace Sockless.Gate.Features.Hosts;

[Authorize(Capabilities.View)]
public sealed class ListHostsModel(GateDbContext db, TraefikApi traefik) : PageModel
{
    public sealed record Row(ProxyHost Host, AccessPolicy Policy, string Certificate, HostStatus Status);

    public List<Row> Rows { get; private set; } = [];
    public DateTimeOffset Now { get; private set; }
    public bool TraefikReachable { get; private set; }

    /// <summary>Routers Traefik still has from us although no host asks for them.</summary>
    public List<string> Stale { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        var state = await db.LoadRoutingAsync(ct);
        var routers = await traefik.GetOurRoutersAsync(ct);
        TraefikReachable = routers is not null;
        Now = state.Now;

        foreach (var host in state.Hosts)
            Rows.Add(new(host, state.PolicyNow(host)!,
                host.CertificateSource == CertificateSource.Uploaded ? state.Certificate(host.CertificateId)!.Name : $"ACME ({host.AcmeResolver})",
                HostStatus.For(host, routers)));

        var known = state.Hosts.SelectMany(h => h.Routes.Select(r => r.RouterName(h)).Append(h.RouterName)).ToHashSet();
        Stale = routers is null ? [] : [.. routers.Keys.Where(name => !known.Contains(name))];
    }
}
