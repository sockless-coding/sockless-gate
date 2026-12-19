using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Issuers;

/// <summary>Where Traefik gets automatic certificates, the DNS logins it uses, and what went wrong.</summary>
[Authorize(Capabilities.ManageServices)]
public sealed class ListIssuersModel(
    GateDbContext db, SecretVault vault, IOptions<GateOptions> options, [FromKeyedServices(ServiceSettings.Traefik)] ServiceSettings traefik) : PageModel
{
    public RoutingState State { get; private set; } = null!;
    public List<IssuerProblem> Problems { get; private set; } = [];
    public ServiceStatus? Traefik { get; private set; }
    public string Wanted { get; private set; } = "";
    public bool IsAvailable => traefik.IsAvailable;
    public string OwnIssuer => options.Value.OwnCertResolver;

    public async Task OnGetAsync(CancellationToken ct)
    {
        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        State = await db.LoadRoutingAsync(ct);
        (Traefik, Wanted) = (traefik.Read(), await traefik.WantedAsync(ct));
        var secrets = State.DnsAccounts.SelectMany(a => vault.RevealFields(a.ProtectedFields).Values).Concat(State.Issuers.Select(i => vault.Reveal(i.ProtectedEabKey))).ToList();
        Problems = IssuerProblem.Read(traefik.ReadErrors(), secrets);
    }

    public static string NameOf(string caServer) => caServer switch
    {
        CertIssuer.LetsEncrypt => "Let's Encrypt",
        CertIssuer.LetsEncryptStaging => "Let's Encrypt, test certificates",
        _ => Uri.TryCreate(caServer, UriKind.Absolute, out var uri) ? uri.Host : caServer,
    };
}
