using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Issuers;

/// <summary>
/// Hands the certificate issuers to Traefik, which only reads them at startup: deploy/traefik/run.sh adds them to
/// traefik.yml and restarts Traefik. Tokens go into files of their own and never pass through the config endpoint.
/// </summary>
public sealed class PublishIssuers(
    IServiceScopeFactory scopes, DatabaseStartup database, SecretVault vault, [FromKeyedServices(ServiceSettings.Traefik)] ServiceSettings traefik, ILogger<PublishIssuers> logger)
    : BackgroundService
{
    /// <summary>Where the script puts the files before Traefik starts.</summary>
    internal const string FolderInTraefik = "/run/gate-settings";
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await database.Ready.WaitAsync(ct);
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try
            {
                await PublishAsync(ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogError(e, "Certificate issuers could not be published; Traefik keeps the ones it has");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }

    public async Task PublishAsync(CancellationToken ct)
    {
        if (!traefik.IsAvailable)
            return;

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        var state = new RoutingState
        {
            Issuers = await db.Issuers.AsNoTracking().OrderBy(i => i.Name).ToListAsync(ct),
            DnsAccounts = await db.DnsAccounts.AsNoTracking().ToListAsync(ct),
        };
        if (await traefik.PublishAsync(Files(state, vault), ct))
            logger.LogInformation("Published {Count} certificate issuer(s); Traefik restarts to read them", state.Issuers.Count);
    }

    /// <summary>Nothing until every issuer is complete, so that Traefik never loses one it still gets from traefik.yml.</summary>
    internal static Dictionary<string, string> Files(RoutingState state, SecretVault vault)
    {
        var files = new Dictionary<string, string>();
        if (state.Issuers.Count == 0 || !state.ManagesIssuers)
            return files;

        var resolvers = new SortedDictionary<string, object>(StringComparer.Ordinal);
        foreach (var issuer in state.Issuers)
        {
            var acme = new Dictionary<string, object> { ["email"] = issuer.Email, ["storage"] = $"/acme/{issuer.Storage}", ["caServer"] = issuer.CaServer };
            if (issuer.CaCertificates != "")
            {
                files[$"ca-{issuer.Name}.pem"] = issuer.CaCertificates;
                acme["caCertificates"] = new[] { $"{FolderInTraefik}/ca-{issuer.Name}.pem" };
            }

            if (issuer.EabKeyId != "")
                acme["eab"] = new { kid = issuer.EabKeyId, hmacEncoded = vault.Reveal(issuer.ProtectedEabKey) };
            switch (issuer.Challenge)
            {
                case AcmeChallenge.Http: acme["httpChallenge"] = new { entryPoint = "web" }; break;
                case AcmeChallenge.Tls: acme["tlsChallenge"] = new { }; break;
                default:
                    acme["dnsChallenge"] = new { provider = issuer.DnsProvider };
                    foreach (var (variable, value) in vault.RevealFields(state.DnsAccounts.Single(a => a.Provider == issuer.DnsProvider).ProtectedFields))
                        files[$"env-{variable}"] = value;
                    break;
            }

            resolvers[issuer.Name] = new { acme };
        }

        // JSON is valid YAML. One line, so that the script can add it to traefik.yml as it is.
        files["resolvers.yml"] = $"certificatesResolvers: {JsonSerializer.Serialize(resolvers)}\n";
        return files;
    }
}
