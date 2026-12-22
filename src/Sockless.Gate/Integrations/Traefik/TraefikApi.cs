using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;

namespace Sockless.Gate.Integrations.Traefik;

/// <summary>A router as Traefik reports it. Status is enabled, warning or disabled.</summary>
public sealed record TraefikRouter(string Name, string Status, string[]? Error);

public sealed record ServedCertificate(string Subject, string Issuer, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string Thumbprint)
{
    /// <summary>What Traefik made up itself, because it has no certificate for the name.</summary>
    public bool IsPlaceholder => Subject == "TRAEFIK DEFAULT CERT";
}

/// <summary>Reads Traefik's state. Failures return null: a status page must never depend on Traefik being up.</summary>
public sealed class TraefikApi(HttpClient http, IOptions<GateOptions> options, ILogger<TraefikApi> logger)
{
    /// <summary>Routers that came from this app, keyed by name without the @http suffix.</summary>
    public async Task<IReadOnlyDictionary<string, TraefikRouter>?> GetOurRoutersAsync(CancellationToken ct) =>
        (await GetAllAsync<TraefikRouter>("api/http/routers", ct))?.Where(r => r.Name.EndsWith("@http", StringComparison.Ordinal)).ToDictionary(r => r.Name[..^5]);

    /// <summary>
    /// Whether Traefik could connect, for every address it checks. After a change of the config, and after a start, it says
    /// yes until its next check.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, bool>?> GetBackendsAsync(CancellationToken ct) =>
        (await GetAllAsync<CheckedService>("api/tcp/services", ct))?.Where(s => s.Name.EndsWith("@http", StringComparison.Ordinal))
            .SelectMany(s => s.ServerStatus ?? []).DistinctBy(s => s.Key).ToDictionary(s => s.Key, s => s.Value != "DOWN");

    private sealed record CheckedService(string Name, Dictionary<string, string>? ServerStatus);

    private async Task<List<T>?> GetAllAsync<T>(string path, CancellationToken ct)
    {
        try
        {
            List<T> all = [];
            for (var page = 1; ; page++)
            {
                using var response = await http.GetAsync($"{path}?per_page=100&page={page}", ct);
                response.EnsureSuccessStatusCode();
                all.AddRange(await response.Content.ReadFromJsonAsync<T[]>(ct) ?? []);

                // Traefik answers with the next page number, which is 1 again on the last page.
                if (!response.Headers.TryGetValues("X-Next-Page", out var next) || next.First() != (page + 1).ToString())
                    return all;
            }
        }
        catch (Exception e) when (e is HttpRequestException or JsonException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            logger.LogWarning("Could not read Traefik's API: {Message}", e.Message);
            return null;
        }
    }

    /// <summary>Connects like a browser would and reports the certificate Traefik presents for a hostname.</summary>
    public async Task<ServedCertificate?> GetServedCertificateAsync(string hostname, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            var endpoint = options.Value.TraefikTlsEndpoint;
            var colon = endpoint.LastIndexOf(':');
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(endpoint[..colon], int.Parse(endpoint[(colon + 1)..]), timeout.Token);

            // Validation is off on purpose: this only displays the certificate, including bad ones. Nothing is sent.
            await using var tls = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = hostname }, timeout.Token);
            if (tls.RemoteCertificate is not { } remote)
                return null;

            using var certificate = X509CertificateLoader.LoadCertificate(remote.GetRawCertData());
            // Current ACME certificates have no common name, only alternative names.
            var subject = certificate.GetNameInfo(X509NameType.SimpleName, false);
            if (string.IsNullOrEmpty(subject))
                subject = string.Join(", ", certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(e => e.EnumerateDnsNames()));
            return new(subject, certificate.GetNameInfo(X509NameType.SimpleName, true),
                certificate.NotBefore.ToUniversalTime(), certificate.NotAfter.ToUniversalTime(), certificate.Thumbprint);
        }
        catch (Exception e) when (e is SocketException or IOException or AuthenticationException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            logger.LogDebug("No certificate for {Hostname}: {Message}", hostname, e.Message);
            return null;
        }
    }
}
