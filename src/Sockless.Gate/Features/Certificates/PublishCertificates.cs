using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;

namespace Sockless.Gate.Features.Certificates;

/// <summary>
/// Writes the uploaded certificates that are in use to the volume Traefik's file provider watches. Traefik only
/// accepts certificates from that provider, and this way private keys never pass through the config endpoint.
/// The issuer for Gate's own address goes the same way, so that gate.yml doesn't have to name one.
/// On any problem the files are left as they are.
/// </summary>
public sealed class PublishCertificates(
    IServiceScopeFactory scopes, DatabaseStartup database, CertificateVault vault, IOptions<GateOptions> options, ILogger<PublishCertificates> logger)
    : BackgroundService
{
    public const string ConfigFile = "certificates.yml";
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
                logger.LogError(e, "Certificates could not be published; the existing files are kept");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }

    public async Task PublishAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        var state = await db.LoadRoutingAsync(ct);
        if (!await db.HasCertificateChoicesAsync(state, ct))
            return;

        var directory = options.Value.CertificatesPath;
        Directory.CreateDirectory(directory);

        // Names contain the thumbprint: a replaced certificate gets new files, so Traefik sees a changed config.
        var files = state.CertificatesInUse().OrderBy(c => c.Id)
            .Select(c => (Certificate: c, Name: $"{c.Id:N}-{c.Thumbprint[..16].ToLowerInvariant()}")).ToList();

        foreach (var (certificate, name) in files)
        {
            await WriteAsync($"{name}.crt", () => certificate.ChainPem, ct);
            await WriteAsync($"{name}.key", () => vault.KeyPem(certificate), ct);
        }

        // JSON is valid YAML. The config goes last, when everything it refers to exists.
        var inTraefik = options.Value.CertificatesPathInTraefik.TrimEnd('/');
        var sections = new Dictionary<string, object>();
        if (files.Count > 0)
            sections["tls"] = new { certificates = files.Select(f => new { certFile = $"{inTraefik}/{f.Name}.crt", keyFile = $"{inTraefik}/{f.Name}.key" }) };
        if (state.Settings.OwnIssuer is { } issuer && options.Value.OwnHostname is not "" and var hostname)
            sections["http"] = OwnCertificateRequest(hostname, issuer);
        var config = sections.Count == 0 ? "# No uploaded certificates are in use.\n" : JsonSerializer.Serialize(sections);
        var configPath = Path.Combine(directory, ConfigFile);
        if (!File.Exists(configPath) || await File.ReadAllTextAsync(configPath, ct) != config)
        {
            await ReplaceAsync(configPath, config, ct);
            logger.LogInformation("Published {Count} uploaded certificate(s) to Traefik", files.Count);
            return; // leftovers are removed on the next round, once Traefik has had time to switch
        }

        var keep = files.SelectMany(f => new[] { $"{f.Name}.crt", $"{f.Name}.key" }).ToHashSet();
        foreach (var old in Directory.EnumerateFiles(directory).Where(f => Path.GetExtension(f) is ".crt" or ".key" or ".tmp" && !keep.Contains(Path.GetFileName(f))))
            File.Delete(old);

        async Task WriteAsync(string name, Func<string> content, CancellationToken token)
        {
            var path = Path.Combine(directory, name);
            if (!File.Exists(path))
                await ReplaceAsync(path, content(), token);
        }
    }

    /// <summary>
    /// Traefik requests certificates for the names in routers. This one exists only for that and serves nothing: the
    /// route to the UI is in gate.yml and works whatever is chosen here.
    /// </summary>
    private static object OwnCertificateRequest(string hostname, string issuer) => new
    {
        routers = new Dictionary<string, object>
        {
            ["gate-certificate"] = new
            {
                rule = $"Host(`{hostname}`) && Path(`/.well-known/sockless-gate-certificate`)",
                entryPoints = new[] { "admin" }, middlewares = new[] { "lan-only" }, service = "noop@internal", tls = new { certResolver = issuer },
            },
        },
    };

    private static async Task ReplaceAsync(string path, string content, CancellationToken ct)
    {
        var temporary = $"{path}.tmp";
        File.Delete(temporary);
        var create = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
            create.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite; // Traefik runs as root and can still read it
        await using (var writer = new StreamWriter(temporary, create))
            await writer.WriteAsync(content.AsMemory(), ct);
        File.Move(temporary, path, overwrite: true);
    }
}
