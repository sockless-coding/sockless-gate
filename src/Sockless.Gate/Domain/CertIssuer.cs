using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sockless.Gate.Domain;

/// <summary>How an issuer checks that a hostname is ours.</summary>
public enum AcmeChallenge
{
    /// <summary>The issuer fetches a file from port 80.</summary>
    Http,

    /// <summary>The issuer connects to port 443.</summary>
    Tls,

    /// <summary>Traefik adds a DNS record. The only one that works for LAN-only sites and wildcards.</summary>
    Dns,
}

/// <summary>Where Traefik gets automatic certificates. Traefik calls this a certificate resolver.</summary>
public sealed partial class CertIssuer
{
    public const string LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory";
    public const string LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory";

    public Guid Id { get; init; } = Guid.NewGuid();

    /// <summary>Traefik's name for it. Hosts refer to this, so it never changes.</summary>
    public required string Name { get; init; }
    public required string Label { get; set; }
    public AcmeChallenge Challenge { get; set; }

    /// <summary>A key in <see cref="DnsProviders"/>, for the DNS challenge.</summary>
    public string? DnsProvider { get; set; }
    public string Email { get; set; } = "";
    public string CaServer { get; set; } = LetsEncrypt;

    /// <summary>Root certificates to trust when the issuer's own HTTPS certificate is private.</summary>
    public string CaCertificates { get; set; } = "";

    /// <summary>File in Traefik's /acme volume with the account and the certificates.</summary>
    public string Storage { get; set; } = "";

    /// <summary>External account binding, for issuers that require one.</summary>
    public string EabKeyId { get; set; } = "";

    /// <summary>Encrypted with Data Protection.</summary>
    public string ProtectedEabKey { get; set; } = "";

    /// <summary>Still defined in traefik.yml, as before Gate could manage these. Only its name, label and challenge are known.</summary>
    public bool InTraefikFile { get; set; }

    public bool CanIssueWildcards => Challenge == AcmeChallenge.Dns;

    /// <summary>
    /// Traefik keeps using stored certificates until they expire, also after switching from a test issuer to the real
    /// one. Another issuer therefore gets another file.
    /// </summary>
    public void MoveTo(string caServer)
    {
        if (Storage == "")
            Storage = $"{Name}.json";
        else if (caServer != CaServer)
            Storage = $"{Name}-{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(caServer)))[..8]}.json";
        CaServer = caServer;
    }

    public object Snapshot() => new
    {
        Name, Label, Challenge = Challenge.ToString(), DnsProvider, Email, CaServer, Storage, EabKeyId,
        HasCaCertificates = CaCertificates != "", InTraefikFile,
    };

    public static bool IsValidName(string name) => NamePattern().IsMatch(name);
    public static bool IsValidStorage(string file) => StoragePattern().IsMatch(file);

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?\z")]
    private static partial Regex NamePattern();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_-]{0,60}\.json\z")]
    private static partial Regex StoragePattern();
}

/// <summary>The login at a DNS provider. Traefik can use one per provider, so issuers share it.</summary>
public sealed class DnsAccount
{
    public required string Provider { get; init; }

    /// <summary>The fields as JSON, encrypted with Data Protection.</summary>
    public string ProtectedFields { get; set; } = "";
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}
