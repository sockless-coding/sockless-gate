namespace Sockless.Gate.Domain;

/// <summary>An uploaded certificate. ACME certificates belong to Traefik and are not stored here.</summary>
public sealed class Certificate
{
    /// <summary>How long before expiry we start warning.</summary>
    public static readonly TimeSpan WarningPeriod = TimeSpan.FromDays(30);

    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Name { get; set; }
    public string Subject { get; set; } = "";
    public string Issuer { get; set; } = "";
    public string Thumbprint { get; set; } = "";
    public List<string> DnsNames { get; set; } = [];
    public DateTimeOffset NotBefore { get; set; }
    public DateTimeOffset NotAfter { get; set; }

    /// <summary>Leaf first, then intermediates.</summary>
    public string ChainPem { get; set; } = "";
    public int ChainLength { get; set; }

    /// <summary>PKCS#8 private key, encrypted with Data Protection.</summary>
    public string ProtectedKey { get; set; } = "";
    public DateTimeOffset UploadedAt { get; set; } = DateTimeOffset.UtcNow;

    public bool Covers(string hostname) => DnsNames.Any(name => DnsNameMatches(name, hostname));

    public bool ExpiresSoon(DateTimeOffset now) => NotAfter - now < WarningPeriod;

    /// <summary>A wildcard covers exactly one label: *.example.com matches a.example.com, not a.b.example.com.</summary>
    public static bool DnsNameMatches(string pattern, string hostname)
    {
        if (!pattern.StartsWith("*.", StringComparison.Ordinal))
            return string.Equals(pattern, hostname, StringComparison.OrdinalIgnoreCase);

        var dot = hostname.IndexOf('.');
        return dot > 0 && string.Equals(pattern[2..], hostname[(dot + 1)..], StringComparison.OrdinalIgnoreCase);
    }

    public object Snapshot() => new { Name, Subject, Issuer, Thumbprint, DnsNames, NotBefore, NotAfter };
}
