namespace Sockless.Gate.Domain;

public enum CertificateSource { Acme, Uploaded }

/// <summary>A site served by Traefik: its hostnames, default backend and protection.</summary>
public sealed class ProxyHost
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Name { get; set; }

    /// <summary>The first entry is the primary hostname; the rest are aliases.</summary>
    public required List<string> Hostnames { get; set; }
    public required string BackendUrl { get; set; }
    public bool SkipBackendTlsVerify { get; set; }
    public bool Enabled { get; set; } = true;

    public Guid AccessPolicyId { get; set; } = AccessPolicy.PublicId;
    public bool WafEnabled { get; set; } = true;
    public FirewallLevel FirewallLevel { get; set; }

    /// <summary>Null means the general setting applies.</summary>
    public OutageAction? CrowdSecOutage { get; set; }
    public bool SecureHeaders { get; set; } = true;
    public bool Compress { get; set; }

    public CertificateSource CertificateSource { get; set; }
    public string? AcmeResolver { get; set; }

    /// <summary>Ask ACME for *.parent instead of one certificate per hostname.</summary>
    public bool AcmeWildcard { get; set; }
    public Guid? CertificateId { get; set; }

    public List<HostRoute> Routes { get; set; } = [];
    public List<RuleException> Exceptions { get; set; } = [];

    public string PrimaryHostname => Hostnames[0];
    public string RouterName => $"{PrimaryHostname.Replace('.', '-')}-{Id.ToString("N")[..8]}";

    public object Snapshot() => new
    {
        Name, Hostnames, BackendUrl, SkipBackendTlsVerify, Enabled, AccessPolicyId, WafEnabled, FirewallLevel = FirewallLevel.ToString(), CrowdSecOutage = CrowdSecOutage?.ToString(), SecureHeaders, Compress,
        CertificateSource = CertificateSource.ToString(), AcmeResolver, AcmeWildcard, CertificateId,
        Routes = Routes.Select(r => r.Snapshot()).ToArray(),
        Exceptions = Exceptions.Select(e => e.Snapshot()).ToArray(),
    };
}

/// <summary>Sends one path of a host somewhere else, optionally with stricter or looser access.</summary>
public sealed class HostRoute
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public Guid HostId { get; init; }
    public required string PathPrefix { get; set; }
    public required string BackendUrl { get; set; }
    public bool SkipBackendTlsVerify { get; set; }
    public bool StripPrefix { get; set; }

    /// <summary>Null means the host's own access policy applies.</summary>
    public Guid? AccessPolicyId { get; set; }

    public string RouterName(ProxyHost host) => $"{host.RouterName}-{Id.ToString("N")[..8]}";

    public object Snapshot() => new { PathPrefix, BackendUrl, SkipBackendTlsVerify, StripPrefix, AccessPolicyId };
}
