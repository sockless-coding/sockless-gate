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

    /// <summary>Sends visitors to this address instead of serving the backend, which is then empty. Path routes still work.</summary>
    public string? RedirectTo { get; set; }

    /// <summary>Adds the path and query the visitor asked for.</summary>
    public bool RedirectKeepsPath { get; set; } = true;

    /// <summary>Browsers remember a permanent redirect, so it is hard to take back.</summary>
    public bool RedirectPermanent { get; set; }
    public bool Enabled { get; set; } = true;

    /// <summary>Visitors from outside get a page that says so. The local network still reaches the site, to work on it.</summary>
    public bool Maintenance { get; set; }

    /// <summary>When maintenance ends by itself. Null means that someone ends it.</summary>
    public DateTimeOffset? MaintenanceUntil { get; set; }

    public Guid AccessPolicyId { get; set; } = AccessPolicy.PublicId;

    /// <summary>Applies instead of the normal policy until the time below, also to paths without a policy of their own.</summary>
    public Guid? TemporaryPolicyId { get; set; }
    public DateTimeOffset? TemporaryPolicyUntil { get; set; }

    /// <summary>Visitors sign in there first. Null means the site is open to everyone the access policy lets in.</summary>
    public Guid? SignInServiceId { get; set; }
    public bool WafEnabled { get; set; } = true;
    public FirewallLevel FirewallLevel { get; set; }

    /// <summary>Null means the general setting applies.</summary>
    public OutageAction? CrowdSecOutage { get; set; }
    public RateLimit RateLimit { get; set; }
    public bool SecureHeaders { get; set; } = true;
    public bool Compress { get; set; }

    public CertificateSource CertificateSource { get; set; }
    public string? AcmeResolver { get; set; }

    /// <summary>Ask ACME for *.parent instead of one certificate per hostname.</summary>
    public bool AcmeWildcard { get; set; }
    public Guid? CertificateId { get; set; }

    public List<HostRoute> Routes { get; set; } = [];
    public List<RuleException> Exceptions { get; set; } = [];

    public string Destination => RedirectTo is null ? BackendUrl : $"→ {RedirectTo}{(RedirectKeepsPath ? "/…" : "")}";
    public string PrimaryHostname => Hostnames[0];
    public string RouterName => $"{PrimaryHostname.Replace('.', '-')}-{Id.ToString("N")[..8]}";

    public bool HasTemporaryPolicy(DateTimeOffset now) => TemporaryPolicyId is not null && TemporaryPolicyUntil > now;

    /// <summary>The policy that applies at this moment.</summary>
    public Guid PolicyAt(DateTimeOffset now) => HasTemporaryPolicy(now) ? TemporaryPolicyId!.Value : AccessPolicyId;
    public bool InMaintenance(DateTimeOffset now) => Maintenance && !(MaintenanceUntil <= now);

    /// <summary>Forgets what is over. It had no effect any more, so this only tidies up.</summary>
    public bool RemoveEnded(DateTimeOffset now)
    {
        var (policy, maintenance) = (TemporaryPolicyId is not null && !HasTemporaryPolicy(now), Maintenance && !InMaintenance(now));
        if (policy)
            (TemporaryPolicyId, TemporaryPolicyUntil) = (null, null);
        if (maintenance)
            (Maintenance, MaintenanceUntil) = (false, null);
        return policy || maintenance;
    }

    public object Snapshot() => new
    {
        Id, Name, Hostnames, BackendUrl, SkipBackendTlsVerify, RedirectTo, RedirectKeepsPath, RedirectPermanent, Enabled, Maintenance, MaintenanceUntil, AccessPolicyId, TemporaryPolicyId, TemporaryPolicyUntil, SignInServiceId, WafEnabled, FirewallLevel = FirewallLevel.ToString(), CrowdSecOutage = CrowdSecOutage?.ToString(), RateLimit = RateLimit.ToString(), SecureHeaders, Compress,
        CertificateSource = CertificateSource.ToString(), AcmeResolver, AcmeWildcard, CertificateId,
        Routes = Routes.Select(r => r.Snapshot()).ToArray(),
        Exceptions = Exceptions.Select(e => e.Snapshot()).ToArray(),
    };
}

/// <summary>Sends one path of a host somewhere else, optionally with stricter or looser access.</summary>
public sealed class HostRoute
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public Guid HostId { get; set; }
    public required string PathPrefix { get; set; }
    public required string BackendUrl { get; set; }
    public bool SkipBackendTlsVerify { get; set; }
    public bool StripPrefix { get; set; }

    /// <summary>Null means the host's own access policy applies.</summary>
    public Guid? AccessPolicyId { get; set; }

    /// <summary>Null means the host's own limit applies. Either way the path counts by itself.</summary>
    public RateLimit? RateLimit { get; set; }

    /// <summary>Leaves this path open on a host with a sign-in service, for example for an app's own API.</summary>
    public bool SkipSignIn { get; set; }

    public string RouterName(ProxyHost host) => $"{host.RouterName}-{Id.ToString("N")[..8]}";

    public object Snapshot() => new { Id, PathPrefix, BackendUrl, SkipBackendTlsVerify, StripPrefix, AccessPolicyId, RateLimit = RateLimit?.ToString(), SkipSignIn };
}
