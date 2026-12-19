namespace Sockless.Gate.Domain;

/// <summary>What happens to a site with the WAF on while CrowdSec can't be reached.</summary>
public enum OutageAction
{
    /// <summary>Visitors are refused, so nothing gets through uninspected.</summary>
    Block,

    /// <summary>The site stays up. Requests aren't inspected, but bans that Traefik already knows still apply.</summary>
    Serve,
}

/// <summary>Defaults for all hosts. There is exactly one row.</summary>
public sealed class RoutingSettings
{
    public const int OnlyId = 1;

    public int Id { get; init; } = OnlyId;
    public OutageAction CrowdSecOutage { get; set; } = OutageAction.Block;

    /// <summary>The resolvers in Gate__CertResolvers are taken over once, so that a removed one doesn't come back.</summary>
    public bool IssuersTakenOver { get; set; }

    public object Snapshot() => new { CrowdSecOutage = CrowdSecOutage.ToString() };
}
