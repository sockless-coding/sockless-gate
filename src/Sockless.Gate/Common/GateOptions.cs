using System.ComponentModel.DataAnnotations;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Common;

public sealed class GateOptions
{
    /// <summary>Shared secret Traefik sends in the X-Gate-Key header.</summary>
    [Required, MinLength(24)]
    public string TraefikConfigKey { get; set; } = "";

    /// <summary>Needed once, to create the first Admin. Ignored as soon as a user exists.</summary>
    public string SetupCode { get; set; } = "";

    /// <summary>Data Protection keys. Losing them signs everyone out and makes stored private keys unreadable.</summary>
    [Required]
    public string KeysPath { get; set; } = "";

    /// <summary>
    /// Directory where uploaded certificates are written. It must be the top of Traefik's file-provider directory,
    /// because Traefik reads subdirectories but doesn't watch them.
    /// </summary>
    [Required]
    public string CertificatesPath { get; set; } = "";

    /// <summary>The same directory as Traefik sees it.</summary>
    [Required]
    public string CertificatesPathInTraefik { get; set; } = "/etc/traefik/dynamic";

    public string TraefikApiUrl { get; set; } = "http://traefik:8081";

    /// <summary>host:port used to see which certificate Traefik really serves.</summary>
    public string TraefikTlsEndpoint { get; set; } = "traefik:443";

    public string CrowdSecApiUrl { get; set; } = "http://crowdsec:8080";
    public string CrowdSecLogin { get; set; } = "gate";

    /// <summary>Password of Gate's CrowdSec login. Without it, bans and firewall rules are not shown.</summary>
    public string CrowdSecPassword { get; set; } = "";

    /// <summary>Traefik's JSON access log, the source of all statistics.</summary>
    public string AccessLogPath { get; set; } = "/var/log/traefik/access.log";

    /// <summary>ACME resolvers defined in traefik.yml. Names must match.</summary>
    public List<CertResolver> CertResolvers { get; set; } = [];

    /// <summary>Hostnames that can't be assigned to a host, such as the one this UI uses.</summary>
    public List<string> ReservedHostnames { get; set; } = [];
    public List<string> ReservedBackends { get; set; } = ["gate", "traefik", "crowdsec", "db"];

    /// <summary>Networks a reverse proxy may forward client addresses from.</summary>
    public List<string> TrustedProxies { get; set; } = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

    public OidcOptions Oidc { get; set; } = new();

    public RoutingLimits Limits => new(CertResolvers, ReservedHostnames, ReservedBackends);
}

/// <summary>Sign-in through an OpenID Connect provider, next to local accounts. Off without an authority.</summary>
public sealed class OidcOptions
{
    public string Authority { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";

    /// <summary>What the provider is called on the sign-in page.</summary>
    public string Label { get; set; } = "single sign-on";
    public string Scopes { get; set; } = "openid profile";
    public string NameClaim { get; set; } = "preferred_username";

    /// <summary>The claim that lists groups or roles. Its values are compared with the three below.</summary>
    public string RoleClaim { get; set; } = "groups";
    public string AdminGroup { get; set; } = "";
    public string OperatorGroup { get; set; } = "";
    public string ViewerGroup { get; set; } = "";

    public bool IsOn => Authority != "";

    public bool IsValid => !IsOn || (Uri.TryCreate(Authority, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.IsLoopback)
        && ClientId != "" && NameClaim != "" && RoleClaim != "" && $"{AdminGroup}{OperatorGroup}{ViewerGroup}" != "");

    /// <summary>The highest role any of the groups gives, or null for no access.</summary>
    public Role? RoleFor(IReadOnlyCollection<string> groups)
    {
        bool Has(string group) => group != "" && groups.Contains(group, StringComparer.Ordinal);
        return Has(AdminGroup) ? Role.Admin : Has(OperatorGroup) ? Role.Operator : Has(ViewerGroup) ? Role.Viewer : null;
    }
}
