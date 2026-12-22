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

    /// <summary>CrowdSec's counters, which tell how many requests it could not try Strict on.</summary>
    public string CrowdSecMetricsUrl { get; set; } = "http://crowdsec:6060/metrics";
    public string CrowdSecLogin { get; set; } = "gate";

    /// <summary>Password of Gate's CrowdSec login. Without it, bans and firewall rules are not shown.</summary>
    public string CrowdSecPassword { get; set; } = "";

    /// <summary>Traefik's JSON access log, the source of all statistics.</summary>
    public string AccessLogPath { get; set; } = "/var/log/traefik/access.log";

    /// <summary>ACME resolvers defined in traefik.yml. Only read once, to take them over as certificate issuers.</summary>
    public List<CertResolver> CertResolvers { get; set; } = [];

    /// <summary>Settings for Traefik that it reads at startup, such as certificate issuers. Empty when Traefik can't take them.</summary>
    public string TraefikSettingsPath { get; set; } = "";

    /// <summary>What the script in Traefik's container reports back.</summary>
    public string TraefikStatusPath { get; set; } = "";

    /// <summary>The same for CrowdSec, which gets the firewall rules made here.</summary>
    public string CrowdSecSettingsPath { get; set; } = "";
    public string CrowdSecStatusPath { get; set; } = "";

    /// <summary>Hostnames that can't be assigned to a host, such as the one this UI uses.</summary>
    public List<string> ReservedHostnames { get; set; } = [];

    /// <summary>The address of this UI, GATE_HOSTNAME in .env.</summary>
    public string OwnHostname => ReservedHostnames.FirstOrDefault() ?? "";
    public List<string> ReservedBackends { get; set; } = ["gate", "traefik", "crowdsec", "db", "pages"];

    /// <summary>Networks a reverse proxy may forward client addresses from.</summary>
    public List<string> TrustedProxies { get; set; } = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

    public OidcOptions Oidc { get; set; } = new();
    public ActiveDirectoryOptions ActiveDirectory { get; set; } = new();

    public RoutingLimits Limits => new(ReservedHostnames, ReservedBackends);
}

/// <summary>A resolver as older installations list it in Gate__CertResolvers.</summary>
public sealed record CertResolver
{
    public string Name { get; set; } = "";
    public string Label { get; set; } = "";
    public bool Wildcard { get; set; }
}

/// <summary>Which groups elsewhere give which role here.</summary>
public abstract class RoleGroups
{
    public string AdminGroup { get; set; } = "";
    public string OperatorGroup { get; set; } = "";
    public string ViewerGroup { get; set; } = "";

    public string[] Groups => [.. ((string[])[AdminGroup, OperatorGroup, ViewerGroup]).Where(g => g != "").Distinct()];

    /// <summary>The highest role any of the groups gives, or null for no access.</summary>
    public Role? RoleFor(IReadOnlyCollection<string> groups)
    {
        bool Has(string group) => group != "" && groups.Contains(group, StringComparer.Ordinal);
        return Has(AdminGroup) ? Role.Admin : Has(OperatorGroup) ? Role.Operator : Has(ViewerGroup) ? Role.Viewer : null;
    }
}

/// <summary>Sign-in with an Active Directory account, on the same page as local accounts. Off without a domain.</summary>
public sealed class ActiveDirectoryOptions : RoleGroups
{
    /// <summary>The DNS name of the domain, such as corp.example.com.</summary>
    public string Domain { get; set; } = "";

    /// <summary>The short name people put before a backslash. Normally the first part of the domain.</summary>
    public string ShortName { get => field == "" ? Domain.Split('.')[0] : field; set; } = "";

    /// <summary>Names of domain controllers as in their certificates, separated by spaces. The next one is used when one is down.</summary>
    public string Servers { get; set; } = "";
    public string Label { get; set; } = "Active Directory";

    public bool IsOn => Domain != "";
    public bool IsValid => !IsOn || (Uri.CheckHostName(Domain) == UriHostNameType.Dns && Groups.Length > 0 && Controllers is { Length: > 0 } all && all.All(c => c.Port is > 0 and < 65536));

    public (string Server, int Port)[] Controllers => [.. Servers.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries)
        .Select(s => s.Split(':') is [var host, var port] ? (host, int.TryParse(port, out var number) ? number : 0) : (s, 636))];

    /// <summary>Accepts name, name@domain and DOMAIN\name. Returns the bare name, or null when it names another domain.</summary>
    public string? AccountFrom(string text)
    {
        text = text.Trim();
        if (text.Split('\\') is [var before, var account])
            return Same(before, ShortName) || Same(before, Domain) ? account : null;
        var at = text.LastIndexOf('@');
        return at < 0 ? text : Same(text[(at + 1)..], Domain) ? text[..at] : null;
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}

/// <summary>Sign-in through an OpenID Connect provider, next to local accounts. Off without an authority.</summary>
public sealed class OidcOptions : RoleGroups
{
    public string Authority { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";

    /// <summary>What the provider is called on the sign-in page.</summary>
    public string Label { get; set; } = "single sign-on";
    public string Scopes { get; set; } = "openid profile";
    public string NameClaim { get; set; } = "preferred_username";

    /// <summary>The claim that lists groups or roles. Its values are compared with the three groups.</summary>
    public string RoleClaim { get; set; } = "groups";

    public bool IsOn => Authority != "";

    public bool IsValid => !IsOn || (Uri.TryCreate(Authority, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.IsLoopback)
        && ClientId != "" && NameClaim != "" && RoleClaim != "" && Groups.Length > 0);
}
