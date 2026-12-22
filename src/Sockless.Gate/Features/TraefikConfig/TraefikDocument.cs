using System.Text.Json.Serialization;

namespace Sockless.Gate.Features.TraefikConfig;

// The part of Traefik's dynamic configuration that Gate generates (Traefik v3.7). Null members are left out, because
// Traefik rejects empty sections.

public sealed record TraefikDocument(HttpSection Http, TcpSection? Tcp = null);

public sealed record HttpSection(
    SortedDictionary<string, Router>? Routers,
    SortedDictionary<string, Service>? Services,
    SortedDictionary<string, Middleware> Middlewares,
    SortedDictionary<string, ServersTransport>? ServersTransports);

public sealed record Router(string Rule, string[] EntryPoints, string Service, string[] Middlewares, RouterTls Tls);
public sealed record RouterTls(string? CertResolver = null, TlsDomain[]? Domains = null);
public sealed record TlsDomain(string Main);

public sealed record Service(LoadBalancer LoadBalancer);
public sealed record LoadBalancer(Server[] Servers, string? ServersTransport = null);
public sealed record Server(string Url);
public sealed record ServersTransport(bool InsecureSkipVerify);

/// <summary>Only for checking backends. No visitor's request comes through here.</summary>
public sealed record TcpSection(SortedDictionary<string, TcpRouter> Routers, SortedDictionary<string, TcpService> Services, SortedDictionary<string, TcpMiddleware> Middlewares);

public sealed record TcpRouter(string Rule, string[] EntryPoints, string Service, string[] Middlewares, TcpTls Tls);
public sealed record TcpTls(bool Passthrough);
public sealed record TcpService(TcpLoadBalancer LoadBalancer);
public sealed record TcpLoadBalancer(TcpServer[] Servers, TcpHealthCheck HealthCheck);
public sealed record TcpServer(string Address);
public sealed record TcpHealthCheck(string Interval, string Timeout);
public sealed record TcpMiddleware(IpAllowList IpAllowList);
public sealed record IpAllowList(string[] SourceRange);

public sealed record Middleware(Compress? Compress = null, StripPrefix? StripPrefix = null, PluginSection? Plugin = null, HeadersSection? Headers = null,
    RedirectRegex? RedirectRegex = null, RateLimitSection? RateLimit = null, ForwardAuth? ForwardAuth = null);
public sealed record ForwardAuth(string Address, string[]? AuthResponseHeaders);
public sealed record RateLimitSection(int Average, string Period, int Burst, SourceCriterion SourceCriterion);
public sealed record SourceCriterion(IpStrategy IpStrategy);
public sealed record IpStrategy([property: JsonPropertyName("ipv6Subnet")] int Ipv6Subnet);
public sealed record RedirectRegex(string Regex, string Replacement, bool Permanent);
public sealed record HeadersSection(Dictionary<string, string> CustomRequestHeaders);
public sealed record Compress(string[] Encodings);
public sealed record StripPrefix(string[] Prefixes);
public sealed record PluginSection(GeoBlock Geoblock);
public sealed record GeoBlock(
    string Mode, string CountryHeader, string LogStatusDetailHeader, string[] IpHeaders, bool AllowPrivate, bool BanIfError,
    bool DefaultAllow, string[]? AllowedCountries, string[]? BlockedCountries,
    [property: JsonPropertyName("allowedIPBlocks")] string[]? AllowedIpBlocks);
