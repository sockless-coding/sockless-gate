using System.Security.Cryptography;
using System.Text;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.TraefikConfig;

public static class TraefikConfigGenerator
{
    // Defined in deploy/traefik/dynamic/middlewares.yml, so they survive a Gate outage.
    public const string LanOnly = "lan-only@file";

    /// <summary>Shows the maintenance page to everyone outside the local network.</summary>
    public const string Maintenance = "maintenance@file";
    public const string GeoEnrich = "geo-enrich@file";
    public const string SecureHeaders = "secure-headers@file";
    public static readonly string[] WafMiddlewares =
        [.. from level in Enum.GetValues<FirewallLevel>() from outage in Enum.GetValues<OutageAction>() select Waf(level, outage)];

    /// <summary>The header CrowdSec takes rule exceptions from. The plain WAF middlewares remove it first.</summary>
    public const string RulesOffHeader = "X-Gate-Rules-Off";
    public const string ClearRulesOff = "clear-rules-off@file";
    public static readonly string[] WafWithExceptions = [.. WafMiddlewares.Select(WithExceptions)];
    public static readonly string[] FileMiddlewares = [.. WafMiddlewares, .. WafWithExceptions, ClearRulesOff, LanOnly, Maintenance, GeoEnrich, SecureHeaders];

    /// <summary>Stands in for the backend of a redirect. It belongs to Traefik and only answers "418".</summary>
    private const string NoService = "noop@internal";

    /// <summary>Not published, and always there because Gate reads Traefik's API through it.</summary>
    private const string InternalEntryPoint = "control";
    private const string Nobody = "gate-nobody";

    /// <summary>No visitor can have this address.</summary>
    private const string NoAddress = "255.255.255.255/32";

    private const string CompressName = "gate-compress";
    private const string InsecureTransport = "gate-skip-verify";

    public static string Waf(FirewallLevel level, OutageAction outage) => level switch
    {
        FirewallLevel.Standard => "waf",
        FirewallLevel.Strict => "waf-strict",
        FirewallLevel.StrictNextcloud => "waf-strict-nextcloud",
        FirewallLevel.StandardTryStrict => "waf-try-strict",
        FirewallLevel.StandardTryStrictNextcloud => "waf-try-strict-nextcloud",
        _ => throw new ArgumentOutOfRangeException(nameof(level)),
    } + (outage == OutageAction.Serve ? "-serve-on-outage@file" : "@file");

    private static string WithExceptions(string waf) => waf.Replace("@file", "-with-exceptions@file");

    public static TraefikDocument Generate(RoutingState state)
    {
        SortedDictionary<string, Router> routers = new(StringComparer.Ordinal);
        SortedDictionary<string, Service> services = new(StringComparer.Ordinal);
        SortedDictionary<string, Middleware> middlewares = new(StringComparer.Ordinal)
        {
            // Always present, so the document is never empty, not even after the last host is removed.
            [CompressName] = new(Compress: new(["zstd", "br", "gzip"])),
        };
        var skipVerify = false;

        foreach (var host in state.Hosts.Where(h => h.Enabled))
        {
            var hostRule = string.Join(" || ", host.Hostnames.Select(name => $"Host(`{name}`)"));
            AddRouter(host.RouterName, hostRule, host.RedirectTo is null ? host.BackendUrl : null, host.SkipBackendTlsVerify, host, host.PolicyAt(state.Now), host.RateLimit, signIn: true, strip: null);

            foreach (var route in host.Routes)
            {
                // A path must not match its neighbours: /api should cover /api and /api/x, but not /apix.
                var path = route.PathPrefix;
                AddRouter(route.RouterName(host), $"({hostRule}) && (Path(`{path}`) || PathPrefix(`{path}/`))", route.BackendUrl,
                    route.SkipBackendTlsVerify, host, route.AccessPolicyId ?? host.PolicyAt(state.Now), route.RateLimit ?? host.RateLimit, !route.SkipSignIn, route.StripPrefix ? path : null);
            }
        }

        return new(new(
            routers.Count > 0 ? routers : null,
            services.Count > 0 ? services : null,
            middlewares,
            skipVerify ? new() { [InsecureTransport] = new(true) } : null), Checks(state));

        void AddRouter(string name, string rule, string? backend, bool insecureBackend, ProxyHost host, Guid policyId, RateLimit limit, bool signIn, string? strip)
        {
            List<string> chain = [];
            var policy = state.Policy(policyId) ?? throw new InvalidOperationException($"Host '{host.Name}' refers to a missing access policy.");

            if (policy.Kind == AccessKind.LanOnly)
            {
                chain.Add(LanOnly);
            }
            else
            {
                if (host.InMaintenance(state.Now))
                    chain.Add(Maintenance);
                chain.Add(GeoEnrich);
                if (policy.IsGeo)
                {
                    // One middleware per distinct rule, so identical policies share an instance. It must follow GeoEnrich.
                    var ranges = policy.RangesAt(state.Now);
                    var geo = GeoName(policy, ranges);
                    middlewares.TryAdd(geo, GeoMiddleware(policy, ranges));
                    chain.Add(geo);
                }
            }

            if (limit != RateLimit.Off)
            {
                // Before the WAF, which takes more work. Traefik counts separately for every router that uses it.
                var (average, seconds, burst) = limit.Numbers();
                var limiter = $"gate-limit-{limit.ToString().ToLowerInvariant()}";
                middlewares.TryAdd(limiter, new(RateLimit: new(average, $"{seconds}s", burst, new(new(64)))));
                chain.Add(limiter);
            }

            if (host.WafEnabled)
            {
                var waf = Waf(host.FirewallLevel, state.CrowdSecOutage(host));
                if (host.Exceptions.Count == 0)
                {
                    chain.Add(waf);
                }
                else
                {
                    // Set right before the inspection, replacing whatever the visitor sent, and removed right after it.
                    var rules = $"{host.RouterName}-rules-off";
                    middlewares.TryAdd(rules, new(Headers: new(new() { [RulesOffHeader] = string.Join(',', host.Exceptions.Select(e => $"{e.Rule}|{e.PathPrefix}")) })));
                    chain.AddRange([rules, WithExceptions(waf), ClearRulesOff]);
                }
            }

            if (host.SecureHeaders) chain.Add(SecureHeaders);
            if (host.Compress) chain.Add(CompressName);
            if (host.SignInServiceId is { } id)
            {
                // A path without sign-in needs the first part too: the backend believes these headers on every path.
                var service = state.SignInService(id) ?? throw new InvalidOperationException($"Host '{host.Name}' refers to a missing sign-in service.");
                if (service.ResponseHeaders.Count > 0)
                {
                    middlewares.TryAdd($"sign-in-{id:N}-clean", new(Headers: new(service.SpoofableHeaders().Distinct(StringComparer.OrdinalIgnoreCase).ToDictionary(h => h, _ => ""))));
                    chain.Add($"sign-in-{id:N}-clean");
                }

                if (signIn)
                {
                    middlewares.TryAdd($"sign-in-{id:N}", new(ForwardAuth: new(service.Address, service.ResponseHeaders.Count == 0 ? null : [.. service.ResponseHeaders])));
                    chain.Add($"sign-in-{id:N}");
                }
            }

            if (strip is not null)
            {
                middlewares[$"{name}-strip"] = new(StripPrefix: new([strip]));
                chain.Add($"{name}-strip");
            }

            if (backend is null)
            {
                middlewares[$"{name}-redirect"] = new(RedirectRegex: Redirect(host));
                routers[name] = new(rule, ["websecure"], NoService, [.. chain, $"{name}-redirect"], Tls(host));
                return;
            }

            skipVerify |= insecureBackend;
            services[name] = new(new([new(backend.TrimEnd('/'))], insecureBackend ? InsecureTransport : null));
            routers[name] = new(rule, ["websecure"], name, [.. chain], Tls(host));
        }
    }

    /// <summary>
    /// Makes Traefik try each backend. These services are separate from the ones that serve visitors, because Traefik takes
    /// a service offline when its check fails. It only checks services that a router uses, so each has one that refuses everyone.
    /// </summary>
    private static TcpSection? Checks(RoutingState state)
    {
        var checks = BackendCheck.For(state.Hosts.Where(h => h.Enabled));
        return checks.Count == 0 ? null : new(
            new(checks.ToDictionary(c => c.Name, c => new TcpRouter($"HostSNI(`{c.Name}.invalid`)", [InternalEntryPoint], c.Name, [Nobody], new(true))), StringComparer.Ordinal),
            new(checks.ToDictionary(c => c.Name, c => new TcpService(new([new(c.Address)], new("60s", "5s")))), StringComparer.Ordinal),
            new(StringComparer.Ordinal) { [Nobody] = new(new([NoAddress])) });
    }

    private static RedirectRegex Redirect(ProxyHost host)
    {
        var target = host.RedirectTo!.Replace("$", "$$"); // Traefik would read $1 as a part of the match
        return host.RedirectKeepsPath
            ? new("^https?://[^/]+(/.*)?$", target.TrimEnd('/') + "${1}", host.RedirectPermanent)
            : new("^.*$", target, host.RedirectPermanent);
    }

    /// <summary>Always explicit. An uploaded certificate needs an empty section; Traefik then selects it by server name.</summary>
    private static RouterTls Tls(ProxyHost host)
    {
        if (host.CertificateSource == CertificateSource.Uploaded)
            return new();
        if (!host.AcmeWildcard)
            return new(host.AcmeResolver);

        var wildcards = host.Hostnames.Select(name => $"*.{name[(name.IndexOf('.') + 1)..]}").Distinct();
        return new(host.AcmeResolver, [.. wildcards.Select(w => new TlsDomain(w))]);
    }

    /// <summary>Says everything that differs between two geo middlewares, because policies with the same name share one.</summary>
    private static string GeoName(AccessPolicy policy, List<string> ranges)
    {
        var name = $"geo-{(policy.Kind == AccessKind.AllowCountries ? "allow" : "block")}-{string.Join('-', policy.Countries).ToLowerInvariant()}";
        return ranges.Count == 0
            ? name
            : $"{name}-{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join(',', ranges))))[..16]}";
    }

    private static Middleware GeoMiddleware(AccessPolicy policy, List<string> ranges)
    {
        var allow = policy.Kind == AccessKind.AllowCountries;
        string[] countries = [.. policy.Countries];
        return new(Plugin: new(new(
            Mode: "block", CountryHeader: "X-IPCountry", LogStatusDetailHeader: "X-Geoblock-Decision", IpHeaders: ["x-real-ip"],
            AllowPrivate: true, BanIfError: true, DefaultAllow: !allow,
            AllowedCountries: allow ? countries : null, BlockedCountries: allow ? null : countries,
            AllowedIpBlocks: ranges.Count == 0 ? null : [.. ranges])));
    }

    private static bool SetsRulesOff(HttpSection http, string middleware) =>
        http.Middlewares.GetValueOrDefault(middleware)?.Headers?.CustomRequestHeaders.ContainsKey(RulesOffHeader) == true;

    /// <summary>Last check before anything is served. It looks only at the result, so it also catches generator bugs.</summary>
    public static List<string> Check(TraefikDocument document)
    {
        var problems = new List<string>();
        var http = document.Http;
        foreach (var (name, router) in http.Routers ?? [])
        {
            var accepting = Array.FindIndex(router.Middlewares, WafWithExceptions.Contains);
            if (accepting == 0 || (accepting > 0 && !SetsRulesOff(http, router.Middlewares[accepting - 1])))
                problems.Add($"Router {name} would let visitors switch off firewall rules.");
            if (accepting < 0 && !router.Middlewares.Any(WafMiddlewares.Contains) && !router.Middlewares.Contains(LanOnly))
                problems.Add($"Router {name} has neither the WAF nor the LAN-only middleware.");
            foreach (var middleware in router.Middlewares.Where(m => !FileMiddlewares.Contains(m) && !http.Middlewares.ContainsKey(m)))
                problems.Add($"Router {name} uses the unknown middleware {middleware}.");
            if (router.Service == NoService ? http.Middlewares.GetValueOrDefault(router.Middlewares[^1])?.RedirectRegex is null : http.Services?.ContainsKey(router.Service) != true)
                problems.Add($"Router {name} uses the unknown service {router.Service}.");
        }

        foreach (var rule in (http.Routers ?? []).GroupBy(r => r.Value.Rule).Where(g => g.Count() > 1))
            problems.Add($"Several routers share the rule {rule.Key}.");
        foreach (var (name, router) in document.Tcp?.Routers ?? [])
            if (router.EntryPoints is not [InternalEntryPoint] || router.Middlewares is not [Nobody] || document.Tcp!.Middlewares.GetValueOrDefault(Nobody)?.IpAllowList.SourceRange is not [NoAddress])
                problems.Add($"The check {name} would let someone reach a backend.");
        return problems;
    }
}
