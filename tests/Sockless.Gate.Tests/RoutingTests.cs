using System.Text.Json;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Hosts;
using Sockless.Gate.Features.TraefikConfig;

namespace Sockless.Gate.Tests;

public class RoutingTests
{
    private static readonly RoutingLimits Limits = new(["gate.example.com"], ["gate", "traefik", "pages"]);

    private static readonly AccessPolicy Public = new() { Id = AccessPolicy.PublicId, Name = "Public", Kind = AccessKind.Public };
    private static readonly AccessPolicy Lan = new() { Id = AccessPolicy.LanOnlyId, Name = "LAN only", Kind = AccessKind.LanOnly };
    private static readonly AccessPolicy Nordic = new() { Name = "Nordic", Kind = AccessKind.AllowCountries, Countries = ["DK", "SE"] };
    private static readonly AccessPolicy Blocked = new() { Name = "Blocked", Kind = AccessKind.BlockCountries, Countries = ["KP"] };

    private static ProxyHost Host(string hostname = "wiki.example.com", AccessPolicy? policy = null) => new()
    {
        Id = new("11111111-0000-0000-0000-000000000000"), Name = "Wiki", Hostnames = [hostname], BackendUrl = "http://192.0.2.40:8080",
        AccessPolicyId = (policy ?? Public).Id, AcmeResolver = "le",
    };

    private static RoutingState State(params ProxyHost[] hosts) => new()
    {
        Hosts = [.. hosts], Policies = [Public, Lan, Nordic, Blocked],
        Issuers = [new() { Name = "le", Label = "Let's Encrypt", Challenge = AcmeChallenge.Dns, InTraefikFile = true }, new() { Name = "corp", Label = "Company CA", InTraefikFile = true }],
    };

    private static string[] Problems(ProxyHost host, params AccessPolicy[] more)
    {
        var state = State(host);
        state.Policies.AddRange(more);
        return [.. state.Validate(Limits).Select(v => v.Message)];
    }

    [Fact]
    public void Generates_the_documented_structure()
    {
        var host = Host(policy: Nordic);
        host.Routes.Add(new()
        {
            Id = new("22222222-0000-0000-0000-000000000000"), HostId = host.Id, PathPrefix = "/admin", BackendUrl = "https://192.0.2.41:8443",
            SkipBackendTlsVerify = true, StripPrefix = true, AccessPolicyId = Lan.Id,
        });

        var actual = JsonSerializer.SerializeToNode(TraefikConfigGenerator.Generate(State(host)), GetConfig.Json)!;

        // Compared as normalised JSON, so a difference shows up as a readable line.
        var expected = System.Text.Json.Nodes.JsonNode.Parse("""
            {
              "http": {
                "routers": {
                  "wiki-example-com-11111111": {
                    "rule": "Host(`wiki.example.com`)",
                    "entryPoints": ["websecure"],
                    "service": "wiki-example-com-11111111",
                    "middlewares": ["geo-enrich@file", "geo-allow-dk-se", "waf@file", "secure-headers@file"],
                    "tls": { "certResolver": "le" }
                  },
                  "wiki-example-com-11111111-22222222": {
                    "rule": "(Host(`wiki.example.com`)) && (Path(`/admin`) || PathPrefix(`/admin/`))",
                    "entryPoints": ["websecure"],
                    "service": "wiki-example-com-11111111-22222222",
                    "middlewares": ["lan-only@file", "waf@file", "secure-headers@file", "wiki-example-com-11111111-22222222-strip"],
                    "tls": { "certResolver": "le" }
                  }
                },
                "services": {
                  "wiki-example-com-11111111": { "loadBalancer": { "servers": [{ "url": "http://192.0.2.40:8080" }] } },
                  "wiki-example-com-11111111-22222222": {
                    "loadBalancer": { "servers": [{ "url": "https://192.0.2.41:8443" }], "serversTransport": "gate-skip-verify" }
                  }
                },
                "middlewares": {
                  "gate-compress": { "compress": { "encodings": ["zstd", "br", "gzip"] } },
                  "geo-allow-dk-se": {
                    "plugin": {
                      "geoblock": {
                        "mode": "block",
                        "countryHeader": "X-IPCountry",
                        "logStatusDetailHeader": "X-Geoblock-Decision",
                        "ipHeaders": ["x-real-ip"],
                        "allowPrivate": true,
                        "banIfError": true,
                        "defaultAllow": false,
                        "allowedCountries": ["DK", "SE"]
                      }
                    }
                  },
                  "wiki-example-com-11111111-22222222-strip": { "stripPrefix": { "prefixes": ["/admin"] } }
                },
                "serversTransports": { "gate-skip-verify": { "insecureSkipVerify": true } }
              },
              "tcp": {
                "routers": {
                  "check-1049e2eb4b67d9b8": { "rule": "HostSNI(`check-1049e2eb4b67d9b8.invalid`)", "entryPoints": ["control"], "service": "check-1049e2eb4b67d9b8", "middlewares": ["gate-nobody"], "tls": { "passthrough": true } },
                  "check-e367d20468ff173c": { "rule": "HostSNI(`check-e367d20468ff173c.invalid`)", "entryPoints": ["control"], "service": "check-e367d20468ff173c", "middlewares": ["gate-nobody"], "tls": { "passthrough": true } }
                },
                "services": {
                  "check-1049e2eb4b67d9b8": { "loadBalancer": { "servers": [{ "address": "192.0.2.41:8443" }], "healthCheck": { "interval": "60s", "timeout": "5s" } } },
                  "check-e367d20468ff173c": { "loadBalancer": { "servers": [{ "address": "192.0.2.40:8080" }], "healthCheck": { "interval": "60s", "timeout": "5s" } } }
                },
                "middlewares": { "gate-nobody": { "ipAllowList": { "sourceRange": ["255.255.255.255/32"] } } }
              }
            }
            """)!;
        var indented = new JsonSerializerOptions(GetConfig.Json) { WriteIndented = true };
        Assert.Equal(expected.ToJsonString(indented), actual.ToJsonString(indented));
    }

    [Fact]
    public void Each_address_is_checked_once_and_apart_from_the_site()
    {
        var (first, second, off) = (Host(), Host("docs.example.com"), Host("off.example.com"));
        first.BackendUrl = "https://nas.example.com";
        first.Routes.Add(new() { HostId = first.Id, PathPrefix = "/api", BackendUrl = "http://[2001:db8::1]:8080/" });
        (second.Name, second.BackendUrl) = ("Docs", "https://NAS.example.com:443/");
        (off.Enabled, off.BackendUrl) = (false, "http://192.0.2.99");
        var redirect = Redirecting("https://new.example.com");

        var checks = BackendCheck.For([first, second, redirect]);
        Assert.Equal(["[2001:db8::1]:8080", "nas.example.com:443"], checks.Select(c => c.Address));
        Assert.Equal(["Wiki/api"], checks[0].Users);
        Assert.Equal(["Wiki", "Docs"], checks[1].Users);

        var document = TraefikConfigGenerator.Generate(State(first, second, off));
        Assert.Equal(checks.Select(c => c.Name).Order(StringComparer.Ordinal), document.Tcp!.Services.Keys);
        Assert.Null(TraefikConfigGenerator.Generate(State(off)).Tcp);
        Assert.Null(TraefikConfigGenerator.Generate(State(redirect)).Tcp);
    }

    [Fact]
    public void The_final_check_rejects_a_backend_check_that_lets_someone_in()
    {
        var document = TraefikConfigGenerator.Generate(State(Host()));
        Assert.Empty(TraefikConfigGenerator.Check(document));
        var tcp = document.Tcp!;
        var (name, router) = tcp.Routers.Single();
        foreach (var open in (TcpRouter[])[router with { Middlewares = [] }, router with { EntryPoints = ["websecure"] }, router with { EntryPoints = [] }])
        {
            tcp.Routers[name] = open;
            Assert.Contains("would let someone reach", Assert.Single(TraefikConfigGenerator.Check(document)));
        }

        tcp.Routers[name] = router;
        tcp.Middlewares["gate-nobody"] = new(new(["0.0.0.0/0"]));
        Assert.Contains("would let someone reach", Assert.Single(TraefikConfigGenerator.Check(document)));
    }

    [Fact]
    public void Identical_geo_rules_share_one_middleware_and_follow_the_lookup()
    {
        var copy = new AccessPolicy { Name = "Copy", Kind = AccessKind.AllowCountries, Countries = ["DK", "SE"] };
        var second = new ProxyHost { Name = "b", Hostnames = ["b.example.com"], BackendUrl = "http://192.0.2.1", AccessPolicyId = copy.Id, AcmeResolver = "le" };
        var state = State(Host(policy: Nordic), second);
        state.Policies.Add(copy);

        var http = TraefikConfigGenerator.Generate(state).Http;

        Assert.Single(http.Middlewares.Keys, k => k.StartsWith("geo-"));
        Assert.All(http.Routers!.Values, r => Assert.Equal([TraefikConfigGenerator.GeoEnrich, "geo-allow-dk-se"], r.Middlewares[..2]));
    }

    [Fact]
    public void Block_lists_let_other_countries_through()
    {
        var geo = TraefikConfigGenerator.Generate(State(Host(policy: Blocked))).Http.Middlewares["geo-block-kp"].Plugin!.Geoblock;
        Assert.True(geo.DefaultAllow);
        Assert.Equal(["KP"], geo.BlockedCountries!);
        Assert.Null(geo.AllowedCountries);
    }

    [Fact]
    public void Allowed_ranges_are_passed_on_and_get_a_middleware_of_their_own()
    {
        var office = new AccessPolicy { Name = "Office", Kind = AccessKind.AllowCountries, Countries = ["DK", "SE"], AllowedRanges = ["203.0.113.0/24"] };
        var second = new ProxyHost { Name = "b", Hostnames = ["b.example.com"], BackendUrl = "http://192.0.2.1", AccessPolicyId = office.Id, AcmeResolver = "le" };
        var state = State(Host(policy: Nordic), second);
        state.Policies.Add(office);
        var document = TraefikConfigGenerator.Generate(state);

        // Sharing one with Nordic would let the office into hosts that don't allow it.
        Assert.Empty(TraefikConfigGenerator.Check(document));
        Assert.Null(document.Http.Middlewares["geo-allow-dk-se"].Plugin!.Geoblock.AllowedIpBlocks);
        var own = Assert.Single(document.Http.Middlewares, m => m.Key.StartsWith("geo-allow-dk-se-"));
        Assert.Contains("\"allowedIPBlocks\":[\"203.0.113.0/24\"]", JsonSerializer.Serialize(own.Value, GetConfig.Json));
        Assert.Contains(own.Key, document.Http.Routers!.Values.Single(r => r.Rule.Contains("b.example.com")).Middlewares);
    }

    [Fact]
    public void Typed_addresses_become_ranges() =>
        Assert.Equal(["198.51.100.7/32", "2001:db8::/32", "203.0.112.0/23", "nonsense"],
            AddressRange.Parse("203.0.113.9/23, 198.51.100.7\r\n2001:DB8::1/32 198.51.100.7/32;nonsense"));

    [Theory]
    [InlineData("203.0.113.0/24", null)]
    [InlineData("2001:db8::/32", null)]
    [InlineData("office", "not an IP address")]
    [InlineData("203.0.113.0/33", "not an IP address")]
    [InlineData("203.0.113.0/", "not an IP address")]
    [InlineData("203.0.113", "not an IP address")]
    [InlineData("0203.0.113.1", "not an IP address")]
    [InlineData("::ffff:203.0.113.1", "not an IP address")]
    [InlineData("0.0.0.0/0", "too many")]
    [InlineData("::/0", "too many")]
    [InlineData("192.168.0.0/16", "local network")]
    [InlineData("172.20.0.0/16", "local network")]
    [InlineData("fd00::/8", "local network")]
    public void Allowed_ranges_are_checked(string typed, string? problem)
    {
        var policy = new AccessPolicy { Name = "Office", Kind = AccessKind.AllowCountries, Countries = ["SE"], AllowedRanges = AddressRange.Parse(typed) };
        var problems = Problems(Host(), policy);
        if (problem is null)
            Assert.Empty(problems);
        else
            Assert.Contains(problem, Assert.Single(problems));
    }

    [Fact]
    public void Disabled_hosts_are_left_out_but_the_document_is_never_empty()
    {
        var host = Host();
        host.Enabled = false;
        var http = TraefikConfigGenerator.Generate(State(host)).Http;
        Assert.Null(http.Routers);
        Assert.NotEmpty(http.Middlewares);
    }

    [Fact]
    public void Wildcard_and_uploaded_certificates_set_tls_explicitly()
    {
        var host = Host("a.example.com");
        host.Hostnames.Add("b.example.com");
        host.AcmeWildcard = true;
        RouterTls Tls() => TraefikConfigGenerator.Generate(State(host)).Http.Routers!.Values.Single().Tls;
        Assert.Equal(["*.example.com"], Tls().Domains!.Select(d => d.Main));

        host.CertificateSource = CertificateSource.Uploaded;
        Assert.Equal("{}", JsonSerializer.Serialize(Tls(), GetConfig.Json));
    }

    [Fact]
    public void The_waf_is_required_unless_access_is_lan_only()
    {
        var host = Host();
        host.WafEnabled = false;
        Assert.Contains(Problems(host), p => p.Contains("WAF"));

        host.AccessPolicyId = Lan.Id;
        Assert.Empty(Problems(host));

        // A route may not open up a host that runs without the WAF.
        host.Routes.Add(new() { HostId = host.Id, PathPrefix = "/public", BackendUrl = "http://192.0.2.1", AccessPolicyId = Public.Id });
        Assert.Contains(Problems(host), p => p.Contains("WAF"));
    }

    [Theory]
    [InlineData(FirewallLevel.Standard, OutageAction.Block, null, "waf@file")]
    [InlineData(FirewallLevel.Standard, OutageAction.Serve, null, "waf-serve-on-outage@file")]
    [InlineData(FirewallLevel.Standard, OutageAction.Block, OutageAction.Serve, "waf-serve-on-outage@file")]
    [InlineData(FirewallLevel.Standard, OutageAction.Serve, OutageAction.Block, "waf@file")]
    [InlineData(FirewallLevel.Strict, OutageAction.Block, null, "waf-strict@file")]
    [InlineData(FirewallLevel.Strict, OutageAction.Serve, null, "waf-strict-serve-on-outage@file")]
    [InlineData(FirewallLevel.StrictNextcloud, OutageAction.Block, null, "waf-strict-nextcloud@file")]
    [InlineData(FirewallLevel.StandardTryStrict, OutageAction.Block, null, "waf-try-strict@file")]
    [InlineData(FirewallLevel.StandardTryStrictNextcloud, OutageAction.Serve, null, "waf-try-strict-nextcloud-serve-on-outage@file")]
    [InlineData(FirewallLevel.StrictNextcloud, OutageAction.Block, OutageAction.Serve, "waf-strict-nextcloud-serve-on-outage@file")]
    public void Firewall_level_and_outage_choice_pick_the_middleware(FirewallLevel level, OutageAction general, OutageAction? own, string expected)
    {
        var host = Host();
        (host.FirewallLevel, host.CrowdSecOutage) = (level, own);
        var document = TraefikConfigGenerator.Generate(new() { Settings = new() { CrowdSecOutage = general }, Hosts = [host], Policies = [Public] });

        Assert.Empty(TraefikConfigGenerator.Check(document));
        Assert.Equal(expected, Assert.Single(document.Http.Routers!.Values.Single().Middlewares, m => m.StartsWith("waf")));
    }

    [Fact]
    public void Every_file_middleware_exists_in_the_deployment()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory.FullName, "Sockless.Gate.slnx")))
            directory = directory.Parent!;
        var lines = File.ReadAllLines(Path.Combine(directory.FullName, "deploy/traefik/dynamic/middlewares.yml"));

        Assert.All(TraefikConfigGenerator.FileMiddlewares, name => Assert.Contains($"    {name.Replace("@file", "")}:", lines));
    }

    [Fact]
    public void The_final_check_rejects_unprotected_routers()
    {
        var document = TraefikConfigGenerator.Generate(State(Host()));
        var (name, router) = document.Http.Routers!.Single();
        document.Http.Routers![name] = router with { Middlewares = [TraefikConfigGenerator.GeoEnrich, "missing"] };

        var problems = TraefikConfigGenerator.Check(document);
        Assert.Contains(problems, p => p.Contains("neither the WAF"));
        Assert.Contains(problems, p => p.Contains("unknown middleware missing"));
    }

    [Theory]
    [InlineData("example")]
    [InlineData("*.example.com")]
    [InlineData("a`) || Host(`evil.example.com")]
    [InlineData("192.0.2.1")]
    [InlineData("gate.example.com")]
    [InlineData("wiki.example.com\n")]
    public void Bad_hostnames_are_rejected(string hostname) => Assert.NotEmpty(Problems(Host(hostname)));

    [Theory]
    [InlineData("ftp://192.0.2.1")]
    [InlineData("http://user:pass@192.0.2.1")]
    [InlineData("http://192.0.2.1/path")]
    [InlineData("http://gate:8080")]
    [InlineData("http://pages:8080")]
    [InlineData("http://TRAEFIK:8081")]
    [InlineData("http://127.0.0.1:8080")]
    [InlineData("http://localhost")]
    [InlineData("http://0.0.0.0")]
    [InlineData("nonsense")]
    public void Bad_backends_are_rejected(string url)
    {
        var host = Host();
        host.BackendUrl = url;
        Assert.NotEmpty(Problems(host));
    }

    [Fact]
    public void Rate_limits_come_before_the_firewall_and_paths_can_have_their_own()
    {
        var host = Host();
        host.RateLimit = RateLimit.Normal;
        host.Routes.Add(new() { HostId = host.Id, PathPrefix = "/login", BackendUrl = "http://192.0.2.1", RateLimit = RateLimit.SignIn });
        host.Routes.Add(new() { HostId = host.Id, PathPrefix = "/api", BackendUrl = "http://192.0.2.1", RateLimit = RateLimit.Off });
        host.Routes.Add(new() { HostId = host.Id, PathPrefix = "/same", BackendUrl = "http://192.0.2.1" });
        var document = TraefikConfigGenerator.Generate(State(host));
        Assert.Empty(TraefikConfigGenerator.Check(document));

        string? LimitOf(string path) => document.Http.Routers!.Values.Single(r => r.Rule.EndsWith(path)).Middlewares.SingleOrDefault(m => m.StartsWith("gate-limit-"));
        Assert.Equal("gate-limit-signin", LimitOf("`/login/`))"));
        Assert.Null(LimitOf("`/api/`))"));
        Assert.Equal("gate-limit-normal", LimitOf("`/same/`))"));
        Assert.Equal(["geo-enrich@file", "gate-limit-normal", "waf@file"], document.Http.Routers![host.RouterName].Middlewares[..3]);
        Assert.Equal("""{"rateLimit":{"average":10,"period":"60s","burst":10,"sourceCriterion":{"ipStrategy":{"ipv6Subnet":64}}}}""",
            JsonSerializer.Serialize(document.Http.Middlewares["gate-limit-signin"], GetConfig.Json));
    }

    [Fact]
    public void Maintenance_comes_first_and_leaves_the_protection_in_place()
    {
        var host = Host(policy: Nordic);
        host.Maintenance = true;
        host.Routes.Add(new() { HostId = host.Id, PathPrefix = "/lan", BackendUrl = "http://192.0.2.1", AccessPolicyId = Lan.Id });
        Assert.Empty(Problems(host));
        var document = TraefikConfigGenerator.Generate(State(host));
        Assert.Empty(TraefikConfigGenerator.Check(document));
        Assert.Equal(["maintenance@file", "geo-enrich@file", "geo-allow-dk-se", "waf@file"], document.Http.Routers![host.RouterName].Middlewares[..4]);
        Assert.Equal("lan-only@file", document.Http.Routers[host.Routes[0].RouterName(host)].Middlewares[0]); // not told to outsiders

        host.AccessPolicyId = Lan.Id;
        Assert.Contains("maintenance page", Assert.Single(Problems(host)));
    }

    private static ProxyHost Redirecting(string target, bool keepsPath = true)
    {
        var host = Host();
        (host.BackendUrl, host.RedirectTo, host.RedirectKeepsPath) = ("", target, keepsPath);
        return host;
    }

    [Fact]
    public void A_redirect_needs_no_backend_and_keeps_its_protection()
    {
        var host = Redirecting("https://new.example.com/a$1");
        host.Routes.Add(new() { HostId = host.Id, PathPrefix = "/api", BackendUrl = "http://192.0.2.1" });
        Assert.Empty(Problems(host));
        var document = TraefikConfigGenerator.Generate(State(host));
        Assert.Empty(TraefikConfigGenerator.Check(document));

        var router = document.Http.Routers![host.RouterName];
        Assert.Equal("noop@internal", router.Service);
        Assert.Contains("waf@file", router.Middlewares);
        Assert.Equal($"{host.RouterName}-redirect", router.Middlewares[^1]);
        Assert.Equal(new("^https?://[^/]+(/.*)?$", "https://new.example.com/a$$1${1}", false), document.Http.Middlewares[router.Middlewares[^1]].RedirectRegex);
        Assert.Single(document.Http.Services!); // only the path route has a backend

        host.RedirectKeepsPath = false;
        Assert.Equal("^.*$", TraefikConfigGenerator.Generate(State(host)).Http.Middlewares[$"{host.RouterName}-redirect"].RedirectRegex!.Regex);

        document.Http.Routers![host.RouterName] = router with { Middlewares = router.Middlewares[..^1] };
        Assert.Contains(TraefikConfigGenerator.Check(document), p => p.Contains("unknown service"));
    }

    [Theory]
    [InlineData("https://new.example.com", true, null)]
    [InlineData("https://new.example.com/page?x=1", false, null)]
    [InlineData("https://new.example.com/page?x=1", true, "question mark")]
    [InlineData("https://WIKI.example.com/other", true, "in circles")]
    [InlineData("ftp://new.example.com", true, "Enter the address")]
    [InlineData("https://user:pass@new.example.com", true, "Enter the address")]
    [InlineData("https://new.example.com/#top", true, "Enter the address")]
    [InlineData("https://new.example.com/a b", true, "Enter the address")]
    [InlineData("nonsense", true, "Enter the address")]
    public void Redirect_addresses_are_checked(string target, bool keepsPath, string? problem)
    {
        var problems = Problems(Redirecting(target, keepsPath));
        if (problem is null)
            Assert.Empty(problems);
        else
            Assert.Contains(problem, Assert.Single(problems));
    }

    [Theory]
    [InlineData(" new.example.com/ ", "https://new.example.com")]
    [InlineData("http://New.example.com:8080/Page/", "http://new.example.com:8080/Page/")]
    [InlineData("Bücher.example.com/ä?q=ö", "https://xn--bcher-kva.example.com/%C3%A4?q=%C3%B6")]
    public void Redirect_addresses_are_tidied_up(string typed, string expected) => Assert.Equal(expected, HostInput.NormalizeRedirect(typed));

    [Theory]
    [InlineData("/")]
    [InlineData("/api/")]
    [InlineData("api")]
    [InlineData("/a`)")]
    public void Bad_paths_are_rejected(string path)
    {
        var host = Host();
        host.Routes.Add(new() { HostId = host.Id, PathPrefix = path, BackendUrl = "http://192.0.2.1" });
        Assert.NotEmpty(Problems(host));
    }

    [Fact]
    public void A_hostname_belongs_to_one_host()
    {
        var second = new ProxyHost { Name = "b", Hostnames = ["b.example.com", "wiki.example.com"], BackendUrl = "http://192.0.2.1", AcmeResolver = "le" };
        Assert.Equal(2, State(Host(), second).Validate(Limits).Count(v => v.Message.Contains("more than once")));
    }

    [Fact]
    public void Wildcards_need_a_dns_resolver()
    {
        var host = Host();
        (host.AcmeResolver, host.AcmeWildcard) = ("corp", true);
        Assert.Contains(Problems(host), p => p.Contains("wildcard"));
    }

    [Theory]
    [InlineData("*.example.com", "a.example.com", true)]
    [InlineData("*.example.com", "a.b.example.com", false)]
    [InlineData("*.example.com", "example.com", false)]
    [InlineData("Example.com", "example.com", true)]
    public void Certificate_names_match_like_in_browsers(string pattern, string hostname, bool expected) =>
        Assert.Equal(expected, Certificate.DnsNameMatches(pattern, hostname));

    [Fact]
    public void Hostnames_are_tidied_up() =>
        Assert.Equal(["wiki.example.com", "b.example.com", "xn--bcher-kva.example.com"],
            HostInput.ParseHostnames("https://Wiki.example.com/start\nb.example.com., Bücher.example.com b.example.com"));
}
