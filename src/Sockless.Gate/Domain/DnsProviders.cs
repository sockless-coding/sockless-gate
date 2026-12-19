namespace Sockless.Gate.Domain;

/// <param name="Variable">What Traefik calls it.</param>
/// <param name="Secret">Never shown again after saving.</param>
public sealed record DnsField(string Variable, string Label, bool Secret = true, string Hint = "");

public sealed record DnsProvider(string Key, string Name, params DnsField[] Fields);

/// <summary>
/// DNS providers offered for the DNS challenge. Each was checked against Traefik 3.7.23, and 3.8.3 has the
/// same version of the DNS library (lego 5.10.3): it knows the name, and reads
/// exactly these fields from files. Route 53 is missing because that could not be confirmed for it.
/// </summary>
public static class DnsProviders
{
    public static readonly IReadOnlyList<DnsProvider> All =
    [
        new("cloudflare", "Cloudflare", new DnsField("CF_DNS_API_TOKEN", "API token", Hint: "With the permission Zone, DNS, Edit for only the zones you need.")),
        new("desec", "deSEC", new DnsField("DESEC_TOKEN", "Token")),
        new("digitalocean", "DigitalOcean", new DnsField("DO_AUTH_TOKEN", "API token")),
        new("dnsimple", "DNSimple", new DnsField("DNSIMPLE_OAUTH_TOKEN", "Account token")),
        new("domeneshop", "Domeneshop", new DnsField("DOMENESHOP_API_TOKEN", "API token"), new DnsField("DOMENESHOP_API_SECRET", "API secret")),
        new("duckdns", "Duck DNS", new DnsField("DUCKDNS_TOKEN", "Token")),
        new("gandiv5", "Gandi", new DnsField("GANDIV5_PERSONAL_ACCESS_TOKEN", "Personal access token")),
        new("glesys", "Glesys", new DnsField("GLESYS_API_USER", "API user", Secret: false), new DnsField("GLESYS_API_KEY", "API key")),
        new("godaddy", "GoDaddy", new DnsField("GODADDY_API_KEY", "API key"), new DnsField("GODADDY_API_SECRET", "API secret")),
        new("hetzner", "Hetzner", new DnsField("HETZNER_API_TOKEN", "API token")),
        new("infomaniak", "Infomaniak", new DnsField("INFOMANIAK_ACCESS_TOKEN", "Access token")),
        new("inwx", "INWX", new DnsField("INWX_USERNAME", "Username", Secret: false), new DnsField("INWX_PASSWORD", "Password")),
        new("ionos", "IONOS", new DnsField("IONOS_API_KEY", "API key", Hint: "Prefix and secret, with a dot between them.")),
        new("loopia", "Loopia", new DnsField("LOOPIA_API_USER", "API user", Secret: false, Hint: "Made in Loopia's customer zone, with the permissions addZoneRecord, getZoneRecords, removeZoneRecord and removeSubdomain. Not your normal login."), new DnsField("LOOPIA_API_PASSWORD", "API password")),
        new("namecheap", "Namecheap", new DnsField("NAMECHEAP_API_USER", "API user", Secret: false), new DnsField("NAMECHEAP_API_KEY", "API key")),
        new("netcup", "netcup", new DnsField("NETCUP_CUSTOMER_NUMBER", "Customer number", Secret: false), new DnsField("NETCUP_API_KEY", "API key"), new DnsField("NETCUP_API_PASSWORD", "API password")),
        new("ovh", "OVHcloud", new DnsField("OVH_ENDPOINT", "Endpoint", Secret: false, Hint: "Such as ovh-eu or ovh-ca."), new DnsField("OVH_APPLICATION_KEY", "Application key"),
            new DnsField("OVH_APPLICATION_SECRET", "Application secret"), new DnsField("OVH_CONSUMER_KEY", "Consumer key")),
        new("porkbun", "Porkbun", new DnsField("PORKBUN_API_KEY", "API key"), new DnsField("PORKBUN_SECRET_API_KEY", "Secret API key")),
        new("simply", "Simply.com", new DnsField("SIMPLY_API_KEY", "API key")),
    ];

    public static DnsProvider? Find(string? key) => All.FirstOrDefault(p => p.Key == key);
    public static string NameOf(string? key) => Find(key)?.Name ?? key ?? "";
}
