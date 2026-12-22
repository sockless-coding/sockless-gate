using System.Security.Cryptography;
using System.Text;

namespace Sockless.Gate.Domain;

/// <summary>An address that Traefik tries to connect to now and then, to know whether something answers there.</summary>
/// <param name="Users">What it serves: host names, with the path for path routes.</param>
public sealed record BackendCheck(string Address, IReadOnlyList<string> Users)
{
    /// <summary>Safe in a Traefik name and a hostname, whatever the address looks like.</summary>
    public string Name { get; } = $"check-{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Address)))[..16]}";

    /// <summary>One for each address, because several hosts often share one.</summary>
    public static List<BackendCheck> For(IEnumerable<ProxyHost> hosts) =>
    [
        .. hosts.SelectMany(host => host.Routes.Select(r => (Url: r.BackendUrl, User: host.Name + r.PathPrefix))
                .Prepend((Url: host.RedirectTo is null ? host.BackendUrl : "", User: host.Name)))
            .Where(b => b.Url != "")
            .GroupBy(b => AddressOf(new(b.Url)), b => b.User)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => new BackendCheck(g.Key, [.. g])),
    ];

    /// <summary>With the port, also when the URL leaves it out.</summary>
    private static string AddressOf(Uri url) => $"{(url.HostNameType == UriHostNameType.IPv6 ? url.Host : url.IdnHost)}:{url.Port}";
}
