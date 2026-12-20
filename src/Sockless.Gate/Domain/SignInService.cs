using System.Text.RegularExpressions;

namespace Sockless.Gate.Domain;

/// <summary>
/// Something like Authelia or Authentik that asks visitors to sign in before they reach a host. Traefik sends it every
/// request without the content, and only lets the visitor through when it agrees. Its users have nothing to do with Gate's.
/// </summary>
public sealed partial class SignInService
{
    public const int MaxHeaders = 10;

    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Name { get; set; }

    /// <summary>Where Traefik asks, as seen from Traefik.</summary>
    public required string Address { get; set; }

    /// <summary>Headers of its answer that the backend gets, such as Remote-User.</summary>
    public List<string> ResponseHeaders { get; set; } = [];

    public object Snapshot() => new { Id, Name, Address, ResponseHeaders };

    /// <summary>A header about the request itself would let the service change where it goes or who sent it.</summary>
    public static bool IsAllowedHeader(string name) =>
        HeaderPattern().IsMatch(name) && name.Count(c => c == '-') <= 4 && !ReservedHeader().IsMatch(name);

    /// <summary>
    /// The headers as a visitor could send them. Many backends read Remote_User and Remote-User as the same header, and
    /// Traefik only replaces the exact name.
    /// </summary>
    public IEnumerable<string> SpoofableHeaders() =>
        ResponseHeaders.SelectMany(name => name.Split('-') is var parts ? parts.Skip(1).Aggregate(
            (IEnumerable<string>)[parts[0]], (starts, part) => starts.SelectMany(s => (string[])[$"{s}-{part}", $"{s}_{part}", $"{s}.{part}"])) : []);

    [GeneratedRegex(@"^[A-Za-z0-9]+(-[A-Za-z0-9]+)*\z")]
    private static partial Regex HeaderPattern();

    [GeneratedRegex(@"^(host|connection|upgrade|te|trailer|transfer-encoding|content-.*|x-forwarded-.*|x-real-ip|x-gate-.*|x-ipcountry|x-geoblock-.*)\z", RegexOptions.IgnoreCase)]
    private static partial Regex ReservedHeader();
}
