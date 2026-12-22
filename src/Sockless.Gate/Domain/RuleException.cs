using System.Text.RegularExpressions;

namespace Sockless.Gate.Domain;

/// <summary>Switches off one firewall rule for a host, or for one path of it, because it refuses normal use.</summary>
public sealed partial class RuleException
{
    /// <summary>The list travels in a request header, so it has to stay short.</summary>
    public const int MaxPerHost = 30;

    public Guid Id { get; init; } = Guid.NewGuid();
    public Guid HostId { get; set; }

    /// <summary>An OWASP rule number, or the full name of a CrowdSec rule.</summary>
    public required string Rule { get; set; }

    /// <summary>Empty means the whole host.</summary>
    public string PathPrefix { get; set; } = "";
    public string Description { get; set; } = "";

    public string ShortRule => Rule.Replace(CrowdSecPrefix, "");

    /// <summary>A path covers itself and everything below it, not its neighbours. CrowdSec decides the same way.</summary>
    public bool Covers(string rule, string path) =>
        Rule == rule && (PathPrefix == "" || path == PathPrefix || path.StartsWith(PathPrefix + "/", StringComparison.Ordinal));

    public object Snapshot() => new { Id, Rule, PathPrefix, Description };

    private const string CrowdSecPrefix = "crowdsecurity/";

    /// <summary>
    /// Only rules that look for one kind of attack. The ones that prepare the inspection or add up the score would
    /// switch off the whole firewall.
    /// </summary>
    public static bool IsAllowed(string rule) => OwaspRule().IsMatch(rule) || CrowdSecRule().IsMatch(rule);

    /// <summary>Accepts rules as Gate shows them, separated by commas or spaces.</summary>
    public static List<string> Parse(string? text) =>
        [.. (text ?? "").Split([',', ' ', ';', '\n', '\r', '\t', '[', ']'], StringSplitOptions.RemoveEmptyEntries)
            .Select(rule => ShortCrowdSecRule().IsMatch(rule) ? CrowdSecPrefix + rule : rule).Distinct()];

    /// <summary>Finds the rules in the text of a blocked request, such as "Script Tag Vector [941110] in ARGS.text".</summary>
    public static List<(string Rule, string Description)> FromText(string? text) =>
        [.. (text ?? "").Split("; ").Select(part => Described().Match(part)).Where(m => m.Success)
            .Select(m => (Rule: Parse(m.Groups[2].Value).FirstOrDefault() ?? "", Description: m.Groups[1].Value.Trim()))
            .Where(r => IsAllowed(r.Rule)).DistinctBy(r => r.Rule)];

    [GeneratedRegex(@"^9(1[1-9]|2[0-9]|3[0-9]|4[0-8])[0-9]{3}\z")]
    private static partial Regex OwaspRule();

    [GeneratedRegex(@"^crowdsecurity/(vpatch|generic)-[A-Za-z0-9_-]{1,80}\z")]
    private static partial Regex CrowdSecRule();

    [GeneratedRegex(@"^(vpatch|generic)-")]
    private static partial Regex ShortCrowdSecRule();

    [GeneratedRegex(@"^(.*)\[([A-Za-z0-9_-]+)\]")]
    private static partial Regex Described();
}
