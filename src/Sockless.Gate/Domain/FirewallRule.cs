using System.Text.RegularExpressions;

namespace Sockless.Gate.Domain;

/// <summary>The part of a request that a condition looks at.</summary>
public enum RulePart { Path, QueryValue, FormValue, Header, Method }

public enum RuleMatch { Contains, Equals, StartsWith, EndsWith, Regex }

/// <param name="Header">The name of the header, when the part is one.</param>
public sealed record RuleCondition(RulePart Part, RuleMatch Match, string Value, string Header = "");

/// <summary>A firewall rule made here. It refuses requests that meet all its conditions.</summary>
public sealed partial class FirewallRule
{
    public const int MaxRules = 100, MaxConditions = 4, MaxValueLength = 500;

    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Name { get; set; }
    public bool Enabled { get; set; } = true;
    public List<RuleCondition> Conditions { get; set; } = [];

    /// <summary>The hosts it applies to. Empty means all.</summary>
    public List<Guid> HostIds { get; set; } = [];

    /// <summary>What CrowdSec calls it, without its prefix.</summary>
    public string ShortName => $"custom-{Id:N}";

    public object Snapshot() => new
    {
        Id, Name, Enabled, HostIds,
        Conditions = Conditions.Select(c => new { Part = c.Part.ToString(), c.Header, Match = c.Match.ToString(), c.Value }).ToArray(),
    };

    public IEnumerable<(string Field, string Message)> Problems()
    {
        if (Name == "")
            yield return (nameof(Name), "Enter a name.");
        if (Conditions.Count == 0)
            yield return (nameof(Conditions), "A rule needs at least one condition.");
        if (Conditions.Count > MaxConditions)
            yield return (nameof(Conditions), $"A rule can have at most {MaxConditions} conditions.");
        foreach (var condition in Conditions)
        {
            if (condition.Part == RulePart.Header && !HeaderPattern().IsMatch(condition.Header))
                yield return (nameof(Conditions), $"'{condition.Header}' is not the name of a header.");
            if (condition.Value is "" or { Length: > MaxValueLength })
                yield return (nameof(Conditions), $"Enter what to look for, at most {MaxValueLength} characters.");
            // CrowdSec turns a rule into a line of another language, where these have a meaning.
            else if (condition.Value.Any(char.IsControl) || condition.Value.Contains('"') || condition.Value.Contains("%{", StringComparison.Ordinal))
                yield return (nameof(Conditions), "A value can't contain \", %{ or a line break. In a regular expression, write \\x22 for \".");
            else if (condition.Match == RuleMatch.Regex && !IsRegex(condition.Value))
                yield return (nameof(Conditions), $"'{condition.Value}' is not a regular expression that the firewall supports. It has no look-around or back-references.");
        }
    }

    /// <summary>.NET's engine without backtracking supports about the same as Go's, which CrowdSec uses.</summary>
    private static bool IsRegex(string pattern)
    {
        try
        {
            _ = new Regex(pattern, RegexOptions.NonBacktracking);
            return true;
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z")]
    private static partial Regex HeaderPattern();
}
