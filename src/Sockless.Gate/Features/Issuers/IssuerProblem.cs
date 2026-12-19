using System.Text.RegularExpressions;

namespace Sockless.Gate.Features.Issuers;

/// <summary>An error from Traefik's log about getting a certificate.</summary>
public sealed partial record IssuerProblem(string Issuer, string At, string Domains, string Message)
{
    private const int MaxLength = 600;

    /// <summary>The newest problem for each issuer and set of names. Secrets are removed, in case a provider repeats one.</summary>
    public static List<IssuerProblem> Read(IEnumerable<string> lines, IReadOnlyCollection<string> secrets) =>
        [.. lines.Select(line => Parse(line, secrets)).OfType<IssuerProblem>().Reverse().DistinctBy(p => (p.Issuer, p.Domains))];

    private static IssuerProblem? Parse(string line, IReadOnlyCollection<string> secrets)
    {
        if (IssuerPattern().Match(line) is not { Success: true } issuer || ErrorPattern().Match(line) is not { Success: true } error)
            return null;
        var message = (error.Groups[1].Success ? error.Groups[1] : error.Groups[2]).Value.Replace("\\\"", "\"").Replace("\\n", " ");
        foreach (var secret in secrets.Where(s => s.Length >= 4).OrderByDescending(s => s.Length))
            message = message.Replace(secret, "[hidden]", StringComparison.Ordinal).Replace(Uri.EscapeDataString(secret), "[hidden]", StringComparison.Ordinal);
        return new(issuer.Groups[1].Value, TimePattern().Match(line).Value, DomainsPattern().Match(line).Groups[1].Value.Replace("\"", "").Replace(",", ", "),
            message.Length > MaxLength ? message[..MaxLength] + "…" : message);
    }

    [GeneratedRegex(@"providerName=([a-z0-9-]+)\.acme\b")]
    private static partial Regex IssuerPattern();

    [GeneratedRegex("""\berror="((?:[^"\\]|\\.)*)"|\berror=(\S+)""")]
    private static partial Regex ErrorPattern();

    [GeneratedRegex(@"\bdomains=\[([^\]]*)\]")]
    private static partial Regex DomainsPattern();

    [GeneratedRegex(@"^\S+")]
    private static partial Regex TimePattern();
}
