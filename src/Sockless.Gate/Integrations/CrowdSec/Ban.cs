using System.Net;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Integrations.CrowdSec;

/// <param name="Scope">"Ip" or "Range".</param>
/// <param name="Value">The address or range.</param>
/// <param name="FromList">It comes from the community blocklist or another list, and was not decided on this server.</param>
public sealed record Ban(string Scope, string Value, string Reason, string Country, DateTimeOffset Since, DateTimeOffset Until, bool FromList)
{
    private static readonly Dictionary<string, string> Reasons = new()
    {
        ["crowdsecurity/appsec-vpatch"] = "Tried several known exploits",
        ["crowdsecurity/http-path-traversal-probing"] = "Path traversal attempts",
        ["crowdsecurity/http-xss-probbing"] = "Cross-site scripting attempts", // CrowdSec's spelling
        ["crowdsecurity/http-sqli-probbing-detection"] = "SQL injection attempts",
        ["crowdsecurity/http-probing"] = "Scanned for pages that don't exist",
        ["crowdsecurity/http-crawl-non_statics"] = "Crawled too fast",
        ["crowdsecurity/http-sensitive-files"] = "Looked for sensitive files",
        ["crowdsecurity/http-bad-user-agent"] = "Known attack tool",
        ["crowdsecurity/http-admin-interface-probing"] = "Looked for admin pages",
        ["crowdsecurity/http-generic-bf"] = "Many failed sign-ins",
        ["LePresidente/http-generic-401-bf"] = "Many failed sign-ins",
        ["LePresidente/http-generic-403-bf"] = "Many refused requests",
    };

    public bool Covers(IPAddress address) =>
        AddressRange.Parse(Value) is [var entry] && IPNetwork.TryParse(entry, out var range) && range.Contains(address);

    /// <summary>The reason in plain words, or empty when it has none.</summary>
    public string Description => Reasons.GetValueOrDefault(Reason, "");

    public string TimeLeft
    {
        get
        {
            var left = Until - DateTimeOffset.UtcNow;
            return left.TotalDays >= 2 ? $"{(int)left.TotalDays} days" : left.TotalHours >= 2 ? $"{(int)left.TotalHours} hours" : $"{Math.Max(1, (int)left.TotalMinutes)} min";
        }
    }
}
