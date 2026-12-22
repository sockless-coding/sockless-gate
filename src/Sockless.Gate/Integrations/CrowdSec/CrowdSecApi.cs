using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Integrations.CrowdSec;

/// <summary>A request the firewall refused, as CrowdSec recorded it. Never contains the query string or matched content.</summary>
public sealed record FirewallMatch(DateTimeOffset At, string ClientIp, string Hostname, string Method, string Path, string Rule);

/// <summary>A request that the Strict level would have refused, had it been on. Says nothing about who sent it.</summary>
public sealed record TriedRequest(long AlertId, DateTimeOffset At, string Hostname, string Path, List<(string Rule, string Description)> Rules);

/// <summary>Counted since CrowdSec started, for all hosts that try the same level.</summary>
public sealed record TrialCounts(long Requests, long Skipped);

/// <summary>
/// Talks to CrowdSec's local API with Gate's own login. Failures return null or false: pages say so, and nothing
/// else depends on it.
/// </summary>
public sealed partial class CrowdSecApi(HttpClient http, CrowdSecToken token, IOptions<GateOptions> options, ILogger<CrowdSecApi> logger)
{
    private const int MaxRules = 5;

    public bool IsConfigured => options.Value.CrowdSecPassword != "";

    /// <summary>Whether CrowdSec answers at all. Needs no login.</summary>
    public async Task<bool> IsUpAsync(CancellationToken ct)
    {
        try
        {
            using var response = await http.GetAsync("health", ct);
            return response.IsSuccessStatusCode;
        }
        catch (Exception e) when (e is HttpRequestException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }
    }

    /// <summary>Bans decided here. The community blocklist, with thousands of addresses, is left out.</summary>
    public async Task<List<Ban>?> GetBansAsync(CancellationToken ct) =>
        await GetAlertsAsync("has_active_decision=true&include_capi=false&limit=500", ct) is { } alerts ? BansIn(alerts) : null;

    /// <summary>
    /// Every ban that covers this address, also of a range around it or from a blocklist. CrowdSec answers with the whole
    /// list the address is on, and with bans that were lifted, so both are left out here.
    /// </summary>
    public async Task<List<Ban>?> GetBansOfAsync(IPAddress address, CancellationToken ct) =>
        await GetAlertsAsync($"has_active_decision=true&include_capi=true&limit=50&ip={Uri.EscapeDataString(address.ToString())}", ct) is { } alerts
            ? BansIn(alerts).FindAll(ban => ban.Covers(address)) : null;

    private static List<Ban> BansIn(List<Alert> alerts)
    {
        var now = DateTimeOffset.UtcNow;
        return [.. alerts
            .SelectMany(alert => (alert.Decisions ?? []).Where(d => d.Type == "ban")
                .Select(d => new Ban(d.Scope ?? "", d.Value ?? "", d.Scenario ?? alert.Scenario ?? "", alert.Source?.Cn ?? "", alert.CreatedAt, now + ParseDuration(d.Duration),
                    d.Origin is "CAPI" or "lists")))
            .Where(ban => ban.Until > now && ban.Value != "")
            // An address can be banned more than once. It is free when the last ban ends.
            .GroupBy(ban => (ban.Scope, ban.Value)).Select(g => g.MaxBy(ban => ban.Until)!)
            .OrderByDescending(ban => ban.Since)];
    }

    /// <summary>Ends every ban of this address or range. Traefik follows within a minute.</summary>
    public async Task<bool> LiftBanAsync(string scope, string value, CancellationToken ct) =>
        await SendAsync(HttpMethod.Delete, $"v1/decisions?scopes={Uri.EscapeDataString(scope)}&value={Uri.EscapeDataString(value)}", ct) is not null;

    /// <summary>
    /// Bans an address or range. CrowdSec only takes a ban as part of an alert. The origin is the one of its own command
    /// line: CrowdSec doesn't report those to its community.
    /// </summary>
    public async Task<bool> AddBanAsync(string scope, string value, TimeSpan duration, string reason, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        object[] alerts =
        [
            new
            {
                scenario = reason, scenario_hash = "", scenario_version = "", message = reason, events_count = 1, events = Array.Empty<object>(),
                start_at = now, stop_at = now, capacity = 0, leakspeed = "0", simulated = false, remediation = true,
                source = scope == "Ip" ? new Dictionary<string, string> { ["scope"] = scope, ["value"] = value, ["ip"] = value }
                    : new Dictionary<string, string> { ["scope"] = scope, ["value"] = value, ["range"] = value },
                decisions = new[] { new { type = "ban", scope, value, duration = $"{(int)duration.TotalHours}h", origin = "cscli", scenario = reason } },
            },
        ];
        return await SendAsync(HttpMethod.Post, "v1/alerts", ct, alerts) is not null;
    }

    public async Task<List<FirewallMatch>?> GetFirewallMatchesAsync(TimeSpan since, CancellationToken ct)
    {
        var alerts = await GetAlertsAsync($"kind=waf&since={(int)Math.Ceiling(since.TotalSeconds)}s&include_capi=false&limit=1000", ct);
        return alerts is null ? null : [.. alerts.Where(a => a.Kind == "waf" && !OnlyReports(a)).Select(ToMatch).OfType<FirewallMatch>()];
    }

    /// <summary>What Strict would have refused on hosts that try it, oldest first. At most 1,000, the newest.</summary>
    public async Task<List<TriedRequest>?> GetTriedRequestsAsync(TimeSpan since, CancellationToken ct)
    {
        var alerts = await GetAlertsAsync($"kind=waf&since={(int)Math.Ceiling(since.TotalSeconds)}s&include_capi=false&limit=1000", ct);
        return alerts is null ? null : [.. alerts.Where(a => a.Kind == "waf" && OnlyReports(a)).Select(ToTriedRequest).OrderBy(t => t.AlertId)];
    }

    /// <summary>Null when CrowdSec doesn't say.</summary>
    public async Task<TrialCounts?> GetTrialCountsAsync(FirewallLevel tried, CancellationToken ct)
    {
        // The names of the listeners in deploy/crowdsec/acquis.yaml.
        var engine = $"appsec_engine=\"{(tried == FirewallLevel.StrictNextcloud ? "try-strict-nextcloud" : "try-strict")}\"";
        try
        {
            var lines = (await http.GetStringAsync(options.Value.CrowdSecMetricsUrl, ct)).Split('\n');
            long Sum(string name) => (long)lines.Where(l => l.StartsWith(name + "{", StringComparison.Ordinal) && l.Contains(engine, StringComparison.Ordinal))
                .Sum(l => double.TryParse(l[(l.LastIndexOf(' ') + 1)..], CultureInfo.InvariantCulture, out var value) ? value : 0);
            return new(Sum("cs_appsec_reqs_total"), Sum("cs_appsec_outofband_dropped_total"));
        }
        catch (Exception e) when (e is HttpRequestException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            logger.LogWarning("CrowdSec's counters could not be read: {Message}", e.Message);
            return null;
        }
    }

    /// <summary>CrowdSec has no field for it, only this text, which it writes itself.</summary>
    private static bool OnlyReports(Alert alert) => alert.Message?.StartsWith("WAF out-of-band match", StringComparison.Ordinal) == true;

    private static TriedRequest ToTriedRequest(Alert alert)
    {
        var events = EventsOf(alert);
        var first = events.FirstOrDefault() ?? [];
        var rules = events.Select(e => (Rule: e.GetValueOrDefault("rule_name", "").Replace("native_rule:", ""), Description: e.GetValueOrDefault("message", "")))
            .Where(r => RuleException.IsAllowed(r.Rule) && char.IsAsciiDigit(r.Rule[0])).DistinctBy(r => r.Rule).ToList();
        return new(alert.Id, alert.StartAt, HostOf(first), PathOf(first), rules);
    }

    private static List<Dictionary<string, string>> EventsOf(Alert alert) => [.. (alert.Events ?? []).Select(e => (e.Meta ?? []).Where(m => m.Key is not null)
        .GroupBy(m => m.Key!).ToDictionary(g => g.Key, g => g.First().Value ?? ""))];

    /// <summary>The name includes the port when it isn't 443.</summary>
    private static string HostOf(Dictionary<string, string> match) => match.GetValueOrDefault("target_fqdn", "").Split(':')[0];

    private static string PathOf(Dictionary<string, string> match)
    {
        var uri = match.GetValueOrDefault("uri", "");
        var end = uri.AsSpan().IndexOfAny('?', '#');
        return end < 0 ? uri : uri[..end];
    }

    private static FirewallMatch? ToMatch(Alert alert)
    {
        var events = EventsOf(alert);
        var first = events.FirstOrDefault();
        if (first is null || alert.Source?.Ip is not { } ip)
            return null;

        // The OWASP rules also report their own bookkeeping, such as the total score.
        var rules = events.Where(e => !BookkeepingRule().IsMatch(e.GetValueOrDefault("rule_name", "")))
            .Select(e => Describe(e.GetValueOrDefault("rule_name", ""), e.GetValueOrDefault("message", ""), e.GetValueOrDefault("matched_zones", "")))
            .Where(rule => rule != "").Distinct().Take(MaxRules).ToList();
        return new(alert.StartAt, ip, HostOf(first), FirstOf(alert.Meta, "method"), PathOf(first),
            rules.Count > 0 ? string.Join("; ", rules) : (alert.Scenario ?? "").Trim(' ', ','));
    }

    private static string Describe(string name, string message, string field)
    {
        var id = name.Replace("native_rule:", "").Replace("crowdsecurity/", "");
        if (id.StartsWith("protocol error: ", StringComparison.Ordinal))
            return $"Refused before inspection: {id["protocol error: ".Length..].Replace('_', ' ')}";
        var text = message == "" ? id : id == "" ? message : $"{message} [{id}]";
        return field is "" or "UNKNOWN" || text == "" ? text : $"{text} in {field}";
    }

    /// <summary>Context values are JSON arrays inside a string.</summary>
    private static string FirstOf(List<Meta>? meta, string key)
    {
        try
        {
            return meta?.Find(m => m.Key == key)?.Value is { } json ? JsonSerializer.Deserialize<string[]>(json)?.FirstOrDefault() ?? "" : "";
        }
        catch (JsonException)
        {
            return "";
        }
    }

    /// <summary>Go writes durations like 3h59m56s or 1m0.5s, and ended ones with a minus sign.</summary>
    internal static TimeSpan ParseDuration(string? text)
    {
        if (text is null || text.StartsWith('-'))
            return TimeSpan.Zero;
        var seconds = DurationPart().Matches(text).Sum(part => double.Parse(part.Groups[1].Value, CultureInfo.InvariantCulture) * part.Groups[2].Value switch
        {
            "h" => 3600, "m" => 60, "s" => 1, "ms" => 1e-3, _ => 0,
        });
        return TimeSpan.FromSeconds(Math.Min(seconds, TimeSpan.FromDays(36500).TotalSeconds));
    }

    private async Task<List<Alert>?> GetAlertsAsync(string query, CancellationToken ct)
    {
        if (await SendAsync(HttpMethod.Get, $"v1/alerts?{query}", ct) is not { } body)
            return null;
        try
        {
            return JsonSerializer.Deserialize<List<Alert>>(body, Json) ?? []; // no alerts is "null"
        }
        catch (JsonException e)
        {
            logger.LogWarning("CrowdSec's answer could not be read: {Message}", e.Message);
            return null;
        }
    }

    private async Task<string?> SendAsync(HttpMethod method, string url, CancellationToken ct, object? body = null)
    {
        if (!IsConfigured)
            return null;
        try
        {
            for (var attempt = 1; ; attempt++)
            {
                using var request = new HttpRequestMessage(method, url) { Content = body is null ? null : JsonContent.Create(body) };
                request.Headers.Authorization = new("Bearer", await token.GetAsync(http, options.Value, ct));
                using var response = await http.SendAsync(request, ct);
                if (response.StatusCode == HttpStatusCode.Unauthorized && attempt == 1)
                {
                    token.Forget(); // CrowdSec was reinstalled, or its signing key changed
                    continue;
                }

                response.EnsureSuccessStatusCode();
                return await response.Content.ReadAsStringAsync(ct);
            }
        }
        catch (Exception e) when (e is HttpRequestException or JsonException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            logger.LogWarning("CrowdSec could not be reached: {Message}", e.Message);
            return null;
        }
    }

    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    private sealed record Alert(
        long Id, string? Kind, string? Scenario, string? Message, DateTimeOffset CreatedAt, DateTimeOffset StartAt, AlertSource? Source, List<Decision>? Decisions, List<AlertEvent>? Events, List<Meta>? Meta);
    private sealed record AlertSource(string? Ip, string? Cn);
    private sealed record Decision(string? Type, string? Scope, string? Value, string? Scenario, string? Duration, string? Origin);
    private sealed record AlertEvent(List<Meta>? Meta);
    private sealed record Meta(string? Key, string? Value);

    [GeneratedRegex(@"(\d+(?:\.\d+)?)(ms|h|m|s)")]
    private static partial Regex DurationPart();

    [GeneratedRegex(@"^native_rule:(901|905|949|959|980|999)\d{3}$")]
    private static partial Regex BookkeepingRule();
}

/// <summary>Keeps the session token between calls. CrowdSec issues them for an hour.</summary>
public sealed class CrowdSecToken
{
    private readonly SemaphoreSlim _oneAtATime = new(1);
    private string? _token;
    private DateTimeOffset _expires;

    public void Forget() => _token = null;

    public async Task<string> GetAsync(HttpClient http, GateOptions options, CancellationToken ct)
    {
        await _oneAtATime.WaitAsync(ct);
        try
        {
            if (_token is { } current && _expires > DateTimeOffset.UtcNow.AddMinutes(1))
                return current;

            using var response = await http.PostAsJsonAsync("v1/watchers/login",
                new { machine_id = options.CrowdSecLogin, password = options.CrowdSecPassword, scenarios = Array.Empty<string>() }, ct);
            response.EnsureSuccessStatusCode();
            var login = await response.Content.ReadFromJsonAsync<Login>(ct) ?? throw new JsonException("The login answer was empty.");
            (_token, _expires) = (login.Token, login.Expire);
            return login.Token;
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    private sealed record Login(string Token, DateTimeOffset Expire);
}
