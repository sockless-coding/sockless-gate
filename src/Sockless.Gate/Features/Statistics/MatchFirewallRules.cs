using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.CrowdSec;

namespace Sockless.Gate.Features.Statistics;

/// <summary>
/// Adds the firewall rule to blocked requests. The access log doesn't contain it, so it is looked up in CrowdSec and
/// matched on address, host, method, path and time. A request that can't be matched simply shows no rule.
/// </summary>
public sealed partial class MatchFirewallRules(IServiceScopeFactory scopes, DatabaseStartup database, ILogger<MatchFirewallRules> logger) : BackgroundService
{
    private const int MaxRule = 500;
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(10);

    /// <summary>After this, CrowdSec won't have it either.</summary>
    private static readonly TimeSpan GiveUpAfter = TimeSpan.FromMinutes(10);

    /// <summary>CrowdSec rounds times down to seconds, and a slow inspection ends well after the request started.</summary>
    private static readonly TimeSpan MaxBefore = TimeSpan.FromSeconds(2), MaxAfter = TimeSpan.FromSeconds(15);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await database.Ready.WaitAsync(ct);
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(ct))
        {
            try
            {
                await MatchAsync(DateTimeOffset.UtcNow, ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogWarning(e, "Firewall rules could not be matched; trying again shortly");
            }
        }
    }

    public async Task MatchAsync(DateTimeOffset now, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var crowdSec = scope.ServiceProvider.GetRequiredService<CrowdSecApi>();
        if (!crowdSec.IsConfigured)
            return;

        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        var open = await db.BlockedRequests.Where(b => b.Outcome == Outcome.Firewall && b.Rule == null && b.At > now - GiveUpAfter).OrderBy(b => b.At).ToListAsync(ct);
        if (open.Count == 0 || await crowdSec.GetFirewallMatchesAsync(now - open[0].At + MaxBefore, ct) is not { Count: > 0 } matches)
            return;

        var hostnames = await db.Hosts.AsNoTracking().ToDictionaryAsync(h => h.Id, h => h.Hostnames, ct);
        var own = await db.FirewallRules.AsNoTracking().Select(r => new { r.Id, r.Name }).ToListAsync(ct);
        var names = own.ToDictionary(r => $"custom-{r.Id:N}", r => r.Name);
        Assign(open, [.. matches.Select(m => m with { Rule = NameOwnRules(m.Rule, names) })], hostnames);
        await db.SaveChangesAsync(ct);
    }

    public static void Assign(IEnumerable<BlockedRequest> requests, IEnumerable<FirewallMatch> matches, IReadOnlyDictionary<Guid, List<string>> hostnames)
    {
        var unused = matches.ToList();
        foreach (var request in requests)
        {
            var best = unused
                .Where(m => m.ClientIp == request.ClientIp && m.Method == request.Method && AccessLogLine.CleanPath(m.Path) == request.Path &&
                    m.At >= request.At - MaxBefore && m.At <= request.At + MaxAfter &&
                    hostnames.GetValueOrDefault(request.HostId)?.Contains(m.Hostname, StringComparer.OrdinalIgnoreCase) == true)
                .MinBy(m => (m.At - request.At).Duration());
            if (best is null)
                continue;
            unused.Remove(best); // the same request sent twice has two records
            request.Rule = AccessLogLine.Clean(best.Rule, MaxRule);
        }
    }

    /// <summary>CrowdSec only knows the number of a rule made here.</summary>
    internal static string NameOwnRules(string text, IReadOnlyDictionary<string, string> names) => string.Join("; ", text.Split("; ").Select(part =>
        OwnRule().Match(part) is not { Success: true } own ? part
            : names.TryGetValue(own.Value, out var name) ? $"{name} (your own rule)" : "A rule of your own that was deleted"));

    [GeneratedRegex("custom-[0-9a-f]{32}")]
    private static partial Regex OwnRule();
}
