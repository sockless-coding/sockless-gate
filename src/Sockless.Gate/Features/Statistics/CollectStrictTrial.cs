using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.CrowdSec;

namespace Sockless.Gate.Features.Statistics;

/// <summary>
/// Adds up what Strict would have refused on hosts that only try it. CrowdSec reports every such request, but keeps
/// few of them. The totals and the last alert read are saved together, so nothing is counted twice.
/// </summary>
public sealed class CollectStrictTrial(IServiceScopeFactory scopes, DatabaseStartup database, ILogger<CollectStrictTrial> logger) : BackgroundService
{
    public static readonly TimeSpan Retention = TimeSpan.FromDays(14);

    /// <summary>Attackers make up paths. The rest of a day is counted together.</summary>
    public const int MaxPathsPerDay = 200;

    private const int MaxDescription = 200;
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(10);

    /// <summary>How far to look back at first, and at most after an outage of Gate.</summary>
    private static readonly TimeSpan FirstLook = TimeSpan.FromMinutes(1), LongestLook = TimeSpan.FromDays(1);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await database.Ready.WaitAsync(ct);
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(ct))
        {
            try
            {
                await CollectAsync(DateTimeOffset.UtcNow, ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogWarning(e, "What Strict would refuse could not be collected; trying again shortly");
            }
        }
    }

    public async Task CollectAsync(DateTimeOffset now, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var crowdSec = scope.ServiceProvider.GetRequiredService<CrowdSecApi>();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        if (!crowdSec.IsConfigured)
            return;

        FirewallLevel[] trying = [.. Enum.GetValues<FirewallLevel>().Where(l => l.Tries() is not null)];
        var hosts = await db.Hosts.AsNoTracking().Where(h => h.Enabled && h.WafEnabled && trying.Contains(h.FirewallLevel)).Select(h => new { h.Id, h.Hostnames }).ToListAsync(ct);
        if (hosts.Count == 0)
            return;

        var position = await db.TrialPosition.SingleOrDefaultAsync(ct);
        var since = position is null ? FirstLook : TimeSpan.FromTicks(Math.Clamp((now - position.At + FirstLook).Ticks, FirstLook.Ticks, LongestLook.Ticks));
        if (await crowdSec.GetTriedRequestsAsync(since, ct) is not { Count: > 0 } found)
            return;

        // Numbers that start again mean that CrowdSec has a new database.
        var last = found[^1];
        var startedOver = position is not null && last.AlertId < position.AlertId && last.At > position.At;
        var fresh = position is null || startedOver ? found : found.FindAll(t => t.AlertId > position.AlertId);
        if (fresh.Count == 0)
            return;

        var hostIds = hosts.SelectMany(h => h.Hostnames.Select(name => (name, h.Id))).ToDictionary(h => h.name, h => h.Id, StringComparer.OrdinalIgnoreCase);
        var requests = fresh.Where(t => t.Rules.Count > 0 && hostIds.ContainsKey(t.Hostname))
            .Select(t => (HostId: hostIds[t.Hostname], Day: new DateTimeOffset(t.At.UtcDateTime.Date, TimeSpan.Zero), Path: AccessLogLine.WithoutSecrets(AccessLogLine.CleanPath(t.Path)), t.Rules)).ToList();

        foreach (var day in requests.GroupBy(r => (r.HostId, r.Day)))
        {
            var rows = await db.TrialMatches.Where(t => t.HostId == day.Key.HostId && t.Day == day.Key.Day).ToDictionaryAsync(t => (t.Path, t.Rule), ct);
            var paths = rows.Keys.Select(k => k.Path).ToHashSet();
            foreach (var request in day)
            {
                var path = paths.Contains(request.Path) || paths.Count < MaxPathsPerDay ? request.Path : TrialMatch.OtherPaths;
                paths.Add(path);
                foreach (var (rule, description) in request.Rules.Prepend((TrialMatch.AnyRule, "")))
                {
                    if (!rows.TryGetValue((path, rule), out var row))
                        db.Add(rows[(path, rule)] = row = new() { HostId = day.Key.HostId, Day = day.Key.Day, Path = path, Rule = rule });
                    row.Requests++;
                    row.Description = AccessLogLine.Clean(description, MaxDescription);
                }
            }
        }

        if (position is null)
            db.TrialPosition.Add(position = new());
        (position.AlertId, position.At) = (last.AlertId, last.At);
        await db.SaveChangesAsync(ct);
    }
}
