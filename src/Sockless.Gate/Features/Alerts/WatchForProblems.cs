using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Notifications;

namespace Sockless.Gate.Features.Alerts;

/// <summary>
/// Sends one message when a problem has lasted long enough, and one when it is solved. Only reads what others know:
/// if this fails, nothing else notices.
/// </summary>
public sealed class WatchForProblems(IServiceScopeFactory scopes, DatabaseStartup database, ILogger<WatchForProblems> logger) : BackgroundService
{
    /// <summary>A problem that comes and goes is one problem. It is solved when it stayed away this long.</summary>
    public static readonly TimeSpan Quiet = TimeSpan.FromMinutes(10);

    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    /// <summary>Why the last message didn't reach someone, or null.</summary>
    public string? DeliveryProblem { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await database.Ready.WaitAsync(ct);
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(ct)) // not at once, because everything may still be starting
        {
            try
            {
                await CheckAsync(DateTimeOffset.UtcNow, ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogWarning(e, "Looking for problems failed; trying again in a minute");
            }
        }
    }

    public async Task CheckAsync(DateTimeOffset now, CancellationToken ct)
    {
        Findings findings;
        await using (var looking = scopes.CreateAsyncScope())
            findings = await looking.ServiceProvider.GetRequiredService<FindProblems>().LookAsync(now, ct);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        var settings = await db.AlertSettings.AsNoTracking().SingleOrDefaultAsync(ct) ?? new();
        var known = await db.Alerts.ToDictionaryAsync(a => a.Key, ct);

        List<Alert> started = [], solved = [];
        foreach (var problem in findings.Problems.Where(p => !settings.Muted.Contains(p.Kind)))
        {
            if (!known.Remove(problem.Key, out var alert))
                db.Alerts.Add(alert = new() { Key = problem.Key, Kind = problem.Kind, Title = problem.Title, FirstSeen = now, Stage = problem.Stage });
            if (problem.Stage > alert.Stage)
                alert.AnnouncedAt = null;
            (alert.Title, alert.Message, alert.Stage, alert.LastSeen) = (problem.Title, problem.Message, problem.Stage, now);
            if (alert.AnnouncedAt is null && now - alert.FirstSeen >= problem.Patience)
                started.Add(alert);
        }

        foreach (var alert in known.Values) // what is left wasn't found this time
        {
            if (findings.Unknown.Exists(start => alert.Key.StartsWith(start, StringComparison.Ordinal)))
                alert.LastSeen = now;
            else if (alert.AnnouncedAt is null || settings.Muted.Contains(alert.Kind))
                db.Alerts.Remove(alert);
            else if (now - alert.LastSeen >= Quiet)
                solved.Add(alert);
        }

        await db.SaveChangesAsync(ct);
        if (!settings.HasReceiver)
        {
            DeliveryProblem = null;
            db.Alerts.RemoveRange(solved);
            await db.SaveChangesAsync(ct);
            return;
        }

        if (started.Count + solved.Count == 0)
            return;

        var title = (started.Count, solved.Count) switch
        {
            (1, 0) => started[0].Title,
            (0, 1) => $"Solved: {solved[0].Title}",
            (0, var count) => $"{count} problems are solved",
            (var count, _) => count == 1 ? started[0].Title : $"{count} problems",
        };
        var text = string.Join("\n\n", started.Select(a => $"{a.Title}. {a.Message}".TrimEnd()).Concat(solved.Select(a => $"Solved: {a.Title}.")));
        var delivery = await scope.ServiceProvider.GetRequiredService<Notifier>().SendAsync(settings, $"Sockless Gate: {title}", text, ct);
        DeliveryProblem = delivery.Problems.Count == 0 ? null : string.Join(" ", delivery.Problems);
        if (!delivery.Arrived)
            return; // the same again in a minute

        started.ForEach(a => a.AnnouncedAt = now);
        db.Alerts.RemoveRange(solved);
        await db.SaveChangesAsync(ct);
    }
}
