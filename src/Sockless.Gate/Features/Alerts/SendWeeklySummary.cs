using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Notifications;

namespace Sockless.Gate.Features.Alerts;

/// <summary>
/// Sends what happened last week on Monday morning, to the receivers of alerts. Weeks run from Monday to Sunday in UTC,
/// as the totals per day do. Only reads: if this fails, nothing else notices.
/// </summary>
public sealed class SendWeeklySummary(IServiceScopeFactory scopes, DatabaseStartup database, ILogger<SendWeeklySummary> logger) : BackgroundService
{
    /// <summary>After midnight, so that Sunday is complete and the message comes at the start of the day in Europe.</summary>
    public static readonly TimeSpan SendAt = TimeSpan.FromHours(6);

    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private const int MaxSites = 5, MaxProblems = 5;

    /// <summary>Why the last summary didn't reach someone, or null.</summary>
    public string? DeliveryProblem { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await database.Ready.WaitAsync(ct);
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(ct))
        {
            try
            {
                await CheckAsync(DateTimeOffset.UtcNow, ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogWarning(e, "The weekly summary could not be made; trying again shortly");
            }
        }
    }

    /// <summary>Sends the summary when it is due. When Gate was off on Monday, that is later in the week.</summary>
    public async Task CheckAsync(DateTimeOffset now, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        var settings = await db.AlertSettings.SingleOrDefaultAsync(ct);
        if (settings is not { WeeklySummary: true, HasReceiver: true })
        {
            DeliveryProblem = null;
            return;
        }

        var monday = MondayOf(now);
        if (now < monday + SendAt || settings.SummarySentFor >= monday)
            return;

        var (title, text) = await WriteAsync(db, now, ct);
        var delivery = await scope.ServiceProvider.GetRequiredService<Notifier>().SendAsync(settings, title, text, ct);
        DeliveryProblem = delivery.Problems.Count == 0 ? null : string.Join(" ", delivery.Problems);
        if (!delivery.Arrived)
            return; // the same again in a few minutes

        settings.SummarySentFor = monday;
        await db.SaveChangesAsync(ct);
    }

    /// <summary>The start of the week that this moment is in.</summary>
    public static DateTimeOffset MondayOf(DateTimeOffset now)
    {
        var day = now.UtcDateTime.Date;
        return new(day.AddDays(-(((int)day.DayOfWeek + 6) % 7)), TimeSpan.Zero);
    }

    /// <summary>About the last week that has ended. Names sites, but never visitors' addresses or pages.</summary>
    public static async Task<(string Title, string Text)> WriteAsync(GateDbContext db, DateTimeOffset now, CancellationToken ct)
    {
        var end = MondayOf(now);
        var (start, before) = (end.AddDays(-7), end.AddDays(-14));
        var names = await db.Hosts.AsNoTracking().ToDictionaryAsync(h => h.Id, h => h.Name, ct);
        var days = db.Traffic.AsNoTracking().Where(t => t.Size == BucketSize.Day);
        var rows = (await days.Where(t => t.Start >= start && t.Start < end)
            .GroupBy(t => new { t.HostId, t.Outcome }).Select(g => new { g.Key.HostId, g.Key.Outcome, Requests = g.Sum(t => t.Requests) }).ToListAsync(ct))
            .FindAll(r => names.ContainsKey(r.HostId));
        var previous = await days.Where(t => t.Start >= before && t.Start < start && db.Hosts.Any(h => h.Id == t.HostId)).SumAsync(t => t.Requests, ct);
        var first = await days.MinAsync(t => (DateTimeOffset?)t.Start, ct);

        List<string> lines = [];
        var problems = await db.Alerts.AsNoTracking().Where(a => a.AnnouncedAt != null).OrderBy(a => a.FirstSeen).Select(a => a.Title).ToListAsync(ct);
        lines.Add(problems.Count == 0 ? "No open problems."
            : $"Open problems: {string.Join("; ", problems.Take(MaxProblems))}{(problems.Count > MaxProblems ? $"; and {problems.Count - MaxProblems} more" : "")}.");

        var total = rows.Sum(r => r.Requests);
        // A week that was only partly counted would make the next one look like growth.
        lines.Add($"Requests: {Number(total)}{(first <= before && previous > 0 ? $", {Change(total, previous)}" : "")}.");
        if (first is null || first >= end)
            lines.Add("There are no statistics of this week.");
        else if (first > start)
            lines.Add($"Statistics began on {Day(first.Value)}, so this isn't the whole week.");

        if (total > 0)
        {
            var refused = rows.Where(r => Outcomes.Blocked.Contains(r.Outcome)).GroupBy(r => r.Outcome)
                .Select(g => (Reason: g.Key.Label(), Count: g.Sum(r => r.Requests))).OrderByDescending(r => r.Count).ToList();
            lines.Add(refused.Count == 0 ? "Refused: none."
                : $"Refused: {Part(refused.Sum(r => r.Count), total)}. {string.Join(", ", refused.Select(r => $"{r.Reason} {Number(r.Count)}"))}.");
            var errors = rows.Where(r => r.Outcome == Outcome.BackendError).OrderByDescending(r => r.Requests).ToList();
            lines.Add(errors.Count == 0 ? "Errors: none." : $"Errors: {Part(errors.Sum(r => r.Requests), total)}. Most on {Sites(errors.Select(r => (r.HostId, r.Requests)))}.");
            lines.Add($"Busiest sites: {Sites(rows.GroupBy(r => r.HostId).Select(g => (g.Key, g.Sum(r => r.Requests))))}.");
        }

        var backup = await db.LastBackup.AsNoTracking().SingleOrDefaultAsync(ct);
        lines.Add(backup is null ? "Last backup: none is known." : $"Last backup: {backup.At.UtcDateTime:yyyy-MM-dd HH:mm} UTC.");
        return ($"Sockless Gate: {Day(start)} to {Day(end.AddDays(-1))}", string.Join("\n", lines));

        string Sites(IEnumerable<(Guid Host, long Requests)> sites) =>
            string.Join(", ", sites.OrderByDescending(s => s.Requests).ThenBy(s => names[s.Host]).Take(MaxSites).Select(s => $"{names[s.Host]} {Number(s.Requests)}"));
    }

    private static string Day(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    private static string Number(long count) => count.ToString("N0", CultureInfo.InvariantCulture);
    private static string Part(long count, long total) => FormattableString.Invariant($"{Number(count)} ({100.0 * count / total:0.0}%)");

    private static string Change(long now, long before)
    {
        var percent = (long)Math.Round(100.0 * (now - before) / before);
        return percent == 0 ? "about as many as the week before" : $"{Number(Math.Abs(percent))}% {(percent > 0 ? "more" : "fewer")} than the week before";
    }
}
