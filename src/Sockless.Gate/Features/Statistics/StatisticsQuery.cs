using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Statistics;

/// <summary>A period to look at, and how finely. Every figure on a page uses the same one, so they always agree.</summary>
public sealed record StatisticsPeriod(string Key, string Label, BucketSize Size, TimeSpan Step, int Points, string TimeFormat)
{
    public static readonly StatisticsPeriod[] All =
    [
        new("24h", "24 hours", BucketSize.Minute, TimeSpan.FromMinutes(15), 96, "HH:mm"),
        new("7d", "7 days", BucketSize.Hour, TimeSpan.FromHours(1), 168, "d MMM HH:mm"),
        new("30d", "30 days", BucketSize.Day, TimeSpan.FromDays(1), 30, "d MMM"),
    ];

    public static StatisticsPeriod From(string? key) => All.FirstOrDefault(p => p.Key == key) ?? All[0];

    /// <summary>The last point is the running one, so the period starts Points - 1 steps before it.</summary>
    public DateTimeOffset Start(DateTimeOffset now) =>
        new DateTimeOffset(now.UtcTicks - now.UtcTicks % Step.Ticks, TimeSpan.Zero) - Step * (Points - 1);

    public string Format(DateTimeOffset at) => at.UtcDateTime.ToString(TimeFormat, CultureInfo.InvariantCulture);
}

/// <summary>Sums over some part of the traffic.</summary>
public sealed class TrafficSum
{
    public Guid HostId { get; init; }
    public long Requests { get; init; }
    public long Blocked { get; init; }
    public long Errors { get; init; }
    public long Bytes { get; init; }
    public long Time1 { get; init; }
    public long Time2 { get; init; }
    public long Time3 { get; init; }
    public long Time4 { get; init; }
    public long Time5 { get; init; }
    public long Time6 { get; init; }
    public long Time7 { get; init; }
    public long Time8 { get; init; }

    /// <summary>The time within which this share of requests was answered, estimated from the response time columns.</summary>
    public string ResponseTime(double share)
    {
        long[] counts = [Time1, Time2, Time3, Time4, Time5, Time6, Time7, Time8];
        var target = counts.Sum() * share;
        if (target == 0)
            return "–";

        double seen = 0, lower = 0;
        for (var i = 0; i < TrafficBucket.TimeLimits.Length; i++)
        {
            double upper = TrafficBucket.TimeLimits[i];
            if (seen + counts[i] >= target)
            {
                var time = lower + (upper - lower) * (target - seen) / counts[i];
                return time < 1000 ? $"{time:0} ms" : FormattableString.Invariant($"{time / 1000:0.0} s");
            }

            (seen, lower) = (seen + counts[i], upper);
        }

        return "over 10 s";
    }

    public static TrafficSum Of(IReadOnlyCollection<TrafficSum> parts) => new()
    {
        Requests = parts.Sum(p => p.Requests), Blocked = parts.Sum(p => p.Blocked), Errors = parts.Sum(p => p.Errors), Bytes = parts.Sum(p => p.Bytes),
        Time1 = parts.Sum(p => p.Time1), Time2 = parts.Sum(p => p.Time2), Time3 = parts.Sum(p => p.Time3), Time4 = parts.Sum(p => p.Time4),
        Time5 = parts.Sum(p => p.Time5), Time6 = parts.Sum(p => p.Time6), Time7 = parts.Sum(p => p.Time7), Time8 = parts.Sum(p => p.Time8),
    };
}

public sealed record SeriesPoint(DateTimeOffset At, long Requests, long Blocked);
public sealed record NamedCount(string Name, long Count);

public sealed class StatisticsQuery(GateDbContext db, StatisticsPeriod period, DateTimeOffset now, Guid? hostId)
{
    private static readonly int[] BlockedCodes = [.. Outcomes.Blocked.Select(o => (int)o)];

    private readonly DateTimeOffset _from = period.Start(now);

    private IQueryable<TrafficBucket> Traffic => db.Traffic.AsNoTracking()
        .Where(t => t.Size == period.Size && t.Start >= _from && (hostId == null || t.HostId == hostId) && db.Hosts.Any(h => h.Id == t.HostId));

    private IQueryable<TrafficBucket> Blocked => Traffic.Where(t => Outcomes.Blocked.Contains(t.Outcome));

    /// <summary>Every step of the period, including the ones without traffic.</summary>
    public async Task<List<SeriesPoint>> SeriesAsync(CancellationToken ct)
    {
        var rows = await db.Database.SqlQuery<SeriesPoint>($"""
            SELECT date_bin({period.Step}, t."Start", {_from}) AS "At", SUM(t."Requests")::bigint AS "Requests",
                COALESCE(SUM(t."Requests") FILTER (WHERE t."Outcome" = ANY({BlockedCodes})), 0)::bigint AS "Blocked"
            FROM "Traffic" t
            WHERE t."Size" = {(int)period.Size} AND t."Start" >= {_from} AND ({hostId}::uuid IS NULL OR t."HostId" = {hostId}::uuid)
                AND EXISTS (SELECT 1 FROM "Hosts" h WHERE h."Id" = t."HostId")
            GROUP BY 1
            """).ToListAsync(ct);
        var byTime = rows.ToDictionary(p => p.At.UtcTicks);
        return [.. Enumerable.Range(0, period.Points).Select(i => _from + period.Step * i)
            .Select(at => byTime.GetValueOrDefault(at.UtcTicks) ?? new SeriesPoint(at, 0, 0))];
    }

    public Task<List<TrafficSum>> HostsAsync(CancellationToken ct) =>
        Traffic.GroupBy(t => t.HostId).Select(g => new TrafficSum
        {
            HostId = g.Key,
            Requests = g.Sum(t => t.Requests),
            Blocked = g.Sum(t => Outcomes.Blocked.Contains(t.Outcome) ? t.Requests : 0),
            Errors = g.Sum(t => t.Outcome == Outcome.BackendError ? t.Requests : 0),
            Bytes = g.Sum(t => t.Bytes),
            Time1 = g.Sum(t => t.Time1), Time2 = g.Sum(t => t.Time2), Time3 = g.Sum(t => t.Time3), Time4 = g.Sum(t => t.Time4),
            Time5 = g.Sum(t => t.Time5), Time6 = g.Sum(t => t.Time6), Time7 = g.Sum(t => t.Time7), Time8 = g.Sum(t => t.Time8),
        }).OrderByDescending(h => h.Requests).ToListAsync(ct);

    public async Task<List<NamedCount>> ReasonsAsync(CancellationToken ct) =>
        [.. (await Blocked.GroupBy(t => t.Outcome).Select(g => new { g.Key, Count = g.Sum(t => t.Requests) })
                .OrderByDescending(r => r.Count).ToListAsync(ct))
            .Select(r => new NamedCount(r.Key.Label(), r.Count))];

    public async Task<List<NamedCount>> CountriesAsync(bool blockedOnly, CancellationToken ct) =>
        [.. (await (blockedOnly ? Blocked : Traffic).Where(t => t.Country != "").GroupBy(t => t.Country)
                .Select(g => new { g.Key, Count = g.Sum(t => t.Requests) }).OrderByDescending(r => r.Count).Take(8).ToListAsync(ct))
            .Select(r => new NamedCount(CountryName(r.Key), r.Count))];

    private IQueryable<VisitBucket> Visits(VisitKind kind) => db.Visits.AsNoTracking()
        .Where(v => v.Kind == kind && v.Size == period.Size && v.Start >= _from && (hostId == null || v.HostId == hostId));

    /// <summary>Only call this for users who may see visited pages.</summary>
    public async Task<List<NamedCount>> PagesAsync(CancellationToken ct) =>
        [.. (await Visits(VisitKind.Page).Join(db.Hosts, v => v.HostId, h => h.Id, (v, h) => new { Host = h.Name, v.Name, v.Views })
                .GroupBy(v => new { v.Host, v.Name }).Select(g => new { g.Key.Host, g.Key.Name, Count = g.Sum(v => v.Views) })
                .OrderByDescending(r => r.Count).ThenBy(r => r.Host).ThenBy(r => r.Name).Take(15).ToListAsync(ct))
            .Select(r => new NamedCount(hostId is null ? $"{r.Host}: {r.Name}" : r.Name, r.Count))];

    public Task<List<NamedCount>> ReferrersAsync(CancellationToken ct) => ViewsByNameAsync(VisitKind.Referrer, ct);

    public Task<List<NamedCount>> BrowsersAsync(CancellationToken ct) => ViewsByNameAsync(VisitKind.Browser, ct);

    public Task<List<NamedCount>> SystemsAsync(CancellationToken ct) => ViewsByNameAsync(VisitKind.System, ct);

    private async Task<List<NamedCount>> ViewsByNameAsync(VisitKind kind, CancellationToken ct) =>
        [.. (await Visits(kind).Where(v => db.Hosts.Any(h => h.Id == v.HostId))
                .GroupBy(v => v.Name).Select(g => new { g.Key, Count = g.Sum(v => v.Views) })
                .OrderByDescending(r => r.Count).ThenBy(r => r.Key).Take(15).ToListAsync(ct))
            .Select(r => new NamedCount(r.Key == "" ? "Direct or unknown" : r.Key, r.Count))];

    /// <summary>Only call this for users who may see client addresses.</summary>
    public async Task<List<NamedCount>> AddressesAsync(CancellationToken ct) =>
        [.. (await db.BlockedRequests.AsNoTracking()
                .Where(b => b.At >= _from && b.ClientIp != "" && (hostId == null || b.HostId == hostId) && db.Hosts.Any(h => h.Id == b.HostId))
                .GroupBy(b => b.ClientIp).Select(g => new { g.Key, Count = g.LongCount() })
                .OrderByDescending(r => r.Count).ThenBy(r => r.Key).Take(8).ToListAsync(ct))
            .Select(r => new NamedCount(r.Key, r.Count))];

    public static string CountryName(string code) => code switch
    {
        "" => "Unknown",
        "LAN" => "Local network",
        _ => CountryCodes.Name(code),
    };
}
