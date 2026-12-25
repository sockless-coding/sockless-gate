using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Statistics;

/// <summary>
/// Turns the access log into totals per minute, hour and day. The totals and the read position are saved together, so
/// nothing is counted twice or lost across a restart. Failures only cost statistics: routing doesn't depend on this.
/// </summary>
public sealed class CollectStatistics(
    IServiceScopeFactory scopes, DatabaseStartup database, IOptions<GateOptions> options, ProblemBoard board, ILogger<CollectStatistics> logger) : BackgroundService
{
    public static readonly TimeSpan BlockedRetention = TimeSpan.FromDays(14);

    private static readonly (BucketSize Size, TimeSpan Length, TimeSpan Retention)[] Sizes =
    [
        (BucketSize.Minute, TimeSpan.FromMinutes(1), TimeSpan.FromHours(48)),
        (BucketSize.Hour, TimeSpan.FromHours(1), TimeSpan.FromDays(31)), // a little over 30 days, so a 30-day view is complete
        (BucketSize.Day, TimeSpan.FromDays(1), TimeSpan.FromDays(366)),
    ];

    /// <summary>An attack can be millions of requests. All are counted, but only this many per host and minute are listed.</summary>
    public const int MaxBlockedPerMinute = 100;

    /// <summary>Visitors can make up pages and referring sites, so only this many of each are counted per host and minute.</summary>
    public const int MaxNamesPerMinute = 100;

    /// <summary>How many pages and referring sites are kept per host for each hour and day that has ended.</summary>
    public const int MaxNamesKept = 200;

    /// <summary>Shorter than the totals, because no page shows more.</summary>
    private static readonly TimeSpan VisitRetention = TimeSpan.FromDays(31);

    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(10);

    private readonly Dictionary<(Guid Host, DateTimeOffset Minute), int> _listed = [];
    private readonly Dictionary<(Guid Host, VisitKind Kind, DateTimeOffset Minute), HashSet<string>> _names = [];
    private readonly SemaphoreSlim _oneAtATime = new(1); // two readers at the same position would count lines twice
    private DateTimeOffset _nextCleanup;

    /// <summary>Why there are no fresh statistics, or null when all is well.</summary>
    public string? Problem { get => board[ProblemBoard.Statistics]; private set => board[ProblemBoard.Statistics] = value; }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await database.Ready.WaitAsync(ct);
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try
            {
                while (await CollectAsync(DateTimeOffset.UtcNow, ct)) { }
                if (DateTimeOffset.UtcNow >= _nextCleanup)
                {
                    await CleanUpAsync(DateTimeOffset.UtcNow, ct);
                    _nextCleanup = DateTimeOffset.UtcNow.AddHours(1);
                }
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Problem = e is UnauthorizedAccessException ? "Sockless Gate may not read Traefik's access log." : "The access log could not be processed. See Sockless Gate's log.";
                logger.LogWarning(e, "Statistics could not be collected; trying again shortly");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }

    /// <summary>Processes one piece of the log. Returns true when there is more to read right away.</summary>
    public async Task<bool> CollectAsync(DateTimeOffset now, CancellationToken ct)
    {
        await _oneAtATime.WaitAsync(ct);
        try
        {
            return await CollectChunkAsync(now, ct);
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    private async Task<bool> CollectChunkAsync(DateTimeOffset now, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        var position = await db.LogPosition.SingleOrDefaultAsync(ct);

        var path = options.Value.AccessLogPath;
        var chunk = AccessLogFile.Read(path, position?.File, position?.Offset ?? 0);
        Problem = chunk is null && !File.Exists(path) ? $"Traefik's access log was not found at {path}." : null;
        if (chunk is null || (chunk.File == position?.File && chunk.Offset == position.Offset))
            return false;

        var routers = await RoutersAsync(db, ct);
        var totals = new Dictionary<BucketKey, long[]>();
        var visits = new Dictionary<VisitKey, long>();
        var blocked = new List<BlockedRequest>();
        foreach (var raw in chunk.Lines)
            if (AccessLogLine.Parse(raw, routers) is { } line && line.At <= now.AddHours(1))
            {
                Add(line, now, totals, blocked);
                if (line.View is { } view)
                {
                    AddVisit(line, VisitKind.Page, view.Page, now, visits);
                    if (view.Referrer is { } referrer)
                        AddVisit(line, VisitKind.Referrer, referrer, now, visits);
                    if (view.Browser is { } browser)
                    {
                        AddVisit(line, VisitKind.Browser, browser.Name, now, visits);
                        AddVisit(line, VisitKind.System, browser.System, now, visits);
                    }
                }
            }

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await SaveTotalsAsync(db, totals, ct);
        await SaveVisitsAsync(db, visits, ct);
        db.BlockedRequests.AddRange(blocked);
        if (position is null)
            db.LogPosition.Add(position = new());
        (position.File, position.Offset) = (chunk.File, chunk.Offset);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return chunk.More;
    }

    private sealed record BucketKey(BucketSize Size, DateTimeOffset Start, Guid HostId, Outcome Outcome, string Country);

    private sealed record VisitKey(BucketSize Size, DateTimeOffset Start, Guid HostId, VisitKind Kind, string Name);

    private static async Task<Dictionary<string, RouterInfo>> RoutersAsync(GateDbContext db, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var hosts = await db.Hosts.AsNoTracking().Include(h => h.Routes).ToListAsync(ct);
        var access = await db.AccessPolicies.AsNoTracking().ToDictionaryAsync(p => p.Id, p => p.Kind, ct);
        return hosts.SelectMany(h => h.Routes
                .Select(r => (Name: r.RouterName(h), Info: new RouterInfo(h.Id, access[r.AccessPolicyId ?? h.PolicyAt(now)], (r.RateLimit ?? h.RateLimit) != RateLimit.Off)))
                .Append((Name: h.RouterName, Info: new(h.Id, access[h.PolicyAt(now)], h.RateLimit != RateLimit.Off))))
            .ToDictionary(r => r.Name, r => r.Info);
    }

    private static DateTimeOffset StartOf(DateTimeOffset at, TimeSpan length) => new(at.Ticks - at.Ticks % length.Ticks, TimeSpan.Zero);

    private static TimeSpan VisitsKept(TimeSpan retention) => retention < VisitRetention ? retention : VisitRetention;

    private void Add(AccessLogLine line, DateTimeOffset now, Dictionary<BucketKey, long[]> totals, List<BlockedRequest> blocked)
    {
        foreach (var (size, length, retention) in Sizes)
        {
            if (line.At < now - retention)
                continue;
            var start = StartOf(line.At, length);
            var key = new BucketKey(size, start, line.HostId, line.Outcome, line.Country);
            if (!totals.TryGetValue(key, out var values))
                totals[key] = values = new long[10]; // requests, bytes, eight response time columns
            values[0]++;
            values[1] += line.Bytes;
            if (line.Milliseconds is { } time && line.Outcome != Outcome.Maintenance && !Outcomes.Blocked.Contains(line.Outcome))
            {
                var column = Array.FindIndex(TrafficBucket.TimeLimits, limit => time <= limit);
                values[2 + (column < 0 ? TrafficBucket.TimeLimits.Length : column)]++;
            }
        }

        if (!Outcomes.Blocked.Contains(line.Outcome) || line.At < now - BlockedRetention)
            return;
        var minute = (line.HostId, StartOf(line.At, TimeSpan.FromMinutes(1)));
        var listed = _listed.GetValueOrDefault(minute);
        if (listed >= MaxBlockedPerMinute)
            return;
        if (_listed.Count > 10_000)
            _listed.Clear();
        _listed[minute] = listed + 1;
        blocked.Add(new()
        {
            At = line.At, HostId = line.HostId, Outcome = line.Outcome, ClientIp = line.ClientIp, Country = line.Country,
            Method = line.Method, Path = line.Path,
        });
    }

    private void AddVisit(AccessLogLine line, VisitKind kind, string name, DateTimeOffset now, Dictionary<VisitKey, long> visits)
    {
        if (_names.Count > 1000)
            _names.Clear();
        var minute = (line.HostId, kind, StartOf(line.At, TimeSpan.FromMinutes(1)));
        if (!_names.TryGetValue(minute, out var names))
            _names[minute] = names = [];
        if (!names.Contains(name) && names.Count >= MaxNamesPerMinute)
            return;
        names.Add(name);

        foreach (var (size, length, retention) in Sizes)
            if (line.At >= now - VisitsKept(retention))
            {
                var key = new VisitKey(size, StartOf(line.At, length), line.HostId, kind, name);
                visits[key] = visits.GetValueOrDefault(key) + 1;
            }
    }

    private static async Task SaveVisitsAsync(GateDbContext db, Dictionary<VisitKey, long> visits, CancellationToken ct)
    {
        if (visits.Count == 0)
            return;

        VisitKey[] keys = [.. visits.Keys];
        int[] sizes = [.. keys.Select(k => (int)k.Size)], kinds = [.. keys.Select(k => (int)k.Kind)];
        DateTimeOffset[] starts = [.. keys.Select(k => k.Start)];
        Guid[] hosts = [.. keys.Select(k => k.HostId)];
        string[] names = [.. keys.Select(k => k.Name)];
        long[] views = [.. visits.Values];

        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO "Visits" AS v ("Size", "Start", "HostId", "Kind", "Name", "Views")
            SELECT * FROM unnest({sizes}, {starts}, {hosts}, {kinds}, {names}, {views})
            ON CONFLICT ("Size", "Start", "HostId", "Kind", "Name") DO UPDATE SET "Views" = v."Views" + excluded."Views"
            """, ct);
    }

    private static async Task SaveTotalsAsync(GateDbContext db, Dictionary<BucketKey, long[]> totals, CancellationToken ct)
    {
        if (totals.Count == 0)
            return;

        BucketKey[] keys = [.. totals.Keys];
        long[] Column(int i) => [.. totals.Values.Select(v => v[i])];
        int[] sizes = [.. keys.Select(k => (int)k.Size)], outcomes = [.. keys.Select(k => (int)k.Outcome)];
        DateTimeOffset[] starts = [.. keys.Select(k => k.Start)];
        Guid[] hosts = [.. keys.Select(k => k.HostId)];
        string[] countries = [.. keys.Select(k => k.Country)];

        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO "Traffic" AS t ("Size", "Start", "HostId", "Outcome", "Country", "Requests", "Bytes", "Time1", "Time2", "Time3", "Time4", "Time5", "Time6", "Time7", "Time8")
            SELECT * FROM unnest({sizes}, {starts}, {hosts}, {outcomes}, {countries}, {Column(0)}, {Column(1)}, {Column(2)}, {Column(3)}, {Column(4)}, {Column(5)}, {Column(6)}, {Column(7)}, {Column(8)}, {Column(9)})
            ON CONFLICT ("Size", "Start", "HostId", "Outcome", "Country") DO UPDATE SET
                "Requests" = t."Requests" + excluded."Requests", "Bytes" = t."Bytes" + excluded."Bytes",
                "Time1" = t."Time1" + excluded."Time1", "Time2" = t."Time2" + excluded."Time2", "Time3" = t."Time3" + excluded."Time3", "Time4" = t."Time4" + excluded."Time4",
                "Time5" = t."Time5" + excluded."Time5", "Time6" = t."Time6" + excluded."Time6", "Time7" = t."Time7" + excluded."Time7", "Time8" = t."Time8" + excluded."Time8"
            """, ct);
    }

    /// <summary>Removes what is past its time, and everything about hosts that no longer exist.</summary>
    public async Task CleanUpAsync(DateTimeOffset now, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        foreach (var (size, length, retention) in Sizes)
        {
            await db.Traffic.Where(t => t.Size == size && t.Start < now - retention).ExecuteDeleteAsync(ct);
            await db.Visits.Where(v => v.Size == size && v.Start < now - VisitsKept(retention)).ExecuteDeleteAsync(ct);
            if (size != BucketSize.Minute)
                await KeepMostViewedAsync(db, size, now - length, ct);
        }

        await db.TrialMatches.Where(t => t.Day < now - CollectStrictTrial.Retention || !db.Hosts.Any(h => h.Id == t.HostId)).ExecuteDeleteAsync(ct);
        await db.Visits.Where(v => !db.Hosts.Any(h => h.Id == v.HostId)).ExecuteDeleteAsync(ct);
        await db.Traffic.Where(t => !db.Hosts.Any(h => h.Id == t.HostId)).ExecuteDeleteAsync(ct);
        await db.BlockedRequests.Where(b => b.At < now - BlockedRetention || !db.Hosts.Any(h => h.Id == b.HostId)).ExecuteDeleteAsync(ct);
    }

    private static Task<int> KeepMostViewedAsync(GateDbContext db, BucketSize size, DateTimeOffset lastStart, CancellationToken ct) =>
        db.Database.ExecuteSqlAsync($"""
            DELETE FROM "Visits" v USING (
                SELECT "Start", "HostId", "Kind", "Name", row_number() OVER (PARTITION BY "Start", "HostId", "Kind" ORDER BY "Views" DESC, "Name") AS place
                FROM "Visits" WHERE "Size" = {(int)size} AND "Start" <= {lastStart}) r
            WHERE r.place > {MaxNamesKept} AND v."Size" = {(int)size} AND v."Start" = r."Start" AND v."HostId" = r."HostId" AND v."Kind" = r."Kind" AND v."Name" = r."Name"
            """, ct);
}
