using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.CrowdSec;
using Sockless.Gate.Integrations.Traefik;

namespace Sockless.Gate.Features.Alerts;

/// <param name="Patience">How long it has to last before it is worth a message.</param>
/// <param name="Stage">Higher when it is worse.</param>
public sealed record Problem(string Key, AlertKind Kind, string Title, string Message, TimeSpan Patience = default, int Stage = 0);

/// <param name="Unknown">Starts of keys that couldn't be checked now, so they are neither there nor solved.</param>
public sealed record Findings(List<Problem> Problems, List<string> Unknown);

/// <summary>Remembers certificates between rounds, because looking at each of them every minute would be a waste.</summary>
public sealed class SeenCertificates
{
    public ConcurrentDictionary<string, (DateTimeOffset Again, Problem? Problem)> Hosts { get; } = [];
}

/// <summary>Looks at everything that can give an alert. Messages name hosts, but never visitors' addresses.</summary>
public sealed class FindProblems(GateDbContext db, TraefikApi traefik, CrowdSecApi crowdSec, ProblemBoard board, SeenCertificates seen, IOptions<GateOptions> options)
{
    /// <summary>Enough errors to rule out a single visitor with a broken page, and a large enough part of all requests.</summary>
    public const int MinErrors = 20, MinErrorPercent = 25;

    /// <summary>Scanners come by all the time, so only far more than usual counts.</summary>
    public const int MinBlocked = 300, TimesUsual = 10;

    public static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    /// <summary>Backups don't start and end at exactly the same time every day.</summary>
    public static readonly TimeSpan BackupSlack = TimeSpan.FromHours(2);
    private static readonly TimeSpan Usual = TimeSpan.FromDays(7), Outage = TimeSpan.FromMinutes(3);

    public async Task<Findings> LookAsync(DateTimeOffset now, CancellationToken ct)
    {
        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        var state = await db.LoadRoutingAsync(ct);
        List<Problem> found = [];
        List<string> unknown = [];

        if (board[ProblemBoard.Config] is { } config)
            found.Add(new("config", AlertKind.Services, "Changes don't reach Traefik", $"The configuration breaks a rule, so Traefik keeps the last good one. {config}", TimeSpan.FromMinutes(1)));
        if (board[ProblemBoard.Statistics] is { } statistics)
            found.Add(new("statistics", AlertKind.Statistics, "No new statistics", $"{statistics} Sites are not affected.", Window));

        await CheckBackupAsync(now, found, ct);
        await CheckCrowdSecAsync(state, found, ct);
        await CheckRoutesAsync(state, found, unknown, ct);
        await CheckBackendsAsync(state, found, unknown, ct);
        CheckUploaded(state, now, found);
        await CheckServedAsync(state, now, found, ct);
        await CheckTrafficAsync(state, now, found, ct);
        return new(found, unknown);
    }

    private async Task CheckBackupAsync(DateTimeOffset now, List<Problem> found, CancellationToken ct)
    {
        var days = await db.AlertSettings.Select(s => (int?)s.BackupDays).SingleOrDefaultAsync(ct) ?? AlertSettings.DefaultBackupDays;
        const string advice = "Without one, hosts, certificates and keys can't be brought back. Run backup.sh on the server, and check that it still runs every night.";
        if (await db.LastBackup.SingleOrDefaultAsync(ct) is not { } last)
            found.Add(new("backup", AlertKind.Backups, "There is no backup yet", advice, TimeSpan.FromDays(days)));
        else if (now - last.At > TimeSpan.FromDays(days) + BackupSlack)
            found.Add(new("backup", AlertKind.Backups, $"No backup since {last.At.UtcDateTime:yyyy-MM-dd}", advice));
    }

    private async Task CheckCrowdSecAsync(RoutingState state, List<Problem> found, CancellationToken ct)
    {
        var inspected = state.Hosts.Where(h => h is { Enabled: true, WafEnabled: true }).ToLookup(state.CrowdSecOutage);
        if (inspected.Count == 0 || await crowdSec.IsUpAsync(ct))
            return;
        List<string> effects = [];
        if (inspected[OutageAction.Block].Any())
            effects.Add($"These sites refuse visitors: {Names(inspected[OutageAction.Block])}.");
        if (inspected[OutageAction.Serve].Any())
            effects.Add($"These are served without inspection: {Names(inspected[OutageAction.Serve])}.");
        found.Add(new("crowdsec", AlertKind.Services, "CrowdSec is down", string.Join(" ", effects), Outage));
    }

    private async Task CheckRoutesAsync(RoutingState state, List<Problem> found, List<string> unknown, CancellationToken ct)
    {
        if (await traefik.GetOurRoutersAsync(ct) is not { } routers)
        {
            unknown.Add("route:");
            found.Add(new("traefik", AlertKind.Services, "Traefik can't be reached", "Sites may be down.", Outage));
            return;
        }

        foreach (var host in state.Hosts.Where(h => h.Enabled))
        {
            string[] names = [host.RouterName, .. host.Routes.Select(r => r.RouterName(host))];
            var errors = names.Select(routers.GetValueOrDefault).OfType<TraefikRouter>().Where(r => r.Status != "enabled").SelectMany(r => r.Error ?? []).Distinct().ToList();
            if (names.Any(n => routers.GetValueOrDefault(n)?.Status != "enabled"))
                found.Add(new($"route:{host.Id}", AlertKind.Services, $"Traefik doesn't serve {host.Name} as configured",
                    errors.Count > 0 ? string.Join(" ", errors) : "A route is missing there.", Outage));
        }
    }

    /// <summary>Traefik does the checking, because Gate has no way to the backends.</summary>
    private async Task CheckBackendsAsync(RoutingState state, List<Problem> found, List<string> unknown, CancellationToken ct)
    {
        // Whoever puts a host in maintenance expects its backend to go away.
        var checks = BackendCheck.For(state.Hosts.Where(h => h is { Enabled: true, Maintenance: false }));
        if (checks.Count == 0)
            return;
        var backends = await traefik.GetBackendsAsync(ct);
        foreach (var check in checks)
        {
            var key = $"backend:{check.Name}";
            if (backends is null || !backends.TryGetValue(check.Address, out var answers))
                unknown.Add(key);
            else if (!answers)
                found.Add(new(key, AlertKind.Backends, $"The backend of {Some(check.Users)} doesn't answer",
                    "Traefik can't connect to it, so visitors get an error. Check that the app and its machine are running.", Outage));
        }
    }

    private static void CheckUploaded(RoutingState state, DateTimeOffset now, List<Problem> found)
    {
        foreach (var certificate in state.CertificatesInUse().Where(c => c.ExpiresSoon(now)))
        {
            var left = certificate.NotAfter - now;
            found.Add(new($"certificate:{certificate.Id}", AlertKind.Certificates,
                left <= TimeSpan.Zero ? $"The certificate '{certificate.Name}' has expired" : $"The certificate '{certificate.Name}' expires on {certificate.NotAfter:yyyy-MM-dd}",
                "It was uploaded, so it isn't renewed automatically. Replace it under Certificates.",
                Stage: left <= TimeSpan.Zero ? 2 : left < TimeSpan.FromDays(7) ? 1 : 0));
        }
    }

    /// <summary>Automatic certificates belong to Traefik, so the only way to know is to look at what it serves.</summary>
    private async Task CheckServedAsync(RoutingState state, DateTimeOffset now, List<Problem> found, CancellationToken ct)
    {
        var watched = state.Hosts.Where(h => h is { Enabled: true, CertificateSource: CertificateSource.Acme }).ToDictionary(h => h.PrimaryHostname, h => h.Name);
        if (state.Settings.OwnIssuer is not null && options.Value.OwnHostname != "")
            watched.TryAdd(options.Value.OwnHostname, "Sockless Gate itself");
        foreach (var gone in seen.Hosts.Keys.Where(name => !watched.ContainsKey(name)))
            seen.Hosts.TryRemove(gone, out _);

        foreach (var (hostname, name) in watched)
        {
            if (!seen.Hosts.TryGetValue(hostname, out var last) || now >= last.Again)
            {
                // Without an answer, what was known stays.
                if (await traefik.GetServedCertificateAsync(hostname, ct) is { } served)
                {
                    var problem = ProblemOf(served, hostname, name, now);
                    seen.Hosts[hostname] = last = (now + (problem is null ? TimeSpan.FromHours(1) : TimeSpan.FromMinutes(5)), problem);
                }
            }

            if (last.Problem is { } still)
                found.Add(still);
        }

        Problem? ProblemOf(ServedCertificate served, string hostname, string name, DateTimeOffset at)
        {
            if (served.IsPlaceholder)
                return new($"served:{hostname}", AlertKind.Certificates, $"{name} has no certificate", "Visitors get a warning. See Certificate issuers for what Traefik says about it.", TimeSpan.FromMinutes(30));
            // Those are reported by CheckUploaded.
            if (state.Certificates.Exists(c => c.Thumbprint == served.Thumbprint) || served.NotAfter - at >= (served.NotAfter - served.NotBefore) / 10)
                return null;
            // Traefik renews long before this, so it must have failed several times.
            return new($"served:{hostname}", AlertKind.Certificates, $"The certificate of {name} isn't renewed",
                $"It expires on {served.NotAfter:yyyy-MM-dd HH:mm} UTC. See Certificate issuers for what Traefik says about it.", Stage: served.NotAfter <= at ? 2 : 1);
        }
    }

    private async Task CheckTrafficAsync(RoutingState state, DateTimeOffset now, List<Problem> found, CancellationToken ct)
    {
        var names = state.Hosts.ToDictionary(h => h.Id, h => h.Name);
        var from = now - Window;
        var recent = await db.Traffic.Where(t => t.Size == BucketSize.Minute && t.Start >= from)
            .GroupBy(t => new { t.HostId, t.Outcome }).Select(g => new { g.Key.HostId, g.Key.Outcome, Requests = g.Sum(t => t.Requests) }).ToListAsync(ct);

        foreach (var host in recent.GroupBy(r => r.HostId).Where(g => names.ContainsKey(g.Key)))
        {
            var errors = host.Where(r => r.Outcome == Outcome.BackendError).Sum(r => r.Requests);
            var answered = errors + host.Where(r => r.Outcome == Outcome.Served).Sum(r => r.Requests);
            if (errors >= MinErrors && errors * 100 >= answered * MinErrorPercent)
                found.Add(new($"errors:{host.Key}", AlertKind.Errors, $"{names[host.Key]} has many errors", $"{errors} of {answered} requests in the last {Window.TotalMinutes:0} minutes ended with one."));

            var blocked = host.Where(r => Outcomes.Blocked.Contains(r.Outcome)).ToList();
            var count = blocked.Sum(r => r.Requests);
            if (count < MinBlocked)
                continue;
            var start = now - Usual;
            var usual = await db.Traffic.Where(t => t.Size == BucketSize.Hour && t.HostId == host.Key && t.Start >= start && t.Start < from && Outcomes.Blocked.Contains(t.Outcome)).SumAsync(t => t.Requests, ct)
                / (Usual / Window);
            if (count >= usual * TimesUsual)
                found.Add(new($"blocked:{host.Key}", AlertKind.Blocked, $"Many blocked requests on {names[host.Key]}",
                    $"{count} in the last {Window.TotalMinutes:0} minutes, mostly for this reason: {blocked.MaxBy(r => r.Requests)!.Outcome.Label()}. They were refused, so there may be nothing to do."));
        }
    }

    /// <summary>Short enough for a title.</summary>
    private static string Some(IReadOnlyList<string> names) => names.Count <= 4 ? string.Join(", ", names) : $"{string.Join(", ", names.Take(3))} and {names.Count - 3} more";

    private static string Names(IEnumerable<ProxyHost> hosts) => string.Join(", ", hosts.Select(h => h.Name));
}
