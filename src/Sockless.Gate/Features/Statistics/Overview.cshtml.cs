using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Statistics;

/// <summary>Traffic and blocks for all hosts, or for one.</summary>
[Authorize(Capabilities.View)]
public sealed class OverviewModel(GateDbContext db, CollectStatistics collector, TimeProvider clock) : PageModel
{
    [BindProperty(SupportsGet = true)] public Guid? HostId { get; set; }
    [BindProperty(SupportsGet = true)] public string? Period { get; set; }

    public StatisticsPeriod Selected { get; private set; } = null!;
    public string? HostName { get; private set; }
    public Dictionary<Guid, string> HostNames { get; private set; } = [];
    public List<SeriesPoint> Series { get; private set; } = [];
    public TrafficSum Total { get; private set; } = null!;
    public List<TrafficSum> Hosts { get; private set; } = [];
    public List<NamedCount> Reasons { get; private set; } = [];
    public List<NamedCount> Countries { get; private set; } = [];
    public List<NamedCount> BlockedCountries { get; private set; } = [];

    public List<NamedCount> Referrers { get; private set; } = [];
    public List<NamedCount> Browsers { get; private set; } = [];
    public List<NamedCount> Systems { get; private set; } = [];

    /// <summary>Null when the user may not see visited pages.</summary>
    public List<NamedCount>? Pages { get; private set; }

    /// <summary>Null when the user may not see client addresses.</summary>
    public List<NamedCount>? Addresses { get; private set; }
    public string? Problem => collector.Problem;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        HostNames = await db.Hosts.AsNoTracking().ToDictionaryAsync(h => h.Id, h => h.Name, ct);
        if (HostId is { } id)
        {
            if (!HostNames.TryGetValue(id, out var name))
                return NotFound();
            HostName = name;
        }

        Selected = StatisticsPeriod.From(Period);
        var query = new StatisticsQuery(db, Selected, clock.GetUtcNow(), HostId);
        Series = await query.SeriesAsync(ct);
        Hosts = await query.HostsAsync(ct);
        Total = TrafficSum.Of(Hosts);
        Reasons = await query.ReasonsAsync(ct);
        Countries = await query.CountriesAsync(blockedOnly: false, ct);
        BlockedCountries = await query.CountriesAsync(blockedOnly: true, ct);
        Referrers = await query.ReferrersAsync(ct);
        Browsers = await query.BrowsersAsync(ct);
        Systems = await query.SystemsAsync(ct);
        Pages = User.Can(Capabilities.ViewVisitedPages) ? await query.PagesAsync(ct) : null;
        Addresses = User.Can(Capabilities.ViewClientIps) ? await query.AddressesAsync(ct) : null;
        return Page();
    }

    public string ChartData(string name, string type, Func<SeriesPoint, long> value) => JsonSerializer.Serialize(
        new { name, type, labels = Series.Select(p => Selected.Format(p.At)), values = Series.Select(value) }, JsonSerializerOptions.Web);

    public static string Number(long n) => n switch
    {
        < 10_000 => n.ToString("N0", CultureInfo.InvariantCulture),
        < 1_000_000 => (n / 1e3).ToString("0.0", CultureInfo.InvariantCulture) + "K",
        < 1_000_000_000 => (n / 1e6).ToString("0.0", CultureInfo.InvariantCulture) + "M",
        _ => (n / 1e9).ToString("0.0", CultureInfo.InvariantCulture) + "B",
    };

    public static string Share(long part, long whole) =>
        part == 0 || whole == 0 ? "0%"
        : (double)part / whole < 0.001 ? "<0.1%"
        : (100.0 * part / whole).ToString("0.0", CultureInfo.InvariantCulture) + "%";

    public static string Size(long bytes) => bytes switch
    {
        < 1L << 20 => FormattableString.Invariant($"{bytes / 1024.0:0.0} KB"),
        < 1L << 30 => FormattableString.Invariant($"{bytes / 1048576.0:0.0} MB"),
        _ => FormattableString.Invariant($"{bytes / 1073741824.0:0.0} GB"),
    };
}
