using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.CrowdSec;

namespace Sockless.Gate.Features.Hosts;

/// <summary>What Strict would have refused on a host that only tries it, and the button to turn it on.</summary>
[Authorize(Capabilities.ViewVisitedPages), Authorize(Capabilities.ManageHosts)]
public sealed class GetStrictTrialModel(GateDbContext db, RoutingChange routing, CrowdSecApi crowdSec) : PageModel
{
    public const int MaxPaths = 50;

    public sealed record PathReport(string Path, long Requests, List<(string Rule, string Description)> Rules);

    [BindProperty(SupportsGet = true)] public Guid Id { get; set; }
    public ProxyHost Host { get; private set; } = null!;

    /// <summary>The level being tried, or null when the host doesn't try one now.</summary>
    public FirewallLevel? Tried { get; private set; }
    public List<PathReport> Reports { get; private set; } = [];
    public bool HasMore { get; private set; }
    public TrialCounts? Counts { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await db.Hosts.AsNoTracking().Include(h => h.Exceptions).FirstOrDefaultAsync(h => h.Id == Id, ct) is not { } host)
            return NotFound();

        Host = host;
        Tried = host.WafEnabled ? host.FirewallLevel.Tries() : null;
        var matches = await db.TrialMatches.AsNoTracking().Where(t => t.HostId == Id).ToListAsync(ct);
        var reports = matches.GroupBy(m => m.Path).Select(path => new PathReport(path.Key,
                path.Where(m => m.Rule == TrialMatch.AnyRule).Sum(m => m.Requests),
                [.. path.Where(m => m.Rule != TrialMatch.AnyRule && !host.Exceptions.Exists(e => e.Covers(m.Rule, path.Key)))
                    .OrderByDescending(m => m.Day).DistinctBy(m => m.Rule).OrderBy(m => m.Rule).Select(m => (m.Rule, m.Description))]))
            .Where(r => r.Rules.Count > 0).OrderByDescending(r => r.Requests).ThenBy(r => r.Path, StringComparer.Ordinal).ToList();
        (Reports, HasMore) = ([.. reports.Take(MaxPaths)], reports.Count > MaxPaths);
        if (Tried is { } tried)
            Counts = await crowdSec.GetTrialCountsAsync(tried, ct);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var level = "";
        var violations = await routing.ApplyAsync(state =>
        {
            if (state.Hosts.Find(h => h.Id == Id) is not { } host || host.FirewallLevel.Tries() is not { } tried)
                return null;
            var before = host.Snapshot();
            host.FirewallLevel = tried;
            level = tried.Label();
            return new("host.updated", host.Name, before, host.Snapshot());
        }, ct);

        if (violations.Count > 0)
        {
            this.AddViolations(violations, this, Id);
            return await OnGetAsync(ct);
        }

        if (level != "")
            this.Notify($"The firewall level is now {level}. It works within a few seconds.");
        return Redirect($"/hosts/{Id}");
    }
}
