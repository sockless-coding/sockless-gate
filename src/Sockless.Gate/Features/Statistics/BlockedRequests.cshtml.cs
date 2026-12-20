using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Statistics;

/// <summary>A ranked list on the overview, with a bar per row.</summary>
public sealed record Ranking(string Title, string Column, string Empty, List<NamedCount> Rows, string Unit = "Requests");

/// <summary>Recent refused requests, one by one. The client address is only loaded for users who may see it.</summary>
[Authorize(Capabilities.View)]
public sealed class BlockedRequestsModel(GateDbContext db) : PageModel
{
    private const int PageSize = 50;

    public sealed record Row(
        long Id, DateTimeOffset At, Guid HostId, string Host, Outcome Outcome, string Country, string Method, string Path, string? Rule, string? ClientIp);

    [BindProperty(SupportsGet = true)] public Guid? HostId { get; set; }
    [BindProperty(SupportsGet = true)] public Outcome? Reason { get; set; }
    [BindProperty(SupportsGet = true)] public long? Before { get; set; }

    public List<(Guid Id, string Name)> Hosts { get; private set; } = [];
    public List<Row> Rows { get; private set; } = [];
    public long? Older { get; private set; }
    public bool ShowAddresses => User.Can(Capabilities.ViewClientIps);

    public async Task OnGetAsync(CancellationToken ct)
    {
        var hosts = await db.Hosts.AsNoTracking().OrderBy(h => h.Name).Select(h => new { h.Id, h.Name }).ToListAsync(ct);
        Hosts = [.. hosts.Select(h => (h.Id, h.Name))];

        var addresses = ShowAddresses;
        Rows = await db.BlockedRequests.AsNoTracking()
            .Where(b => (HostId == null || b.HostId == HostId) && (Reason == null || b.Outcome == Reason) && (Before == null || b.Id < Before))
            .Join(db.Hosts, b => b.HostId, h => h.Id, (b, h) => new { Request = b, h.Name })
            .OrderByDescending(x => x.Request.Id).Take(PageSize + 1)
            .Select(x => new Row(x.Request.Id, x.Request.At, x.Request.HostId, x.Name, x.Request.Outcome, x.Request.Country,
                x.Request.Method, x.Request.Path, x.Request.Rule, addresses ? x.Request.ClientIp : null))
            .ToListAsync(ct);
        if (Rows.Count > PageSize)
        {
            Rows.RemoveAt(PageSize);
            Older = Rows[^1].Id;
        }
    }
}
