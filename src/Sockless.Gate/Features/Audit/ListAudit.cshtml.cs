using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Audit;

[Authorize(Capabilities.ReadAudit)]
public sealed class ListAuditModel(GateDbContext db) : PageModel
{
    private const int PageSize = 50;

    public List<AuditEntry> Entries { get; private set; } = [];
    public long? Older { get; private set; }

    public async Task OnGetAsync(long? before, CancellationToken ct)
    {
        Entries = await db.Audit.AsNoTracking().Where(a => before == null || a.Id < before).OrderByDescending(a => a.Id).Take(PageSize + 1).ToListAsync(ct);
        if (Entries.Count > PageSize)
        {
            Entries.RemoveAt(PageSize);
            Older = Entries[^1].Id;
        }
    }
}
