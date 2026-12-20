using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.SignInServices;

[Authorize(Capabilities.ManagePolicies)]
public sealed class ListSignInServicesModel(GateDbContext db) : PageModel
{
    public List<(SignInService Service, List<string> Hosts)> Rows { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        var hosts = await db.Hosts.AsNoTracking().Where(h => h.SignInServiceId != null).OrderBy(h => h.Name).Select(h => new { h.Name, h.SignInServiceId }).ToListAsync(ct);
        Rows = [.. (await db.SignInServices.AsNoTracking().OrderBy(s => s.Name).ToListAsync(ct))
            .Select(s => (s, hosts.Where(h => h.SignInServiceId == s.Id).Select(h => h.Name).ToList()))];
    }
}
