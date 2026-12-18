using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Users;

[Authorize(Capabilities.ManageUsers)]
public sealed class ListUsersModel(GateDbContext db) : PageModel
{
    public List<GateUser> Users { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct) => Users = await db.Users.AsNoTracking().OrderBy(u => u.UserName).ToListAsync(ct);
}
