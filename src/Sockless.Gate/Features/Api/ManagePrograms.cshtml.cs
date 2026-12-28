using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Api;

/// <summary>Tokens with which other programs read the hosts.</summary>
[Authorize(Capabilities.ManageUsers)]
public sealed class ManageProgramsModel(GateDbContext db) : PageModel
{
    public List<ApiToken> Tokens { get; private set; } = [];

    /// <summary>Shown once, right after it was made.</summary>
    public string? Created { get; private set; }

    public async Task OnGetAsync(CancellationToken ct) => Tokens = await db.ApiTokens.AsNoTracking().OrderBy(t => t.Name).ToListAsync(ct);

    public async Task<IActionResult> OnPostAsync(string? name, CancellationToken ct)
    {
        name = name?.Trim() ?? "";
        if (name.Length is 0 or > ApiToken.MaxName)
        {
            ModelState.AddModelError("", $"Enter the name of the program, up to {ApiToken.MaxName} characters.");
        }
        else
        {
            Created = ApiToken.NewSecret();
            db.ApiTokens.Add(new() { Name = name, Hash = ApiToken.HashOf(Created) });
            db.Audit.Add(AuditEntry.For(User.Identity!.Name!, "program.added", name, null, null));
            await db.SaveChangesAsync(ct);
            Response.Headers.CacheControl = "no-store";
        }
        await OnGetAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostDeleteAsync(Guid id, CancellationToken ct)
    {
        if (await db.ApiTokens.FirstOrDefaultAsync(t => t.Id == id, ct) is not { } token)
            return NotFound();
        db.ApiTokens.Remove(token);
        db.Audit.Add(AuditEntry.For(User.Identity!.Name!, "program.removed", token.Name, null, null));
        await db.SaveChangesAsync(ct);
        this.Notify($"{token.Name} can't read the hosts any more.");
        return Redirect("/users/programs");
    }
}
