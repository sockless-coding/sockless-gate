using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Auth;

[Authorize(Capabilities.View)]
public sealed class ChangePasswordModel(UserManager<GateUser> users, SignInManager<GateUser> signIn, ExternalAccounts accounts, GateDbContext db) : PageModel
{
    public sealed class PasswordInput
    {
        [Required(ErrorMessage = "Enter your current password."), DataType(DataType.Password)]
        public string Current { get; set; } = "";

        [Required(ErrorMessage = "Enter a new password."), StringLength(256), DataType(DataType.Password)]
        public string New { get; set; } = "";
    }

    [BindProperty] public PasswordInput Input { get; set; } = new();

    public bool IsExternal { get; private set; }
    public bool IsFromDomain { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        if (await users.GetUserAsync(User) is not { } user)
            return Challenge();
        IsExternal = user.IsExternal;
        IsFromDomain = await accounts.IsFromDomainAsync(user);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (await users.GetUserAsync(User) is not { } user)
            return Challenge();
        IsExternal = user.IsExternal;
        IsFromDomain = await accounts.IsFromDomainAsync(user);
        if (!ModelState.IsValid || IsExternal)
            return Page();

        var result = await users.ChangePasswordAsync(user, Input.Current, Input.New);
        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError("", error.Description);
            return Page();
        }

        db.Audit.Add(AuditEntry.For(user.UserName!, "user.password-changed", user.UserName!, null, null));
        await db.SaveChangesAsync(ct);
        await signIn.RefreshSignInAsync(user);
        this.Notify("Password changed. Other sessions were signed out.");
        return Redirect("/account/password");
    }
}
