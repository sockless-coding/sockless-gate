using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Auth;

[AllowAnonymous]
public sealed class SignInModel(SignInManager<GateUser> signIn, GateDbContext db, IOptions<GateOptions> options) : PageModel
{
    public sealed class SignInInput
    {
        [Required(ErrorMessage = "Enter your username."), StringLength(256)]
        public string UserName { get; set; } = "";

        [Required(ErrorMessage = "Enter your password."), StringLength(256), DataType(DataType.Password)]
        public string Password { get; set; } = "";
    }

    [BindProperty] public SignInInput Input { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }

    public OidcOptions Oidc => options.Value.Oidc;

    public async Task<IActionResult> OnGetAsync(string? problem, CancellationToken ct)
    {
        if (!await db.Users.AnyAsync(ct))
            return Redirect("/setup");
        if (Oidc.IsOn && SignInExternalModel.Describe(problem, Oidc.Label) is { } message)
            ModelState.AddModelError("", message);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!ModelState.IsValid)
            return Page();

        var user = await signIn.UserManager.FindByNameAsync(Input.UserName);
        if (user is null or { IsExternal: true })
        {
            // Spend the same time as for a real account, so response times don't reveal which names exist. Accounts without
            // a password end here too: otherwise anyone could lock them by guessing.
            signIn.UserManager.PasswordHasher.HashPassword(new GateUser(), Input.Password);
        }
        else
        {
            var result = await signIn.PasswordSignInAsync(user, Input.Password, isPersistent: false, lockoutOnFailure: true);
            if (result.Succeeded || result.IsLockedOut)
            {
                db.Audit.Add(AuditEntry.For(user.UserName!, result.Succeeded ? "auth.signed-in" : "auth.locked-out", user.UserName!, null, null));
                await db.SaveChangesAsync(ct);
            }

            if (result.RequiresTwoFactor)
                return RedirectToPage("/Auth/SignInCode", new { ReturnUrl });
            if (result.Succeeded)
                return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/overview");
        }

        ModelState.AddModelError("", "The username or password is wrong, or the account is locked or turned off.");
        return Page();
    }
}
