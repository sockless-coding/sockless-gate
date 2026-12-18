using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Auth;

/// <summary>The second step of signing in: a code from the authenticator app, or a recovery code.</summary>
[AllowAnonymous]
public sealed class SignInCodeModel(SignInManager<GateUser> signIn, GateDbContext db) : PageModel
{
    public sealed class CodeInput
    {
        [Required(ErrorMessage = "Enter the code."), StringLength(40)]
        public string Code { get; set; } = "";
    }

    [BindProperty] public CodeInput Input { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }

    /// <summary>Only someone who has just entered the right password gets here.</summary>
    public async Task<IActionResult> OnGetAsync() =>
        await signIn.GetTwoFactorAuthenticationUserAsync() is null ? Redirect("/sign-in") : Page();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (await signIn.GetTwoFactorAuthenticationUserAsync() is not { } user)
            return Redirect("/sign-in");
        if (!ModelState.IsValid)
            return Page();

        // Identity checks neither of these for recovery codes.
        if (!await signIn.CanSignInAsync(user) || await signIn.UserManager.IsLockedOutAsync(user))
            return Refused();

        var code = string.Concat(Input.Code.Where(char.IsAsciiLetterOrDigit));
        var isRecovery = code.Length != 6;
        var result = isRecovery
            ? await signIn.TwoFactorRecoveryCodeSignInAsync(code)
            : await signIn.TwoFactorAuthenticatorSignInAsync(code, isPersistent: false, rememberClient: false);

        if (!result.Succeeded)
        {
            if (isRecovery)
                await signIn.UserManager.AccessFailedAsync(user); // the authenticator path counts failures itself
            if (await signIn.UserManager.IsLockedOutAsync(user))
                await AuditAsync(user, "auth.locked-out", ct);
            return Refused();
        }

        await AuditAsync(user, "auth.signed-in", ct);
        if (isRecovery)
        {
            await AuditAsync(user, "auth.recovery-code-used", ct);
            this.Notify($"You used a recovery code. {await signIn.UserManager.CountRecoveryCodesAsync(user)} are left. You can make new ones here.");
            return Redirect("/account/two-factor");
        }

        return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/overview");
    }

    private PageResult Refused()
    {
        ModelState.AddModelError("", "The code is wrong or has expired, or the account is locked or turned off.");
        return Page();
    }

    private async Task AuditAsync(GateUser user, string action, CancellationToken ct)
    {
        db.Audit.Add(AuditEntry.For(user.UserName!, action, user.UserName!, null, null));
        await db.SaveChangesAsync(ct);
    }
}
