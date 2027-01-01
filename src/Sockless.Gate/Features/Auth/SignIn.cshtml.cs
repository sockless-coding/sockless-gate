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
public sealed class SignInModel(SignInManager<GateUser> signIn, ExternalAccounts accounts, GateDbContext db, IOptions<GateOptions> options) : PageModel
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
    public ActiveDirectoryOptions Domain => options.Value.ActiveDirectory;

    public async Task<IActionResult> OnGetAsync(string? problem, CancellationToken ct)
    {
        if (!await db.Users.AnyAsync(ct))
            return Redirect("/setup");
        if (Oidc.IsOn && ExternalAccounts.Describe(problem, Oidc.Label) is { } message)
            ModelState.AddModelError("", message);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!ModelState.IsValid)
            return Page();

        var user = await signIn.UserManager.FindByNameAsync(Input.UserName.Trim());
        if (user is { IsExternal: false })
        {
            // A local account never falls through to the domain, so its password isn't sent there.
            var result = await signIn.PasswordSignInAsync(user, Input.Password, isPersistent: false, lockoutOnFailure: true);
            if (result.IsLockedOut)
                await AuditAsync(user, "auth.locked-out", ct);
            if (result.Succeeded || result.RequiresTwoFactor)
                return await ContinueAsync(user, result, ct);
        }
        else if (Domain.IsOn && Domain.AccountFrom(Input.UserName) is { Length: > 0 } account)
        {
            var (outcome, person) = await accounts.CheckDomainPasswordAsync(account, Input.Password, ct);
            var problem = outcome == PasswordOutcome.Unreachable ? "unreachable" : null;
            if (person is not null)
            {
                var key = accounts.KeyFor(person);
                (user, problem) = await accounts.UpdateAsync(SignInSource.ActiveDirectory, Domain.Label, key, accounts.NameFor(person.Account), Domain.RoleFor(person.Groups), ct);
                if (user is not null)
                {
                    var result = await signIn.ExternalLoginSignInAsync(SignInSource.ActiveDirectory, key, isPersistent: false, bypassTwoFactor: false);
                    if (result.Succeeded || result.RequiresTwoFactor)
                        return await ContinueAsync(user, result, ct);
                }
            }

            if (ExternalAccounts.Describe(problem, Domain.Label) is { } message)
            {
                ModelState.AddModelError("", message);
                return Page();
            }
        }
        else
        {
            // Spend the same time as for a real account, so response times don't reveal which names exist. Accounts of an
            // OpenID Connect provider end here too: otherwise anyone could lock them by guessing.
            signIn.UserManager.PasswordHasher.HashPassword(new GateUser(), Input.Password);
        }

        ModelState.AddModelError("", "The username or password is wrong, or the account is locked or turned off.");
        return Page();
    }

    private async Task<IActionResult> ContinueAsync(GateUser user, Microsoft.AspNetCore.Identity.SignInResult result, CancellationToken ct)
    {
        if (result.RequiresTwoFactor)
            return RedirectToPage("/Auth/SignInCode", new { ReturnUrl });
        await AuditAsync(user, "auth.signed-in", ct);
        return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/overview");
    }

    /// <summary>The question that the browser has the device answer. It names nobody, so it doesn't reveal who has a passkey.</summary>
    public async Task<IActionResult> OnPostPasskeyOptionsAsync()
    {
        Response.Headers.CacheControl = "no-store";
        return Content(await signIn.MakePasskeyRequestOptionsAsync(null), "application/json");
    }

    /// <summary>A passkey is something you have, opened with something you are or know. So no code is asked after it.</summary>
    public async Task<IActionResult> OnPostPasskeyAsync(string? credential, CancellationToken ct)
    {
        ModelState.Clear(); // the other form was not sent
        if (await PasskeyOwnerAsync(credential) is not var (user, passkey))
        {
            ModelState.AddModelError("", "That passkey doesn't work here, or the account is locked or turned off.");
            return Page();
        }

        await signIn.SignInAsync(user, isPersistent: false);
        db.Audit.Add(AuditEntry.For(user.UserName!, "auth.signed-in", user.UserName!, null, new { Passkey = passkey }));
        await db.SaveChangesAsync(ct);
        return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/overview");
    }

    private async Task<(GateUser User, string? Passkey)?> PasskeyOwnerAsync(string? credential)
    {
        if (string.IsNullOrEmpty(credential))
            return null;
        PasskeyAssertionResult<GateUser> answer;
        try
        {
            answer = await signIn.PerformPasskeyAssertionAsync(credential);
        }
        catch (InvalidOperationException)
        {
            return null; // nobody asked in this browser, or too long ago
        }

        // Identity only looks at the passkey, and not at whether its owner may come in.
        if (!answer.Succeeded || answer.User.IsExternal || !await signIn.CanSignInAsync(answer.User) || await signIn.UserManager.IsLockedOutAsync(answer.User))
            return null;
        // Keeps the counter, with which a copied passkey shows.
        return (await signIn.UserManager.AddOrUpdatePasskeyAsync(answer.User, answer.Passkey)).Succeeded ? (answer.User, answer.Passkey.Name) : null;
    }

    private async Task AuditAsync(GateUser user, string action, CancellationToken ct)
    {
        db.Audit.Add(AuditEntry.For(user.UserName!, action, user.UserName!, null, null));
        await db.SaveChangesAsync(ct);
    }
}
