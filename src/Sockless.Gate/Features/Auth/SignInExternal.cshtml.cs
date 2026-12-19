using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Auth;

/// <summary>Sends the user to the OpenID Connect provider, and signs them in when they come back.</summary>
[AllowAnonymous]
public sealed class SignInExternalModel(
    SignInManager<GateUser> signIn, ExternalAccounts accounts, GateDbContext db, IOptions<GateOptions> options, ILogger<SignInExternalModel> logger) : PageModel
{
    private readonly OidcOptions _oidc = options.Value.Oidc;

    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }

    public async Task<IActionResult> OnGetStartAsync(CancellationToken ct)
    {
        if (!_oidc.IsOn)
            return NotFound();
        if (!await db.Users.AnyAsync(ct))
            return Redirect("/setup"); // the first account is always a local Admin

        try
        {
            await HttpContext.ChallengeAsync(SignInSource.Oidc, new() { RedirectUri = Url.Page("/Auth/SignInExternal", new { ReturnUrl }) });
            return new EmptyResult();
        }
        catch (Exception e) when (e is InvalidOperationException or HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            logger.LogWarning("The OpenID Connect provider could not be reached: {Message}", e.InnerException?.Message ?? e.Message);
            return Problem("unreachable");
        }
    }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!_oidc.IsOn)
            return NotFound();
        var answer = await HttpContext.AuthenticateAsync(IdentityConstants.ExternalScheme);
        if (answer.Principal?.FindFirst("sub") is not { } subject)
            return Redirect("/sign-in");
        await HttpContext.SignOutAsync(IdentityConstants.ExternalScheme);

        // An identifier is only unique within its provider, so one from another provider must not match.
        var (user, problem) = await accounts.UpdateAsync(SignInSource.Oidc, _oidc.Label, $"{subject.Issuer}|{subject.Value}",
            answer.Principal.FindFirst(_oidc.NameClaim)?.Value.Trim() ?? "",
            _oidc.RoleFor([.. answer.Principal.FindAll(_oidc.RoleClaim).Select(c => c.Value)]), ct);
        if (user is null)
            return Problem(problem!);

        db.Audit.Add(AuditEntry.For(user.UserName!, "auth.signed-in", user.UserName!, null, null));
        await db.SaveChangesAsync(ct);
        await signIn.SignInAsync(user, isPersistent: false);
        return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/overview");
    }

    /// <summary>The address only carries a code, so a link can't put words on the sign-in page.</summary>
    private RedirectResult Problem(string code) => Redirect($"/sign-in?problem={code}");
}
