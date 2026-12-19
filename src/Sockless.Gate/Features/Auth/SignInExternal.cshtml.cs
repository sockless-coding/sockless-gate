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

/// <summary>
/// Sends the user to the OpenID Connect provider, and signs them in when they come back. Accounts are made on first
/// sign-in and recognised by the provider's permanent identifier. They are never matched with a local account by name:
/// whoever can choose a name at the provider could then take that account over.
/// </summary>
[AllowAnonymous]
public sealed class SignInExternalModel(
    UserManager<GateUser> users, SignInManager<GateUser> signIn, GateDbContext db, IOptions<GateOptions> options, TimeProvider time,
    ILogger<SignInExternalModel> logger) : PageModel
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
            await HttpContext.ChallengeAsync(OidcSetup.Scheme, new() { RedirectUri = Url.Page("/Auth/SignInExternal", new { ReturnUrl }) });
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
        var key = $"{subject.Issuer}|{subject.Value}";
        var name = answer.Principal.FindFirst(_oidc.NameClaim)?.Value.Trim() ?? "";
        var role = _oidc.RoleFor([.. answer.Principal.FindAll(_oidc.RoleClaim).Select(c => c.Value)]);

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.LockAsync(GateLock.Users, ct);
        if (!await db.Users.AnyAsync(ct))
            return Redirect("/setup");

        var user = await users.FindByLoginAsync(OidcSetup.Scheme, key);
        if (role is null)
        {
            logger.LogWarning("{Name} signed in at the OpenID Connect provider, but has none of the groups for Sockless Gate in the claim {Claim}", name, _oidc.RoleClaim);
            if (user is not null)
            {
                Check(await users.UpdateSecurityStampAsync(user)); // ends sessions from before the group was taken away
                await transaction.CommitAsync(ct);
            }

            return Problem("no-role");
        }

        if (user is null)
        {
            if (name.Length is 0 or > 64)
                return Problem("no-name");
            if (await users.FindByNameAsync(name) is not null)
                return Problem("name-taken");

            user = new() { UserName = name, Role = role.Value };
            if (!(await users.CreateAsync(user)).Succeeded)
                return Problem("no-name"); // characters that usernames can't have
            Check(await users.AddLoginAsync(user, new(OidcSetup.Scheme, key, _oidc.Label)));
            db.Audit.Add(AuditEntry.For(user.UserName, "user.created", user.UserName, null, user.Snapshot()));
        }
        else if (!await signIn.CanSignInAsync(user))
        {
            return Problem("disabled");
        }
        else if (user.Role != role)
        {
            var before = user.Snapshot();
            user.Role = role.Value;
            Check(await users.UpdateSecurityStampAsync(user));
            db.Audit.Add(AuditEntry.For(user.UserName!, "user.updated", user.UserName!, before, user.Snapshot()));
        }

        db.Audit.Add(AuditEntry.For(user.UserName!, "auth.signed-in", user.UserName!, null, null));
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);

        await signIn.SignInAsync(user, OidcSetup.LimitedSession(time.GetUtcNow()));
        return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/overview");
    }

    private static void Check(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(string.Join(" ", result.Errors.Select(e => e.Description)));
    }

    private RedirectResult Problem(string code) => Redirect($"/sign-in?problem={code}");

    /// <summary>The address only carries a code, so a link can't put words on the sign-in page.</summary>
    public static string? Describe(string? problem, string label) => problem switch
    {
        null => null,
        "unreachable" => $"{label} can't be reached right now. Local accounts still work.",
        "no-role" => $"You are signed in at {label}, but don't have access to Sockless Gate. Ask an administrator to add you to a group.",
        "no-name" => $"{label} sent no username that can be used here. Ask an administrator to check the settings.",
        "name-taken" => "There is already a local account with your username. Ask an administrator to rename it.",
        "disabled" => "Your account is turned off in Sockless Gate.",
        _ => $"Signing in through {label} failed. Try again.",
    };
}
