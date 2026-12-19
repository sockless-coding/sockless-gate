using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Common;

/// <summary>Puts the stored role in the cookie. For external users it is stored at every sign-in.</summary>
public sealed class GateClaimsFactory(UserManager<GateUser> users, IOptions<IdentityOptions> options)
    : UserClaimsPrincipalFactory<GateUser>(users, options)
{
    protected override async Task<ClaimsIdentity> GenerateClaimsAsync(GateUser user)
    {
        var identity = await base.GenerateClaimsAsync(user);
        identity.AddClaim(new Claim(Options.ClaimsIdentity.RoleClaimType, user.Role.ToString()));
        if (user.IsExternal)
            identity.AddClaim(new Claim(ExternalSession.Claim, "true"));
        return identity;
    }
}

/// <summary>Where an account without a password here comes from. Stored with the account.</summary>
public static class SignInSource
{
    public const string Oidc = "oidc", ActiveDirectory = "ad";
}

/// <summary>
/// The groups of external users are only checked when they sign in, so their sessions end even while they are used. The
/// cookie's own expiry can't do that: the security stamp check renews it on every request.
/// </summary>
public static class ExternalSession
{
    public const string Claim = "gate.external";
    private const string EndsAt = "gate.ends-at";
    private static readonly TimeSpan Max = TimeSpan.FromHours(12);

    public static void Limit(CookieSigningInContext context)
    {
        if (context.Principal?.HasClaim(c => c.Type == Claim) == true)
            context.Properties.Items.TryAdd(EndsAt, (Now(context.HttpContext) + Max).ToString("O", CultureInfo.InvariantCulture));
    }

    public static async Task<bool> HasEndedAsync(CookieValidatePrincipalContext context)
    {
        if (!context.Properties.Items.TryGetValue(EndsAt, out var text) || Now(context.HttpContext) < DateTimeOffset.Parse(text!, CultureInfo.InvariantCulture))
            return false;
        context.RejectPrincipal();
        await context.HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        return true;
    }

    private static DateTimeOffset Now(HttpContext http) => http.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
}

public sealed class EnabledUsersOnly : IUserConfirmation<GateUser>
{
    public Task<bool> IsConfirmedAsync(UserManager<GateUser> manager, GateUser user) => Task.FromResult(user.Enabled);
}
