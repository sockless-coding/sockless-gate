using System.Globalization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Sockless.Gate.Common;

namespace Sockless.Gate.Features.Auth;

/// <summary>Connects the OpenID Connect provider, when one is configured. What its answer means is decided in SignInExternal.</summary>
public static class OidcSetup
{
    public const string Scheme = "oidc";

    /// <summary>The role is only checked when signing in, so these sessions end even while they are being used.</summary>
    public static readonly TimeSpan MaxSession = TimeSpan.FromHours(12);
    private const string EndsAt = "gate.ends-at";

    public static void AddOidc(this IServiceCollection services, IConfiguration configuration)
    {
        var settings = configuration.GetSection("Gate:Oidc").Get<OidcOptions>() ?? new();
        if (!settings.IsOn || !settings.IsValid) // an invalid one stops the app with a message, see Program
            return;

        services.AddAuthentication().AddOpenIdConnect(Scheme, oidc =>
        {
            oidc.SignInScheme = IdentityConstants.ExternalScheme;
            oidc.Authority = settings.Authority;
            oidc.RequireHttpsMetadata = !new Uri(settings.Authority).IsLoopback;
            oidc.ClientId = settings.ClientId;
            oidc.ClientSecret = settings.ClientSecret == "" ? null : settings.ClientSecret;
            oidc.BackchannelTimeout = TimeSpan.FromSeconds(10);

            // The answer comes back as an ordinary link, so its cookies don't have to be sent with requests from other sites.
            oidc.ResponseType = OpenIdConnectResponseType.Code;
            oidc.ResponseMode = OpenIdConnectResponseMode.Query;
            oidc.CorrelationCookie.SameSite = oidc.NonceCookie.SameSite = SameSiteMode.Lax;

            oidc.Scope.Clear();
            foreach (var scope in settings.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                oidc.Scope.Add(scope);
            oidc.MapInboundClaims = false;
            oidc.GetClaimsFromUserInfoEndpoint = true;
            oidc.ClaimActions.MapJsonKey(settings.RoleClaim, settings.RoleClaim);
            oidc.ClaimActions.MapJsonKey(settings.NameClaim, settings.NameClaim);
            oidc.SaveTokens = false;
            oidc.RemoteSignOutPath = default;

            oidc.Events.OnRemoteFailure = context =>
            {
                context.HttpContext.RequestServices.GetRequiredService<ILogger<SignInExternalModel>>()
                    .LogWarning("Sign-in through the OpenID Connect provider failed: {Message}", context.Failure?.Message);
                context.Response.Redirect("/sign-in?problem=failed");
                context.HandleResponse();
                return Task.CompletedTask;
            };
        });
    }

    public static AuthenticationProperties LimitedSession(DateTimeOffset now) =>
        new() { Items = { [EndsAt] = (now + MaxSession).ToString("O", CultureInfo.InvariantCulture) } };

    /// <summary>
    /// Needed besides the cookie's own expiry, because that moves forward on every request: the security stamp check
    /// renews the cookie each time.
    /// </summary>
    public static async Task<bool> HasEndedAsync(CookieValidatePrincipalContext context)
    {
        if (!context.Properties.Items.TryGetValue(EndsAt, out var text) ||
            context.HttpContext.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow() < DateTimeOffset.Parse(text!, CultureInfo.InvariantCulture))
            return false;
        context.RejectPrincipal();
        await context.HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        return true;
    }
}
