using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Sockless.Gate.Common;

namespace Sockless.Gate.Features.Auth;

/// <summary>Connects the OpenID Connect provider, when one is configured. What its answer means is decided in SignInExternal.</summary>
public static class OidcSetup
{
    public static void AddOidc(this IServiceCollection services, IConfiguration configuration)
    {
        var settings = configuration.GetSection("Gate:Oidc").Get<OidcOptions>() ?? new();
        if (!settings.IsOn || !settings.IsValid) // an invalid one stops the app with a message, see Program
            return;

        services.AddAuthentication().AddOpenIdConnect(SignInSource.Oidc, oidc =>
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
}
