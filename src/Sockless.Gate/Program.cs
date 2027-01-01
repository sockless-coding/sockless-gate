using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Alerts;
using Sockless.Gate.Features.Api;
using Sockless.Gate.Features.Auth;
using Sockless.Gate.Features.Certificates;
using Sockless.Gate.Features.FirewallRules;
using Sockless.Gate.Features.Issuers;
using Sockless.Gate.Features.Statistics;
using Sockless.Gate.Features.TemporaryChanges;
using Sockless.Gate.Features.TraefikConfig;
using Sockless.Gate.Integrations.ActiveDirectory;
using Sockless.Gate.Integrations.CrowdSec;
using Sockless.Gate.Integrations.Notifications;
using Sockless.Gate.Integrations.Port;
using Sockless.Gate.Integrations.Traefik;

var builder = WebApplication.CreateBuilder(args);
var services = builder.Services;

services.AddOptions<GateOptions>().BindConfiguration("Gate").ValidateDataAnnotations()
    .Validate(gate => gate.Oidc.IsValid, "Gate__Oidc needs an https Authority, a ClientId, and at least one of AdminGroup, OperatorGroup and ViewerGroup.")
    .Validate(gate => gate.ActiveDirectory.IsValid, "Gate__ActiveDirectory needs a Domain, Servers, and at least one of AdminGroup, OperatorGroup and ViewerGroup.").ValidateOnStart();
services.AddDbContext<GateDbContext>((provider, db) =>
    db.UseNpgsql(provider.GetRequiredService<IConfiguration>().GetConnectionString("Gate")));
services.AddSingleton<DatabaseStartup>().AddHostedService(provider => provider.GetRequiredService<DatabaseStartup>());
services.AddHttpContextAccessor();
services.AddSingleton(TimeProvider.System);
services.AddScoped<RoutingChange>();

services.AddDataProtection().SetApplicationName("sockless-gate");
services.AddOptions<KeyManagementOptions>().Configure<IOptions<GateOptions>, ILoggerFactory>((keys, gate, logs) =>
    keys.XmlRepository = new FileSystemXmlRepository(Directory.CreateDirectory(gate.Value.KeysPath), logs));

// Sign-in: local accounts, and optionally an OpenID Connect provider and Active Directory. Authorization below only looks at the role claim.
services.AddAuthentication(IdentityConstants.ApplicationScheme).AddIdentityCookies();
services.AddOidc(builder.Configuration);
services.AddSingleton<IActiveDirectory, ActiveDirectoryClient>();
services.AddScoped<ExternalAccounts>();
services.AddIdentityCore<GateUser>(identity =>
    {
        identity.Password.RequiredLength = 12;
        identity.Password.RequireDigit = identity.Password.RequireUppercase =
            identity.Password.RequireLowercase = identity.Password.RequireNonAlphanumeric = false;
        identity.Password.RequiredUniqueChars = 5;
        identity.Lockout.MaxFailedAccessAttempts = 5;
        identity.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
        identity.Stores.SchemaVersion = IdentitySchemaVersions.Version3; // the first with passkeys
        identity.SignIn.RequireConfirmedAccount = true; // "confirmed" means enabled, see EnabledUsersOnly
    })
    .AddUserStore<GateUserStore>().AddSignInManager().AddDefaultTokenProviders()
    .AddClaimsPrincipalFactory<GateClaimsFactory>();
services.AddScoped<IUserConfirmation<GateUser>, EnabledUsersOnly>();
services.Configure<IdentityPasskeyOptions>(passkey =>
{
    passkey.UserVerificationRequirement = "required"; // a fingerprint, face or PIN, so that it counts as both steps
    passkey.ResidentKeyRequirement = "required"; // so that nobody has to enter a name first
});
services.Configure<SecurityStampValidatorOptions>(o => o.ValidationInterval = TimeSpan.Zero); // role changes apply at once
services.ConfigureApplicationCookie(cookie =>
{
    cookie.Cookie.Name = "sockless-gate";
    cookie.Cookie.SameSite = SameSiteMode.Lax;
    cookie.Cookie.SecurePolicy = builder.Environment.IsDevelopment() ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
    cookie.ExpireTimeSpan = TimeSpan.FromHours(12);
    cookie.LoginPath = "/sign-in";
    cookie.AccessDeniedPath = "/access-denied";
    cookie.Events.OnSigningIn = context =>
    {
        ExternalSession.Limit(context);
        return Task.CompletedTask;
    };
    var checkStamp = cookie.Events.OnValidatePrincipal;
    cookie.Events.OnValidatePrincipal = async context =>
    {
        if (!await ExternalSession.HasEndedAsync(context))
            await checkStamp(context);
    };
});
// Holds the provider's answer for the one redirect between its callback and /sign-in/external.
services.Configure<CookieAuthenticationOptions>(IdentityConstants.ExternalScheme, cookie =>
{
    cookie.Cookie.Name = "sockless-gate-external";
    cookie.Cookie.SecurePolicy = builder.Environment.IsDevelopment() ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
});
// Holds only "this user's password was right" while the second step is open.
services.Configure<CookieAuthenticationOptions>(IdentityConstants.TwoFactorUserIdScheme, cookie =>
{
    cookie.Cookie.Name = "sockless-gate-step2";
    cookie.Cookie.SecurePolicy = builder.Environment.IsDevelopment() ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
});

// Deny by default: without its own policy, an endpoint still needs a signed-in user with a known role.
var authorization = services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().RequireRole(Enum.GetNames<Role>()).Build());
foreach (var (capability, roles) in Capabilities.Grants)
    authorization.AddPolicy(capability, policy => policy.RequireAuthenticatedUser().RequireRole(roles.Select(r => r.ToString())));

services.AddRazorPages(pages =>
{
    pages.RootDirectory = "/Features";
    pages.Conventions.AddPageRoute("/Hosts/EditRoute", "/hosts/{hostId:guid}/routes/new");
    pages.Conventions.AddPageRoute("/Policies/EditPolicy", "/policies/new");
    pages.Conventions.AddPageRoute("/Certificates/UploadCertificate", "/certificates/new");
    pages.Conventions.AddPageRoute("/SignInServices/EditSignInService", "/sign-in-services/new");
    pages.Conventions.AddPageRoute("/Users/EditUser", "/users/new");
    pages.Conventions.AddPageRoute("/Issuers/EditIssuer", "/issuers/new");
    pages.Conventions.AddPageRoute("/FirewallRules/EditFirewallRule", "/firewall-rules/new");
});

services.AddHttpClient<TraefikApi>((provider, http) =>
{
    http.BaseAddress = new Uri(provider.GetRequiredService<IOptions<GateOptions>>().Value.TraefikApiUrl.TrimEnd('/') + "/");
    http.Timeout = TimeSpan.FromSeconds(3);
});
services.AddSingleton<CrowdSecToken>();
services.AddHttpClient<CrowdSecApi>((provider, http) =>
{
    http.BaseAddress = new Uri(provider.GetRequiredService<IOptions<GateOptions>>().Value.CrowdSecApiUrl.TrimEnd('/') + "/");
    http.DefaultRequestHeaders.UserAgent.ParseAdd("sockless-gate/1.0"); // CrowdSec refuses logins without name/version
    http.Timeout = TimeSpan.FromSeconds(5);
});
// No redirects: the token must only go to the address it was entered for.
services.AddHttpClient<PortApi>(http => http.Timeout = TimeSpan.FromSeconds(10)).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
// No redirects, and nothing in the log: the address of a webhook is a secret.
services.AddHttpClient<Notifier>(http => http.Timeout = TimeSpan.FromSeconds(10)).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false }).RemoveAllLoggers();
services.AddSingleton<ProblemBoard>();
services.AddSingleton<SeenCertificates>();
services.AddScoped<FindProblems>();
services.AddSingleton<WatchForProblems>().AddHostedService(provider => provider.GetRequiredService<WatchForProblems>());
services.AddSingleton<SendWeeklySummary>().AddHostedService(provider => provider.GetRequiredService<SendWeeklySummary>());
services.AddSingleton<MatchFirewallRules>().AddHostedService(provider => provider.GetRequiredService<MatchFirewallRules>());
services.AddSingleton<EndTemporaryChanges>().AddHostedService(provider => provider.GetRequiredService<EndTemporaryChanges>());
services.AddSingleton<CollectStrictTrial>().AddHostedService(provider => provider.GetRequiredService<CollectStrictTrial>());
services.AddSingleton<CertificateVault>();
services.AddHostedService<PublishCertificates>();
services.AddSingleton<SecretVault>();
services.AddKeyedSingleton(ServiceSettings.Traefik, (provider, _) =>
    provider.GetRequiredService<IOptions<GateOptions>>().Value is var gate ? new ServiceSettings(gate.TraefikSettingsPath, gate.TraefikStatusPath) : null!);
services.AddKeyedSingleton(ServiceSettings.CrowdSec, (provider, _) =>
    provider.GetRequiredService<IOptions<GateOptions>>().Value is var gate ? new ServiceSettings(gate.CrowdSecSettingsPath, gate.CrowdSecStatusPath) : null!);
services.AddSingleton<PublishFirewallRules>().AddHostedService(provider => provider.GetRequiredService<PublishFirewallRules>());
services.AddSingleton<PublishIssuers>().AddHostedService(provider => provider.GetRequiredService<PublishIssuers>());
services.AddSingleton<CollectStatistics>().AddHostedService(provider => provider.GetRequiredService<CollectStatistics>());

services.AddOptions<ForwardedHeadersOptions>().Configure<IOptions<GateOptions>>((forwarded, gate) =>
{
    forwarded.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    foreach (var network in gate.Value.TrustedProxies)
        forwarded.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
});

var app = builder.Build();

app.UseForwardedHeaders();
app.UseExceptionHandler(error => error.Run(context =>
    context.Response.WriteAsync("Something went wrong in Sockless Gate. The details are in its log. Sites keep working.")));
app.Use((context, next) =>
{
    var headers = context.Response.Headers;
    headers.ContentSecurityPolicy = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'";
    headers.XContentTypeOptions = "nosniff";
    headers["Referrer-Policy"] = "same-origin";
    return next();
});
app.UseRouting();
app.UseWhen(context => context.GetEndpoint()?.Metadata.GetMetadata<PageActionDescriptor>() is not null, pages => pages.Use(async (context, next) =>
{
    if (context.RequestServices.GetRequiredService<DatabaseStartup>().IsReady)
    {
        await next();
        return;
    }

    context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
    context.Response.Headers.RetryAfter = "5";
    await context.Response.WriteAsync("Sockless Gate is starting and waiting for its database. Try again in a few seconds.");
}));
app.UseAuthentication();
app.UseAuthorization();

// Anonymous on purpose: the sign-in page needs its styles, and the health check reveals nothing.
// ShortCircuit skips sign-in for static files. It renews the session cookie on every request, and a response that does so is
// marked no-store: browsers would load every style, font and icon again on every page.
app.MapStaticAssets().AllowAnonymous().ShortCircuit();
app.MapGet("/health", () => "ok").AllowAnonymous();
GetConfig.Map(app);
ListHostsForPrograms.Map(app);
app.MapRazorPages().WithStaticAssets();

app.Run();

public partial class Program;
