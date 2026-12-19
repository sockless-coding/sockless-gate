using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Tests;

/// <summary>A small OpenID Connect provider with real signatures. It checks the client secret and PKCE.</summary>
public sealed class FakeProvider : IAsyncDisposable
{
    public const string Secret = "oidc-client-secret";

    private sealed record Grant(string Nonce, string Challenge, string RedirectUri, string Subject, string Name, string[] Groups);

    private readonly WebApplication _app;
    private readonly RsaSecurityKey _key = new(RSA.Create(2048)) { KeyId = "test" };
    private readonly ConcurrentDictionary<string, Grant> _grants = [];

    public string Url => _app.Urls.First();

    private FakeProvider()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        _app = builder.Build();
        _app.Urls.Add("http://127.0.0.1:0");
        _app.MapGet("/.well-known/openid-configuration", () => new Dictionary<string, object>
        {
            ["issuer"] = Url, ["authorization_endpoint"] = $"{Url}/authorize", ["token_endpoint"] = $"{Url}/token", ["jwks_uri"] = $"{Url}/keys",
        });
        _app.MapGet("/keys", () =>
        {
            var key = _key.Rsa.ExportParameters(false);
            return new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256", kid = _key.KeyId, n = Base64UrlEncoder.Encode(key.Modulus), e = Base64UrlEncoder.Encode(key.Exponent) } } };
        });
        _app.MapPost("/token", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            if (!_grants.TryRemove(form["code"].ToString(), out var grant) || form["client_secret"] != Secret || form["redirect_uri"] != grant.RedirectUri ||
                Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"].ToString()))) != grant.Challenge)
                return Results.Json(new { error = "invalid_grant" }, statusCode: 400);

            var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Url, Audience = "gate", Expires = DateTime.UtcNow.AddMinutes(5), SigningCredentials = new(_key, SecurityAlgorithms.RsaSha256),
                Claims = new Dictionary<string, object>
                {
                    ["sub"] = grant.Subject, ["preferred_username"] = grant.Name, ["groups"] = grant.Groups, ["nonce"] = grant.Nonce,
                },
            });
            return Results.Json(new { access_token = "unused", token_type = "Bearer", expires_in = 300, id_token = token });
        });
    }

    public static async Task<FakeProvider> StartAsync()
    {
        var provider = new FakeProvider();
        await provider._app.StartAsync();
        return provider;
    }

    /// <summary>The user signs in here, and gets the address that leads back to Gate.</summary>
    public string Approve(Uri authorize, string subject, string name, string[] groups)
    {
        var query = QueryHelpers.ParseQuery(authorize.Query);
        Assert.Equal("code", query["response_type"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        var code = Guid.NewGuid().ToString("N");
        _grants[code] = new(query["nonce"]!, query["code_challenge"]!, query["redirect_uri"]!, subject, name, groups);
        return QueryHelpers.AddQueryString(query["redirect_uri"]!, new Dictionary<string, string?> { ["code"] = code, ["state"] = query["state"] });
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}

/// <summary>Real time plus an offset that a test can move forward.</summary>
public sealed class ShiftedTime : TimeProvider
{
    public TimeSpan Offset { get; set; }
    public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + Offset;
}

public sealed class OidcTests(PostgresFixture postgres) : IAsyncLifetime
{
    private const string Start = "/sign-in/external?handler=Start";

    private FakeProvider _provider = null!;
    private GateApp _app = null!;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private Dictionary<string, string> Settings => new()
    {
        ["Gate:Oidc:Authority"] = _provider.Url, ["Gate:Oidc:ClientId"] = "gate", ["Gate:Oidc:ClientSecret"] = FakeProvider.Secret,
        ["Gate:Oidc:Label"] = "Example login",
        ["Gate:Oidc:AdminGroup"] = "gate-admins", ["Gate:Oidc:OperatorGroup"] = "gate-operators", ["Gate:Oidc:ViewerGroup"] = "gate-viewers",
    };

    public async ValueTask InitializeAsync()
    {
        _provider = await FakeProvider.StartAsync();
        _app = new(postgres.NewDatabase(), Settings);
    }

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        await _provider.DisposeAsync();
    }

    /// <summary>Goes through the provider and back. Returns the browser and where it ended up.</summary>
    private async Task<(HttpClient Browser, string Location)> SignInAsync(string subject, string name, string[] groups, string returnUrl = "")
    {
        var browser = _app.Browser();
        var away = await browser.GetAsync(Start + returnUrl, Ct);
        Assert.Equal(HttpStatusCode.Redirect, away.StatusCode);
        Assert.StartsWith($"{_provider.Url}/authorize", away.Headers.Location!.ToString());

        var back = await browser.GetAsync(_provider.Approve(away.Headers.Location, subject, name, groups), Ct);
        Assert.StartsWith("/sign-in/external", back.Headers.Location?.ToString());
        return (browser, (await browser.GetAsync(back.Headers.Location, Ct)).Headers.Location!.ToString());
    }

    private async Task<GateUser?> UserAsync(string name)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<GateDbContext>().Users.AsNoTracking().FirstOrDefaultAsync(u => u.UserName == name, Ct);
    }

    private static async Task<HttpStatusCode> StatusAsync(HttpClient browser, string url) => (await browser.GetAsync(url, Ct)).StatusCode;

    [Fact]
    public async Task Without_settings_nothing_of_it_is_there()
    {
        await using var app = new GateApp(postgres.NewDatabase());
        await app.SignedInAsync(Role.Admin);
        Assert.DoesNotContain("/sign-in/external", await app.Browser().GetStringAsync("/sign-in", Ct));
        Assert.Equal(HttpStatusCode.NotFound, await StatusAsync(app.Browser(), Start));
        Assert.Equal(HttpStatusCode.NotFound, await StatusAsync(app.Browser(), "/sign-in/external"));
    }

    [Theory]
    [InlineData("Gate:Oidc:Authority", "http://login.example.com")]
    [InlineData("Gate:Oidc:ClientId", "")]
    public async Task Incomplete_settings_stop_the_app(string key, string value)
    {
        await using var app = new GateApp(postgres.NewDatabase(), new(Settings) { [key] = value });
        Assert.Contains("Gate__Oidc", Assert.ThrowsAny<OptionsValidationException>(() => app.Services).Message);
    }

    [Fact]
    public async Task The_first_account_is_always_local()
    {
        await _app.ReadyAsync();
        Assert.Equal("/setup", (await _app.Browser().GetAsync(Start, Ct)).Headers.Location?.ToString());
    }

    [Fact]
    public async Task The_highest_group_decides_the_role()
    {
        await _app.SignedInAsync(Role.Admin);
        Assert.Contains("Sign in with Example login", await _app.Browser().GetStringAsync("/sign-in", Ct));

        var (viewer, location) = await SignInAsync("1", "vera", ["other", "gate-viewers"], "&returnUrl=/hosts");
        Assert.Equal("/hosts", location);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(viewer, "/hosts"));
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(viewer, "/hosts/new"));

        var (admin, _) = await SignInAsync("2", "adam", ["gate-viewers", "gate-admins"]);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(admin, "/users"));
        Assert.Contains("auth.signed-in", await admin.GetStringAsync("/audit", Ct));

        Assert.Equal("/overview", (await SignInAsync("1", "vera", ["gate-viewers"], "&returnUrl=https://evil.example.com")).Location);
    }

    [Fact]
    public async Task Role_changes_and_lost_access_apply_at_the_next_sign_in_to_every_session()
    {
        await _app.SignedInAsync(Role.Admin);
        var (old, _) = await SignInAsync("1", "olga", ["gate-operators"]);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(old, "/hosts/new"));

        // A new name at the provider is still the same account.
        var (current, _) = await SignInAsync("1", "olga.new", ["gate-viewers"]);
        Assert.Equal(Role.Viewer, (await UserAsync("olga"))!.Role);
        Assert.Null(await UserAsync("olga.new"));
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(old, "/hosts"));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(current, "/hosts"));

        var (refused, location) = await SignInAsync("1", "olga", ["something-else"]);
        Assert.Equal("/sign-in?problem=no-role", location);
        Assert.Contains("don't have access", WebUtility.HtmlDecode(await refused.GetStringAsync(location, Ct)));
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(refused, "/hosts"));
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(current, "/hosts"));
    }

    [Fact]
    public async Task A_name_at_the_provider_never_opens_a_local_account()
    {
        await _app.SignedInAsync(Role.Admin, "admin");
        var (browser, location) = await SignInAsync("1", "ADMIN", ["gate-viewers"]);
        Assert.Equal("/sign-in?problem=name-taken", location);
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(browser, "/hosts"));
        Assert.Equal(Role.Admin, (await UserAsync("admin"))!.Role);

        Assert.Equal("/sign-in?problem=no-name", (await SignInAsync("2", "", ["gate-viewers"])).Location);
        Assert.Equal("/sign-in?problem=no-name", (await SignInAsync("2", "<b>", ["gate-viewers"])).Location);
    }

    [Fact]
    public async Task External_accounts_have_no_password_and_dont_count_as_the_last_admin()
    {
        var local = await _app.SignedInAsync(Role.Admin, "local");
        var (external, _) = await SignInAsync("1", "extern", ["gate-admins"]);
        var id = (await UserAsync("extern"))!.Id;
        var localId = (await UserAsync("local"))!.Id;

        // The provider could be down, so the local Admin has to stay.
        var html = await (await external.SubmitAsync($"/users/{localId}", new() { ["Input.UserName"] = "local", ["Input.Role"] = "Viewer", ["Input.Enabled"] = "true" })).TextAsync();
        Assert.Contains("last active Admin", html);

        // Neither a role nor a password can be set here, also not by hand.
        Assert.DoesNotContain("Input.Password", await local.GetStringAsync($"/users/{id}", Ct));
        var saved = await local.SubmitAsync($"/users/{id}", new() { ["Input.UserName"] = "extern", ["Input.Role"] = "Viewer", ["Input.Enabled"] = "true", ["Input.Password"] = GateApp.Password });
        Assert.Equal(HttpStatusCode.Redirect, saved.StatusCode);
        Assert.True(await UserAsync("extern") is { Role: Role.Admin, PasswordHash: null });

        // Guessing a password neither works nor locks the account.
        for (var i = 0; i < 6; i++)
            Assert.Contains("wrong", await (await _app.Browser().SubmitAsync("/sign-in", new() { ["Input.UserName"] = "extern", ["Input.Password"] = GateApp.Password })).TextAsync());
        (external, var location) = await SignInAsync("1", "extern", ["gate-admins"]);
        Assert.Equal("/overview", location);
        Assert.Contains("managed there", await external.GetStringAsync("/account/password", Ct));
        Assert.Equal("/account/password", (await external.GetAsync("/account/two-factor", Ct)).Headers.Location?.ToString());

        // Turned off here, whatever the provider says.
        await local.SubmitAsync($"/users/{id}", new() { ["Input.UserName"] = "extern", ["Input.Enabled"] = "false" });
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(external, "/hosts"));
        Assert.Equal("/sign-in?problem=disabled", (await SignInAsync("1", "extern", ["gate-admins"])).Location);
    }

    [Fact]
    public async Task Answers_that_belong_to_another_browser_are_refused()
    {
        await _app.SignedInAsync(Role.Admin);
        var away = await _app.Browser().GetAsync(Start, Ct);
        var link = _provider.Approve(away.Headers.Location!, "1", "mallory", ["gate-admins"]);

        var victim = _app.Browser();
        Assert.Equal("/sign-in?problem=failed", (await victim.GetAsync(link, Ct)).Headers.Location?.ToString());
        Assert.Equal("/sign-in", (await victim.GetAsync("/sign-in/external", Ct)).Headers.Location?.ToString());
        Assert.Null(await UserAsync("mallory"));
    }

    [Fact]
    public async Task Sessions_end_after_twelve_hours_even_when_used()
    {
        var time = new ShiftedTime();
        await using var app = _app = new GateApp(postgres.NewDatabase(), Settings, services => services.AddSingleton<TimeProvider>(time));
        var local = await app.SignedInAsync(Role.Admin);
        var (external, _) = await SignInAsync("1", "extern", ["gate-viewers"]);
        foreach (var hours in (int[])[4, 8, 11])
        {
            time.Offset = TimeSpan.FromHours(hours);
            Assert.Equal(HttpStatusCode.OK, await StatusAsync(external, "/hosts"));
            Assert.Equal(HttpStatusCode.OK, await StatusAsync(local, "/hosts"));
        }

        time.Offset = TimeSpan.FromHours(12.1);
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(external, "/hosts"));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(local, "/hosts"));
    }

    [Fact]
    public async Task An_unreachable_provider_leaves_local_sign_in_working()
    {
        await using var app = new GateApp(postgres.NewDatabase(), new(Settings) { ["Gate:Oidc:Authority"] = "http://127.0.0.1:9" });
        await app.SignedInAsync(Role.Admin);
        var browser = app.Browser();
        var location = (await browser.GetAsync(Start, Ct)).Headers.Location!.ToString();
        Assert.Equal("/sign-in?problem=unreachable", location);
        Assert.Contains("Local accounts still work", await browser.GetStringAsync(location, Ct));
    }
}
