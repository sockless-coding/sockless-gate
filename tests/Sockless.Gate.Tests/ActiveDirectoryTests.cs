using System.Collections.Concurrent;
using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.ActiveDirectory;

namespace Sockless.Gate.Tests;

/// <summary>Stands in for the domain. The real client is checked against a domain controller in the stack checks.</summary>
public sealed class FakeDirectory : IActiveDirectory
{
    public const string Password = "domain password";

    public ConcurrentDictionary<string, DirectoryUser> Users { get; } = new(StringComparer.OrdinalIgnoreCase);
    public ConcurrentQueue<string> Asked { get; } = [];
    public bool IsDown { get; set; }

    public void Add(string account, params string[] groups) =>
        Users[account] = new(Users.TryGetValue(account, out var old) ? old.Id : Guid.NewGuid(), account, groups);

    public Task<DirectoryAnswer> AuthenticateAsync(string account, string password, CancellationToken ct)
    {
        Asked.Enqueue(account);
        return Task.FromResult(IsDown ? new DirectoryAnswer(DirectoryOutcome.Unreachable)
            : password == Password && Users.TryGetValue(account, out var user) ? new(DirectoryOutcome.Accepted, user) : new(DirectoryOutcome.Refused));
    }
}

public sealed class ActiveDirectoryTests : IAsyncDisposable
{
    private readonly PostgresFixture _postgres;
    private readonly FakeDirectory _domain = new();
    private readonly ShiftedTime _time = new();
    private readonly GateApp _app;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static Dictionary<string, string> Settings => new()
    {
        ["Gate:ActiveDirectory:Domain"] = "corp.example.com", ["Gate:ActiveDirectory:Servers"] = "dc1.corp.example.com",
        ["Gate:ActiveDirectory:AdminGroup"] = "gate-admins", ["Gate:ActiveDirectory:OperatorGroup"] = "gate-operators",
    };

    public ActiveDirectoryTests(PostgresFixture postgres)
    {
        _postgres = postgres;
        _app = new(postgres.NewDatabase(), Settings, services => services.AddSingleton<IActiveDirectory>(_domain).AddSingleton<TimeProvider>(_time));
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<(HttpClient Browser, HttpResponseMessage Response)> SignInAsync(string name, string password = FakeDirectory.Password)
    {
        var browser = _app.Browser();
        return (browser, await browser.SubmitAsync("/sign-in", new() { ["Input.UserName"] = name, ["Input.Password"] = password }));
    }

    private async Task<HttpClient> SignedInAsync(string name)
    {
        var (browser, response) = await SignInAsync(name);
        Assert.True(response.Headers.Location?.ToString() == "/overview", await response.TextAsync());
        return browser;
    }

    private async Task<string> RefusedAsync(string name, string password = FakeDirectory.Password)
    {
        var (browser, response) = await SignInAsync(name, password);
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(browser, "/hosts"));
        return await response.TextAsync();
    }

    private async Task<GateUser?> UserAsync(string name)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<GateDbContext>().Users.AsNoTracking().FirstOrDefaultAsync(u => u.UserName == name, Ct);
    }

    private static async Task<HttpStatusCode> StatusAsync(HttpClient browser, string url) => (await browser.GetAsync(url, Ct)).StatusCode;

    [Theory]
    [InlineData("adam", "adam")]
    [InlineData(" adam ", "adam")]
    [InlineData("adam@CORP.example.com", "adam")]
    [InlineData(@"CORP\adam", "adam")]
    [InlineData(@"corp.example.com\adam", "adam")]
    [InlineData("adam@other.example.com", null)]
    [InlineData(@"OTHER\adam", null)]
    [InlineData(@"CORP\x\adam", "CORP\\x\\adam")] // not a name any domain has, so the client refuses it
    public void Names_can_be_written_in_the_usual_ways(string text, string? account) =>
        Assert.Equal(account, new ActiveDirectoryOptions { Domain = "corp.example.com" }.AccountFrom(text));

    [Fact]
    public void Values_cant_change_the_meaning_of_a_search() =>
        Assert.Equal(@"a\2a\29\28b=\5c\00", ActiveDirectoryClient.Escape("a*)(b=\\\0"));

    [Theory]
    [InlineData("")]
    [InlineData("a)(objectClass=*")]
    [InlineData("other@domain")]
    [InlineData("adam\n")]
    public async Task Impossible_names_and_empty_passwords_are_never_sent(string account)
    {
        // The address leads nowhere, so "refused" means that nothing was tried.
        var settings = Options.Create(new GateOptions { ActiveDirectory = new() { Domain = "corp.example.com", Servers = "127.0.0.1:9", AdminGroup = "x" } });
        var client = new ActiveDirectoryClient(settings, Microsoft.Extensions.Logging.Abstractions.NullLogger<ActiveDirectoryClient>.Instance);
        Assert.Equal(DirectoryOutcome.Refused, (await client.AuthenticateAsync(account, "password", Ct)).Outcome);
        Assert.Equal(DirectoryOutcome.Refused, (await client.AuthenticateAsync("adam", "", Ct)).Outcome);
        Assert.Equal(DirectoryOutcome.Unreachable, (await client.AuthenticateAsync("adam", "password", Ct)).Outcome);
    }

    [Theory]
    [InlineData("Servers", "")]
    [InlineData("Servers", "dc1.corp.example.com:ldap")]
    [InlineData("Domain", "not a domain")]
    public async Task Incomplete_settings_stop_the_app(string key, string value)
    {
        await using var app = new GateApp(_postgres.NewDatabase(), new(Settings) { [$"Gate:ActiveDirectory:{key}"] = value });
        Assert.Contains("Gate__ActiveDirectory", Assert.ThrowsAny<OptionsValidationException>(() => app.Services).Message);
    }

    [Fact]
    public async Task Groups_decide_the_role_at_every_sign_in()
    {
        await _app.SignedInAsync(Role.Admin);
        _domain.Add("adam", "gate-admins", "gate-operators");
        var old = await SignedInAsync("ADAM");
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(old, "/users"));
        Assert.True(await UserAsync("adam@corp.example.com") is { Role: Role.Admin, PasswordHash: null });

        _domain.Add("adam", "gate-operators");
        var current = await SignedInAsync(@"CORP\adam");
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(old, "/hosts")); // a changed role ends other sessions
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(current, "/hosts/new"));
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(current, "/users"));

        _domain.Add("adam");
        Assert.Contains("don't have access", await RefusedAsync("adam"));
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(current, "/hosts"));
        Assert.Contains("is wrong", await RefusedAsync("adam", "something else"));
        Assert.Contains("is wrong", await RefusedAsync("nobody"));
    }

    [Fact]
    public async Task Local_accounts_come_first_and_their_passwords_stay_here()
    {
        await _app.SignedInAsync(Role.Viewer, "adam");
        _domain.Add("adam", "gate-admins");

        Assert.Contains("is wrong", await RefusedAsync("adam"));
        Assert.Empty(_domain.Asked);

        // With the domain it is the other account, and the local one is left alone.
        var admin = await SignedInAsync("adam@corp.example.com");
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(admin, "/users"));
        Assert.Equal(Role.Viewer, (await UserAsync("adam"))!.Role);
    }

    [Fact]
    public async Task A_new_person_with_an_old_name_does_not_get_the_old_account()
    {
        await _app.SignedInAsync(Role.Admin);
        _domain.Add("adam", "gate-admins");
        await SignedInAsync("adam");

        _domain.Users.Clear();
        _domain.Add("adam", "gate-operators");
        Assert.Contains("already another account", await RefusedAsync("adam"));
        Assert.Equal(Role.Admin, (await UserAsync("adam@corp.example.com"))!.Role);
    }

    [Fact]
    public async Task Guesses_stop_reaching_the_domain_after_five()
    {
        await _app.SignedInAsync(Role.Admin);
        _domain.Add("adam", "gate-operators");
        await SignedInAsync("adam");
        _domain.Asked.Clear();

        for (var i = 0; i < 7; i++)
            Assert.Contains("is wrong", await RefusedAsync("adam", $"guess {i}"));
        Assert.Equal(5, _domain.Asked.Count);
        Assert.Contains("is wrong", await RefusedAsync("adam")); // also the right one, for now
    }

    [Fact]
    public async Task Without_the_domain_local_accounts_still_work()
    {
        _domain.IsDown = true;
        await _app.SignedInAsync(Role.Admin);
        Assert.Contains("can't be reached", await RefusedAsync("adam"));
        Assert.Null(await UserAsync("adam@corp.example.com"));
    }

    [Fact]
    public async Task Two_factor_sign_in_and_the_limited_session_work_for_domain_accounts()
    {
        await _app.SignedInAsync(Role.Admin);
        _domain.Add("adam", "gate-operators");
        var browser = await SignedInAsync("adam");
        Assert.Contains("domain account", await browser.GetStringAsync("/account/password", Ct));

        var wrong = await browser.SubmitAsync("/account/two-factor", new() { ["password"] = "guess" }, "?handler=Start");
        Assert.Contains("The password is wrong", await wrong.TextAsync());
        var (key, _) = await TwoFactorTests.TurnOnAsync(browser, FakeDirectory.Password);

        var (second, response) = await SignInAsync("adam");
        Assert.StartsWith("/sign-in/code", response.Headers.Location?.ToString());
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(second, "/hosts"));
        Assert.Equal("/overview", (await second.SubmitAsync("/sign-in/code", new() { ["Input.Code"] = TwoFactorTests.Code(key) })).Headers.Location?.ToString());
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(second, "/hosts"));

        _time.Offset = TimeSpan.FromHours(11);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(second, "/hosts"));
        _time.Offset = TimeSpan.FromHours(12.1);
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(second, "/hosts"));
    }

    [Fact]
    public async Task An_admin_can_turn_the_account_off_but_not_change_name_or_role()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        _domain.Add("adam", "gate-operators");
        var browser = await SignedInAsync("adam");
        var id = (await UserAsync("adam@corp.example.com"))!.Id;

        await admin.SubmitAsync($"/users/{id}", new() { ["Input.UserName"] = "renamed", ["Input.Role"] = "Admin", ["Input.Password"] = GateApp.Password, ["Input.Enabled"] = "false" });
        Assert.True(await UserAsync("adam@corp.example.com") is { Role: Role.Operator, Enabled: false, PasswordHash: null });
        Assert.Equal(HttpStatusCode.Redirect, await StatusAsync(browser, "/hosts"));
        Assert.Contains("turned off", await RefusedAsync("adam"));
    }
}
