using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Tests;

public sealed partial class PasskeyTests(PostgresFixture postgres) : IAsyncDisposable
{
    private const string Page = "/account/passkeys";

    private readonly GateApp _app = new(postgres.NewDatabase());
    private readonly FakePhone _phone = new();
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask DisposeAsync()
    {
        _phone.Dispose();
        await _app.DisposeAsync();
    }

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private static Dictionary<string, string> Password(string password = GateApp.Password) => new() { ["password"] = password };

    /// <summary>A browser says where a form comes from, and the server compares that with what the phone signed.</summary>
    private static async Task<HttpResponseMessage> SendAsync(HttpClient browser, string page, string handler, Dictionary<string, string> fields)
    {
        browser.DefaultRequestHeaders.Remove("Origin");
        browser.DefaultRequestHeaders.Add("Origin", "https://localhost");
        return await browser.SubmitAsync(page, fields, $"?handler={handler}");
    }

    private async Task<HttpResponseMessage> AddAsync(HttpClient browser, string name = "My phone")
    {
        var html = await (await SendAsync(browser, Page, "Start", Password())).Content.ReadAsStringAsync(Ct);
        var options = WebUtility.HtmlDecode(OptionsPattern().Match(html).Groups[1].Value);
        Assert.Contains("\"userVerification\":\"required\"", options);
        return await SendAsync(browser, Page, "Add", new() { ["credential"] = _phone.Create(options), ["name"] = name });
    }

    private async Task<HttpResponseMessage> SignInAsync(HttpClient browser, string? returnUrl = null)
    {
        var options = await (await SendAsync(browser, "/sign-in", "PasskeyOptions", [])).Content.ReadAsStringAsync(Ct);
        return await SendAsync(browser, "/sign-in", "Passkey", new() { ["credential"] = _phone.Get(options), ["ReturnUrl"] = returnUrl ?? "" });
    }

    private async Task AssertRefusedAsync(HttpResponseMessage response, HttpClient browser)
    {
        Assert.Contains("That passkey doesn't work here", await response.TextAsync());
        Assert.Equal("/sign-in", (await browser.GetAsync("/overview", Ct)).Headers.Location?.AbsolutePath);
    }

    [Fact]
    public async Task A_passkey_signs_in_without_password_and_code()
    {
        var session = await _app.SignedInAsync(Role.Viewer, "anna");
        await TwoFactorTests.TurnOnAsync(session);
        Assert.Equal(Page, (await AddAsync(session)).Headers.Location?.ToString());
        Assert.Contains("My phone", await session.GetStringAsync(Page, Ct));

        var browser = _app.Browser();
        Assert.Equal("/hosts", (await SignInAsync(browser, "/hosts")).Headers.Location?.ToString());
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/overview", Ct)).StatusCode);
        Assert.Equal("/overview", (await SignInAsync(_app.Browser(), "https://example.com/")).Headers.Location?.ToString());
        Assert.True(await QueryAsync(db => db.Audit.AnyAsync(a => a.Action == "user.passkey-added", Ct)));
        Assert.Contains("My phone", await QueryAsync(db => db.Audit.Where(a => a.Action == "auth.signed-in").OrderByDescending(a => a.Id).Select(a => a.After!).FirstAsync(Ct)));
    }

    [Fact]
    public async Task Adding_and_removing_needs_the_password()
    {
        var browser = await _app.SignedInAsync(Role.Viewer, "anna");
        Assert.DoesNotContain("data-options=", await (await SendAsync(browser, Page, "Start", Password("wrong"))).TextAsync());
        // Without the step that asks for the password, nothing can be added.
        var made = _phone.Create("""{"user":{"id":"AAAA"},"challenge":"AAAA"}""");
        Assert.Contains("was not added", await (await SendAsync(browser, Page, "Add", new() { ["credential"] = made })).TextAsync());

        await AddAsync(browser);
        var id = string.Concat(IdPattern().Match(await browser.GetStringAsync(Page, Ct)).Groups.Values.Skip(1).Select(g => g.Value));
        await SendAsync(browser, Page, $"Remove&id={id}", Password("wrong"));
        Assert.Equal(1, await CountAsync());
        Assert.Equal(Page, (await SendAsync(browser, Page, $"Remove&id={id}", Password())).Headers.Location?.ToString());
        Assert.Equal(0, await CountAsync());
        var other = _app.Browser();
        await AssertRefusedAsync(await SignInAsync(other), other);
    }

    private Task<int> CountAsync() => QueryAsync(db => db.Set<IdentityUserPasskey<Guid>>().CountAsync(Ct));

    [Theory]
    [InlineData("no fingerprint")]
    [InlineData("another site")]
    [InlineData("disabled")]
    [InlineData("locked")]
    [InlineData("external")]
    public async Task It_is_refused(string why)
    {
        await AddAsync(await _app.SignedInAsync(Role.Admin, "anna"));
        switch (why)
        {
            case "no fingerprint": _phone.Verifies = false; break;
            case "another site": _phone.Origin = "https://example.com"; break;
            case "disabled": await QueryAsync(db => db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.Enabled, false), Ct)); break;
            case "locked": await QueryAsync(db => db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.LockoutEnd, DateTimeOffset.UtcNow.AddMinutes(5)), Ct)); break;
            case "external": await QueryAsync(db => db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.PasswordHash, (string?)null), Ct)); break;
        }

        var browser = _app.Browser();
        await AssertRefusedAsync(await SignInAsync(browser), browser);
    }

    [Fact]
    public async Task An_answer_works_only_in_the_browser_that_asked()
    {
        await AddAsync(await _app.SignedInAsync(Role.Viewer, "anna"));
        var options = await (await SendAsync(_app.Browser(), "/sign-in", "PasskeyOptions", [])).Content.ReadAsStringAsync(Ct);
        var browser = _app.Browser();
        await AssertRefusedAsync(await SendAsync(browser, "/sign-in", "Passkey", new() { ["credential"] = _phone.Get(options) }), browser);
        await AssertRefusedAsync(await SendAsync(browser, "/sign-in", "Passkey", new() { ["credential"] = "nonsense" }), browser);
    }

    [Fact]
    public async Task A_new_password_from_an_admin_removes_them()
    {
        var admin = await _app.SignedInAsync(Role.Admin, "boss");
        await AddAsync(await _app.SignedInAsync(Role.Viewer, "anna"));
        var id = await QueryAsync(db => db.Users.Where(u => u.UserName == "anna").Select(u => u.Id).SingleAsync(Ct));
        Dictionary<string, string> fields = new() { ["Input.UserName"] = "anna", ["Input.Role"] = "Viewer", ["Input.Enabled"] = "true" };
        await admin.SubmitAsync($"/users/{id}", fields);
        Assert.Equal(1, await CountAsync());
        fields["Input.Password"] = "another correct horse";
        await admin.SubmitAsync($"/users/{id}", fields);
        Assert.Equal(0, await CountAsync());
    }

    [Fact]
    public async Task The_page_needs_a_signed_in_user()
    {
        await _app.ReadyAsync();
        Assert.Equal("/sign-in", (await _app.Browser().GetAsync(Page, Ct)).Headers.Location?.AbsolutePath);
    }

    [GeneratedRegex("data-options=\"([^\"]+)\"")]
    private static partial Regex OptionsPattern();

    [GeneratedRegex("id=([A-Za-z0-9_-]+)&amp;handler=Remove|handler=Remove&amp;id=([A-Za-z0-9_-]+)")]
    private static partial Regex IdPattern();
}
