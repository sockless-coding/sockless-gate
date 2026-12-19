using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Tests;

public sealed partial class TwoFactorTests(PostgresFixture postgres) : IAsyncDisposable
{
    private const string Page = "/account/two-factor";

    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    /// <summary>What an authenticator app does (RFC 6238), written here so that the app isn't checked against itself.</summary>
    internal static string Code(string key)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var bits = string.Concat(key.Select(c => Convert.ToString(alphabet.IndexOf(c), 2).PadLeft(5, '0')));
        var secret = Enumerable.Range(0, bits.Length / 8).Select(i => Convert.ToByte(bits.Substring(i * 8, 8), 2)).ToArray();
        var counter = BitConverter.GetBytes(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        Array.Reverse(counter);
        var hash = HMACSHA1.HashData(secret, counter);
        var offset = hash[^1] & 15;
        var number = (hash[offset] & 127) << 24 | hash[offset + 1] << 16 | hash[offset + 2] << 8 | hash[offset + 3];
        return (number % 1_000_000).ToString("D6");
    }

    private static string Wrong(string key) => Code(key) == "000000" ? "111111" : "000000";

    private static Dictionary<string, string> Password(string password = GateApp.Password) => new() { ["password"] = password };

    /// <summary>Turns it on like a user would, and returns the key and the recovery codes.</summary>
    internal static async Task<(string Key, string[] Codes)> TurnOnAsync(HttpClient browser, string password = GateApp.Password)
    {
        Assert.Equal(HttpStatusCode.Redirect, (await browser.SubmitAsync(Page, Password(password), "?handler=Start")).StatusCode);
        var key = KeyPattern().Match(await browser.GetStringAsync(Page, Ct)).Groups[1].Value.Replace(" ", "");
        var html = await (await browser.SubmitAsync(Page, new() { ["code"] = Code(key) }, "?handler=Confirm")).TextAsync();
        string[] codes = [.. CodePattern().Matches(html).Select(m => m.Groups[1].Value)];
        Assert.Equal(10, codes.Length);
        return (key, codes);
    }

    /// <summary>Enters the password in a new browser and expects to be asked for a code.</summary>
    private async Task<HttpClient> FirstStepAsync(string user)
    {
        var browser = _app.Browser();
        var response = await browser.SubmitAsync("/sign-in", new() { ["Input.UserName"] = user, ["Input.Password"] = GateApp.Password });
        Assert.StartsWith("/sign-in/code", response.Headers.Location?.ToString());
        return browser;
    }

    private static Task<HttpResponseMessage> SecondStepAsync(HttpClient browser, string code) =>
        browser.SubmitAsync("/sign-in/code", new() { ["Input.Code"] = code });

    [Fact]
    public async Task Signing_in_needs_the_code_once_it_is_on()
    {
        var session = await _app.SignedInAsync(Role.Viewer, "anna");
        var (key, _) = await TurnOnAsync(session);
        Assert.Equal(HttpStatusCode.OK, (await session.GetAsync("/hosts", Ct)).StatusCode); // the current session stays

        var browser = await FirstStepAsync("anna");
        Assert.Equal("/sign-in", (await browser.GetAsync("/hosts", Ct)).Headers.Location?.AbsolutePath);
        Assert.Contains("The code is wrong", await (await SecondStepAsync(browser, Wrong(key))).TextAsync());
        Assert.Equal("/overview", (await SecondStepAsync(browser, $"{Code(key)[..3]} {Code(key)[3..]}")).Headers.Location?.ToString());
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/hosts", Ct)).StatusCode);

        // The key is never shown again.
        Assert.DoesNotContain(key[..4], await session.GetStringAsync(Page, Ct));
    }

    [Fact]
    public async Task The_second_step_is_closed_without_the_first()
    {
        await _app.SignedInAsync(Role.Admin, "anna");
        Assert.Equal("/sign-in", (await _app.Browser().GetAsync("/sign-in/code", Ct)).Headers.Location?.ToString());
    }

    [Fact]
    public async Task A_recovery_code_works_once()
    {
        var (_, codes) = await TurnOnAsync(await _app.SignedInAsync(Role.Viewer, "anna"));

        var browser = await FirstStepAsync("anna");
        Assert.Equal(Page, (await SecondStepAsync(browser, codes[0].ToLowerInvariant())).Headers.Location?.ToString());
        Assert.Contains("9 are left", await browser.GetStringAsync(Page, Ct));
        Assert.Equal(HttpStatusCode.OK, (await SecondStepAsync(await FirstStepAsync("anna"), codes[0])).StatusCode);

        var html = await (await browser.SubmitAsync(Page, Password(), "?handler=Codes")).TextAsync();
        Assert.Equal(10, CodePattern().Count(html));
        Assert.Equal(HttpStatusCode.OK, (await SecondStepAsync(await FirstStepAsync("anna"), codes[1])).StatusCode);
    }

    [Theory]
    [InlineData("000000")]
    [InlineData("AAAAA-AAAAA")]
    public async Task Wrong_codes_of_both_kinds_lock_the_account(string guess)
    {
        var (key, codes) = await TurnOnAsync(await _app.SignedInAsync(Role.Viewer, "anna"));
        if (guess == "000000")
            guess = Wrong(key);
        var browser = await FirstStepAsync("anna");
        for (var i = 0; i < 5; i++)
            await SecondStepAsync(browser, guess);

        Assert.Equal(HttpStatusCode.OK, (await SecondStepAsync(browser, Code(key))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SecondStepAsync(browser, codes[0])).StatusCode);
        Assert.True(await QueryAsync(db => db.Audit.AnyAsync(a => a.Action == "auth.locked-out", Ct)));
    }

    [Fact]
    public async Task A_disabled_account_cannot_finish_with_a_recovery_code()
    {
        var (_, codes) = await TurnOnAsync(await _app.SignedInAsync(Role.Viewer, "anna"));
        var browser = await FirstStepAsync("anna");
        await QueryAsync(db => db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.Enabled, false), Ct));
        Assert.Equal(HttpStatusCode.OK, (await SecondStepAsync(browser, codes[0])).StatusCode);
    }

    [Fact]
    public async Task Changing_it_needs_the_password()
    {
        var browser = await _app.SignedInAsync(Role.Viewer, "anna");
        Assert.Contains("The password is wrong", await (await browser.SubmitAsync(Page, Password("wrong"), "?handler=Start")).TextAsync());
        Assert.DoesNotContain("QR code", await browser.GetStringAsync(Page, Ct));

        await TurnOnAsync(browser);
        await browser.SubmitAsync(Page, Password("wrong"), "?handler=Off");
        Assert.True(await QueryAsync(db => db.Users.Select(u => u.TwoFactorEnabled).SingleAsync(Ct)));

        await browser.SubmitAsync(Page, Password(), "?handler=Off");
        Assert.False(await QueryAsync(db => db.Users.Select(u => u.TwoFactorEnabled).SingleAsync(Ct)));
        Assert.Equal(0, await QueryAsync(db => db.UserTokens.CountAsync(Ct)));
        Assert.Contains("Set up", await browser.GetStringAsync(Page, Ct));
    }

    [Fact]
    public async Task Key_and_codes_are_not_readable_in_the_database()
    {
        var (key, codes) = await TurnOnAsync(await _app.SignedInAsync(Role.Viewer, "anna"));
        var stored = string.Join("\n", await QueryAsync(db => db.UserTokens.Select(t => t.Value).ToListAsync(Ct)));
        Assert.NotEmpty(stored);
        Assert.DoesNotContain(key, stored);
        Assert.All(codes, code => Assert.DoesNotContain(code, stored));
    }

    [Fact]
    public async Task An_admin_can_turn_it_off_for_someone()
    {
        var admin = await _app.SignedInAsync(Role.Admin, "boss");
        await TurnOnAsync(await _app.SignedInAsync(Role.Viewer, "anna"));
        var id = await QueryAsync(db => db.Users.Where(u => u.UserName == "anna").Select(u => u.Id).SingleAsync(Ct));
        Dictionary<string, string> fields = new() { ["Input.UserName"] = "anna", ["Input.Role"] = "Viewer", ["Input.Enabled"] = "true" };

        await admin.SubmitAsync($"/users/{id}", fields);
        await FirstStepAsync("anna"); // an ordinary change leaves it on

        fields["Input.TurnOffTwoFactor"] = "true";
        await admin.SubmitAsync($"/users/{id}", fields);
        var response = await _app.Browser().SubmitAsync("/sign-in", new() { ["Input.UserName"] = "anna", ["Input.Password"] = GateApp.Password });
        Assert.Equal("/overview", response.Headers.Location?.ToString());
        Assert.Contains("\"TwoFactor\": false", await QueryAsync(db => db.Audit.Where(a => a.Action == "user.updated").OrderByDescending(a => a.Id).Select(a => a.After!).FirstAsync(Ct)));
    }

    [GeneratedRegex("""by hand: <span class="mono">([A-Z2-7 ]+)<""")]
    private static partial Regex KeyPattern();

    [GeneratedRegex("""<li class="mono">([A-Z0-9-]+)</li>""")]
    private static partial Regex CodePattern();
}
