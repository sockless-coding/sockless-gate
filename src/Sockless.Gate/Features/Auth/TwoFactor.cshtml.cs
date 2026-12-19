using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Net.Codecrete.QrCodeGenerator;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Auth;

/// <summary>
/// Turns two-factor sign-in on and off for the signed-in user. Every step that changes something asks for the password,
/// so someone at an unlocked computer can't do it.
/// </summary>
[Authorize(Capabilities.View)]
public sealed class TwoFactorModel(UserManager<GateUser> users, SignInManager<GateUser> signIn, ExternalAccounts accounts, GateDbContext db) : PageModel
{
    private const string Issuer = "Sockless Gate";
    private const int CodeCount = 10;

    public bool IsOn { get; private set; }
    public int CodesLeft { get; private set; }

    /// <summary>Set while the app has been given a key but no code has been entered yet.</summary>
    public string? PendingKey { get; private set; }
    public string QrPath { get; private set; } = "";
    public int QrSize { get; private set; }

    /// <summary>Shown once, right after they are made. Only hashes are stored.</summary>
    public IReadOnlyList<string> NewCodes { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync()
    {
        if (await users.GetUserAsync(User) is not { } user)
            return Challenge();
        return await IsManagedElsewhereAsync(user) ? Redirect("/account/password") : await ShowAsync(user);
    }

    /// <summary>An OpenID Connect provider has its own second step. Active Directory has none, so there it is done here.</summary>
    private async Task<bool> IsManagedElsewhereAsync(GateUser user) => user.IsExternal && !await accounts.IsFromDomainAsync(user);

    public async Task<IActionResult> OnPostStartAsync(string? password, CancellationToken ct) => await WithPasswordAsync(password, async user =>
    {
        if (!user.TwoFactorEnabled)
        {
            await users.ResetAuthenticatorKeyAsync(user);
            await signIn.RefreshSignInAsync(user);
        }

        return Redirect("/account/two-factor");
    }, ct);

    public async Task<IActionResult> OnPostConfirmAsync(string? code, CancellationToken ct)
    {
        if (await users.GetUserAsync(User) is not { } user)
            return Challenge();
        if (user.TwoFactorEnabled || await users.GetAuthenticatorKeyAsync(user) is null)
            return Redirect("/account/two-factor");

        var digits = string.Concat((code ?? "").Where(char.IsAsciiDigit));
        if (!await users.VerifyTwoFactorTokenAsync(user, users.Options.Tokens.AuthenticatorTokenProvider, digits))
        {
            ModelState.AddModelError("", "The code is wrong. Check that the clocks of your phone and this server are right, and try the next code.");
            return await ShowAsync(user);
        }

        await users.SetTwoFactorEnabledAsync(user, true);
        return await ShowNewCodesAsync(user, "user.two-factor-on", ct);
    }

    public async Task<IActionResult> OnPostCodesAsync(string? password, CancellationToken ct) => await WithPasswordAsync(password, async user =>
        user.TwoFactorEnabled ? await ShowNewCodesAsync(user, "user.recovery-codes-replaced", ct) : Redirect("/account/two-factor"), ct);

    public async Task<IActionResult> OnPostOffAsync(string? password, CancellationToken ct) => await WithPasswordAsync(password, async user =>
    {
        await users.TurnOffTwoFactorAsync(user);
        await AuditAsync(user, "user.two-factor-off", ct);
        await signIn.RefreshSignInAsync(user);
        this.Notify("Two-factor sign-in is off.");
        return Redirect("/account/two-factor");
    }, ct);

    private async Task<IActionResult> WithPasswordAsync(string? password, Func<GateUser, Task<IActionResult>> action, CancellationToken ct)
    {
        if (await users.GetUserAsync(User) is not { } user)
            return Challenge();
        if (await IsManagedElsewhereAsync(user))
            return Redirect("/account/password");

        // Counts like a failed sign-in, so this page can't be used to guess the password.
        var outcome = await accounts.CheckPasswordAsync(user, password ?? "", ct);
        if (outcome == PasswordOutcome.Accepted)
            return await action(user);

        ModelState.AddModelError("", outcome switch
        {
            PasswordOutcome.LockedOut => "Too many wrong passwords. Try again in 15 minutes.",
            PasswordOutcome.Unreachable => "Your password can't be checked, because the domain can't be reached right now.",
            _ => "The password is wrong.",
        });
        return await ShowAsync(user);
    }

    private async Task<IActionResult> ShowNewCodesAsync(GateUser user, string action, CancellationToken ct)
    {
        NewCodes = [.. await users.GenerateNewTwoFactorRecoveryCodesAsync(user, CodeCount) ?? []];
        await AuditAsync(user, action, ct);
        await signIn.RefreshSignInAsync(user);
        Response.Headers.CacheControl = "no-store";
        return await ShowAsync(user);
    }

    private async Task<PageResult> ShowAsync(GateUser user)
    {
        IsOn = user.TwoFactorEnabled;
        CodesLeft = IsOn ? await users.CountRecoveryCodesAsync(user) : 0;
        if (!IsOn && await users.GetAuthenticatorKeyAsync(user) is { } key)
        {
            PendingKey = string.Join(' ', key.Chunk(4).Select(part => new string(part)));
            var label = Uri.EscapeDataString($"{Issuer}:{user.UserName}");
            var qr = QrCode.EncodeText($"otpauth://totp/{label}?secret={key}&issuer={Uri.EscapeDataString(Issuer)}&digits=6", QrCode.Ecc.Medium);
            (QrPath, QrSize) = (qr.ToGraphicsPath(4), qr.Size + 8); // a margin of 4 is part of the standard
            Response.Headers.CacheControl = "no-store";
        }

        return Page();
    }

    private async Task AuditAsync(GateUser user, string action, CancellationToken ct)
    {
        db.Audit.Add(AuditEntry.For(user.UserName!, action, user.UserName!, null, null));
        await db.SaveChangesAsync(ct);
    }
}
