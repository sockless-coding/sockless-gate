using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Common;

/// <summary>
/// Identity stores authenticator keys and recovery codes as plain text. Here the key is encrypted with Data Protection
/// and recovery codes are hashed, so a copy of the database doesn't give away the second factor.
/// </summary>
public sealed class GateUserStore(GateDbContext context, IDataProtectionProvider protection, IdentityErrorDescriber? describer = null)
    : UserOnlyStore<GateUser, GateDbContext, Guid>(context, describer)
{
    public const string Provider = "[AspNetUserStore]", KeyName = "AuthenticatorKey", CodesName = "RecoveryCodes";

    private readonly IDataProtector _protector = protection.CreateProtector("authenticator-key");

    public override Task SetAuthenticatorKeyAsync(GateUser user, string key, CancellationToken ct) =>
        SetTokenAsync(user, Provider, KeyName, _protector.Protect(key), ct);

    public override async Task<string?> GetAuthenticatorKeyAsync(GateUser user, CancellationToken ct)
    {
        if (await GetTokenAsync(user, Provider, KeyName, ct) is not { } stored)
            return null;
        try
        {
            return _protector.Unprotect(stored);
        }
        catch (CryptographicException)
        {
            return null; // the Data Protection keys were lost; recovery codes still work
        }
    }

    public override Task ReplaceCodesAsync(GateUser user, IEnumerable<string> recoveryCodes, CancellationToken ct) =>
        SetTokenAsync(user, Provider, CodesName, string.Join(';', recoveryCodes.Select(Hash)), ct);

    public override async Task<bool> RedeemCodeAsync(GateUser user, string code, CancellationToken ct)
    {
        var codes = (await GetTokenAsync(user, Provider, CodesName, ct) ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (!codes.Remove(Hash(code)))
            return false;
        await SetTokenAsync(user, Provider, CodesName, string.Join(';', codes), ct);
        return true;
    }

    /// <summary>The codes are long and random, so a plain hash is enough. Case and dashes don't matter.</summary>
    private static string Hash(string code) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Concat(code.Where(char.IsAsciiLetterOrDigit)).ToUpperInvariant())));
}

public static class TwoFactorExtensions
{
    /// <summary>Forgets the authenticator app and the recovery codes, and ends the user's other sessions.</summary>
    public static async Task TurnOffTwoFactorAsync(this UserManager<GateUser> users, GateUser user)
    {
        foreach (var result in (IdentityResult[])
        [
            await users.RemoveAuthenticationTokenAsync(user, GateUserStore.Provider, GateUserStore.KeyName),
            await users.RemoveAuthenticationTokenAsync(user, GateUserStore.Provider, GateUserStore.CodesName),
            await users.SetTwoFactorEnabledAsync(user, false),
        ])
            if (!result.Succeeded)
                throw new InvalidOperationException(string.Join(" ", result.Errors.Select(e => e.Description)));
    }
}
