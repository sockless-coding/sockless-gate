using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.ActiveDirectory;

namespace Sockless.Gate.Features.Auth;

public enum PasswordOutcome { Accepted, Refused, LockedOut, Unreachable }

/// <summary>
/// Accounts that belong to an OpenID Connect provider or Active Directory. They are made on first sign-in and recognised
/// by a permanent identifier. They are never matched with a local account by name: whoever can choose a name elsewhere
/// could then take that account over.
/// </summary>
public sealed class ExternalAccounts(
    UserManager<GateUser> users, SignInManager<GateUser> signIn, GateDbContext db, IActiveDirectory directory, IOptions<GateOptions> options, ILogger<ExternalAccounts> logger)
{
    private readonly ActiveDirectoryOptions _domain = options.Value.ActiveDirectory;

    /// <summary>Brings the account up to date with what its source says. Returns the account, or a problem for Describe.</summary>
    public async Task<(GateUser? User, string? Problem)> UpdateAsync(string source, string label, string key, string name, Role? role, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.LockAsync(GateLock.Users, ct);
        if (!await db.Users.AnyAsync(ct))
            return (null, "failed"); // the first account is always a local Admin

        var user = await users.FindByLoginAsync(source, key);
        if (role is null)
        {
            logger.LogWarning("{Name} signed in through {Source}, but is in none of the groups for Sockless Gate", name, label);
            if (user is not null)
            {
                Check(await users.UpdateSecurityStampAsync(user)); // ends sessions from before the group was taken away
                await transaction.CommitAsync(ct);
            }

            return (null, "no-role");
        }

        if (user is null)
        {
            if (name.Length is 0 or > 128)
                return (null, "no-name");
            if (await users.FindByNameAsync(name) is not null)
                return (null, "name-taken");

            user = new() { UserName = name, Role = role.Value };
            if (!(await users.CreateAsync(user)).Succeeded)
                return (null, "no-name"); // characters that usernames can't have
            Check(await users.AddLoginAsync(user, new(source, key, label)));
            db.Audit.Add(AuditEntry.For(name, "user.created", name, null, user.Snapshot()));
        }
        else if (!await signIn.CanSignInAsync(user))
        {
            return (null, "disabled");
        }
        else if (user.Role != role)
        {
            var before = user.Snapshot();
            user.Role = role.Value;
            Check(await users.UpdateSecurityStampAsync(user));
            db.Audit.Add(AuditEntry.For(user.UserName!, "user.updated", user.UserName!, before, user.Snapshot()));
        }

        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return (user, null);
    }

    /// <summary>
    /// Checks a password with the domain. Once someone has an account here, wrong passwords also count here, so that this
    /// page stops passing guesses on to the domain.
    /// </summary>
    public async Task<(PasswordOutcome Outcome, DirectoryUser? Person)> CheckDomainPasswordAsync(string account, string password, CancellationToken ct)
    {
        var known = await users.FindByNameAsync(NameFor(account));
        if (known is not null && !await IsFromDomainAsync(known))
            known = null;
        if (known is not null && await users.IsLockedOutAsync(known))
            return (PasswordOutcome.LockedOut, null);

        var answer = await directory.AuthenticateAsync(account, password, ct);
        switch (answer.Outcome)
        {
            case DirectoryOutcome.Accepted:
                // With two-factor sign-in, the count goes on until the code is right too.
                if (known is { TwoFactorEnabled: false })
                    Check(await users.ResetAccessFailedCountAsync(known));
                return (PasswordOutcome.Accepted, answer.User);
            case DirectoryOutcome.Refused when known is not null:
                await users.AccessFailedAsync(known);
                if (!await users.IsLockedOutAsync(known))
                    break;
                db.Audit.Add(AuditEntry.For(known.UserName!, "auth.locked-out", known.UserName!, null, null));
                await db.SaveChangesAsync(ct);
                return (PasswordOutcome.LockedOut, null);
            case DirectoryOutcome.Unreachable:
                return (PasswordOutcome.Unreachable, null);
        }

        return (PasswordOutcome.Refused, null);
    }

    /// <summary>The password of someone who is signed in already, wherever it is kept.</summary>
    public async Task<PasswordOutcome> CheckPasswordAsync(GateUser user, string password, CancellationToken ct)
    {
        if (user.IsExternal)
        {
            if (!_domain.IsOn)
                return PasswordOutcome.Unreachable;
            var (outcome, person) = await CheckDomainPasswordAsync(user.UserName!.Split('@')[0], password, ct);
            return outcome == PasswordOutcome.Accepted && (await users.FindByLoginAsync(SignInSource.ActiveDirectory, KeyFor(person!)))?.Id != user.Id
                ? PasswordOutcome.Refused : outcome;
        }

        var result = await signIn.CheckPasswordSignInAsync(user, password, lockoutOnFailure: true);
        if (!result.IsLockedOut)
            return result.Succeeded ? PasswordOutcome.Accepted : PasswordOutcome.Refused;
        db.Audit.Add(AuditEntry.For(user.UserName!, "auth.locked-out", user.UserName!, null, null));
        await db.SaveChangesAsync(ct);
        return PasswordOutcome.LockedOut;
    }

    public async Task<bool> IsFromDomainAsync(GateUser user) =>
        user.IsExternal && (await users.GetLoginsAsync(user)).Any(l => l.LoginProvider == SignInSource.ActiveDirectory);

    /// <summary>With the domain, so that it differs from a local account with the same short name.</summary>
    public string NameFor(string account) => $"{account}@{_domain.Domain}";

    public string KeyFor(DirectoryUser person) => $"{_domain.Domain.ToLowerInvariant()}|{person.Id}";

    private static void Check(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(string.Join(" ", result.Errors.Select(e => e.Description)));
    }

    public static string? Describe(string? problem, string label) => problem switch
    {
        null => null,
        "unreachable" => $"{label} can't be reached right now. Local accounts still work.",
        "no-role" => $"Your password at {label} is right, but you don't have access to Sockless Gate. Ask an administrator to add you to a group.",
        "no-name" => $"{label} sent no username that can be used here. Ask an administrator to check the settings.",
        "name-taken" => "There is already another account with your username. Ask an administrator to rename it.",
        "disabled" => "Your account is turned off in Sockless Gate.",
        _ => $"Signing in through {label} failed. Try again.",
    };
}
