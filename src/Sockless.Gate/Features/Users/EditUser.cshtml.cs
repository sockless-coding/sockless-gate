using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Users;

/// <summary>Adds a user, or changes role, password and whether the account works. At least one enabled Admin always remains.</summary>
[Authorize(Capabilities.ManageUsers)]
public sealed class EditUserModel(UserManager<GateUser> users, GateDbContext db) : PageModel
{
    public sealed class UserInput
    {
        [Required(ErrorMessage = "Enter a username."), StringLength(128)]
        public string UserName { get; set; } = "";
        [EnumDataType(typeof(Role))]
        public Role Role { get; set; }
        public bool Enabled { get; set; } = true;

        [StringLength(256), DataType(DataType.Password)]
        public string? Password { get; set; }
        public bool TurnOffTwoFactor { get; set; }
    }

    [BindProperty(SupportsGet = true)] public Guid? Id { get; set; }
    [BindProperty] public UserInput Input { get; set; } = new();

    public bool HasTwoFactor { get; private set; }
    public bool IsExternal { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Id is null)
            return Page();
        if (await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == Id, ct) is not { } user)
            return NotFound();
        HasTwoFactor = user.TwoFactorEnabled;
        IsExternal = user.IsExternal;
        Input = new() { UserName = user.UserName!, Role = user.Role, Enabled = user.Enabled };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        HasTwoFactor = Id is not null && await db.Users.AnyAsync(u => u.Id == Id && u.TwoFactorEnabled, ct);
        if (Id is not null && await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == Id, ct) is { IsExternal: true } external)
        {
            // Name and role come from elsewhere, and a password would be a way in that nobody there knows about.
            IsExternal = true;
            Input.UserName = external.UserName!;
            ModelState.Remove("Input.UserName");
            Input.Role = external.Role;
            Input.Password = null;
        }

        if (Id is null && string.IsNullOrEmpty(Input.Password))
            ModelState.AddModelError("Input.Password", "Enter a password.");
        if (!ModelState.IsValid)
            return Page();

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.LockAsync(GateLock.Users, ct);

        GateUser user;
        object? before = null;
        if (Id is null)
        {
            user = new() { UserName = Input.UserName.Trim(), Role = Input.Role, Enabled = Input.Enabled };
            if (!Succeeded(await users.CreateAsync(user, Input.Password!)))
                return Page();
        }
        else
        {
            if (await db.Users.FirstOrDefaultAsync(u => u.Id == Id, ct) is not { } existing)
                return NotFound();
            user = existing;
            before = user.Snapshot();

            if (user.IsExternal)
                Input.Role = user.Role; // it may have changed at a sign-in just now

            // Only local Admins count: they can still sign in while everything else is down.
            var staysAdmin = Input is { Role: Role.Admin, Enabled: true };
            if (!staysAdmin && !user.IsExternal && !await db.Users.AnyAsync(u => u.Id != Id && u.Role == Role.Admin && u.Enabled && u.PasswordHash != null, ct))
            {
                ModelState.AddModelError("", "This is the last active Admin with a password. Make another local user an Admin first.");
                return Page();
            }

            (user.UserName, user.Role, user.Enabled) = (Input.UserName.Trim(), Input.Role, Input.Enabled);
            user.LockoutEnd = null;
            user.AccessFailedCount = 0;

            // The new stamp ends the user's sessions, so a lower role or a disabled account takes effect at once.
            if (!Succeeded(await users.UpdateAsync(user)) || !Succeeded(await users.UpdateSecurityStampAsync(user)))
                return Page();
            if (Input.TurnOffTwoFactor && user.TwoFactorEnabled)
                await users.TurnOffTwoFactorAsync(user);
            if (!string.IsNullOrEmpty(Input.Password) &&
                !Succeeded(await users.ResetPasswordAsync(user, await users.GeneratePasswordResetTokenAsync(user), Input.Password)))
                return Page();
            // Whoever had the old password may have added one, and would keep a way in.
            if (!string.IsNullOrEmpty(Input.Password))
                foreach (var passkey in await users.GetPasskeysAsync(user))
                    await users.RemovePasskeyAsync(user, passkey.CredentialId);
        }

        db.Audit.Add(AuditEntry.For(User.Identity!.Name!, before is null ? "user.created" : "user.updated", user.UserName!, before,
            new { User = user.Snapshot(), PasswordSet = !string.IsNullOrEmpty(Input.Password) }));
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);

        this.Notify($"{user.UserName} was saved.");
        return Redirect("/users");
    }

    private bool Succeeded(IdentityResult result)
    {
        foreach (var error in result.Errors)
            ModelState.AddModelError("", error.Description);
        return result.Succeeded;
    }
}
