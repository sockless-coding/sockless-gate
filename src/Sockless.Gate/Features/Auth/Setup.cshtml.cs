using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Auth;

/// <summary>Creates the first Admin. Needs the setup code from the server's settings, and is gone once a user exists.</summary>
[AllowAnonymous]
public sealed class SetupModel(UserManager<GateUser> users, SignInManager<GateUser> signIn, GateDbContext db, IOptions<GateOptions> options) : PageModel
{
    public const int MinCodeLength = 16;

    public sealed class SetupInput
    {
        [Required(ErrorMessage = "Enter the setup code.")]
        public string Code { get; set; } = "";

        [Required(ErrorMessage = "Enter a username."), StringLength(64)]
        public string UserName { get; set; } = "";

        [Required(ErrorMessage = "Enter a password."), StringLength(256), DataType(DataType.Password)]
        public string Password { get; set; } = "";
    }

    [BindProperty] public SetupInput Input { get; set; } = new();

    public async Task<IActionResult> OnGetAsync(CancellationToken ct) => await db.Users.AnyAsync(ct) ? NotFound() : Page();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.LockAsync(GateLock.Users, ct);
        if (await db.Users.AnyAsync(ct))
            return NotFound();
        if (!ModelState.IsValid)
            return Page();

        var code = options.Value.SetupCode;
        if (code.Length < MinCodeLength || !CryptographicOperations.FixedTimeEquals(Hash(Input.Code.Trim()), Hash(code)))
        {
            ModelState.AddModelError("Input.Code", $"The code does not match Gate__SetupCode, which must have at least {MinCodeLength} characters.");
            return Page();
        }

        var admin = new GateUser { UserName = Input.UserName.Trim(), Role = Role.Admin };
        var result = await users.CreateAsync(admin, Input.Password);
        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError("", error.Description);
            return Page();
        }

        db.Audit.Add(AuditEntry.For(admin.UserName, "user.created", admin.UserName, null, admin.Snapshot()));
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        await signIn.SignInAsync(admin, isPersistent: false);
        return Redirect("/hosts");
    }

    private static byte[] Hash(string text) => SHA256.HashData(Encoding.UTF8.GetBytes(text));
}
