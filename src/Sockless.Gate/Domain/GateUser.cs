using Microsoft.AspNetCore.Identity;

namespace Sockless.Gate.Domain;

public sealed class GateUser : IdentityUser<Guid>
{
    public Role Role { get; set; }
    public bool Enabled { get; set; } = true;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public object Snapshot() => new { UserName, Role = Role.ToString(), Enabled, TwoFactor = TwoFactorEnabled };
}
