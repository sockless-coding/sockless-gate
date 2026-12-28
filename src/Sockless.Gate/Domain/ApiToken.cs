using System.Security.Cryptography;
using System.Text;

namespace Sockless.Gate.Domain;

/// <summary>Lets another program, such as Sockless Nexus, read which hosts there are. It can't change anything.</summary>
public sealed class ApiToken
{
    public const string Prefix = "sgt_";
    public const int MaxName = 100;

    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Name { get; init; }

    /// <summary>SHA-256 as hex. The token is 256 random bits, so it needs no slow hash. Gate can't show it again.</summary>
    public required string Hash { get; init; }
    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastUsedAt { get; set; }

    public static string NewSecret() => Prefix + RandomNumberGenerator.GetHexString(64, lowercase: true);
    public static string HashOf(string secret) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
}
