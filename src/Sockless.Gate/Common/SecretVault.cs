using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace Sockless.Gate.Common;

/// <summary>Encrypts tokens and passwords for other systems before they go into the database.</summary>
public sealed class SecretVault(IDataProtectionProvider protection)
{
    private readonly IDataProtector _protector = protection.CreateProtector("service-secret");

    public string Protect(string secret) => secret == "" ? "" : _protector.Protect(secret);
    public string Reveal(string secret) => secret == "" ? "" : _protector.Unprotect(secret);

    public string ProtectFields(Dictionary<string, string> fields) => Protect(JsonSerializer.Serialize(fields));
    public Dictionary<string, string> RevealFields(string fields) =>
        fields == "" ? [] : JsonSerializer.Deserialize<Dictionary<string, string>>(Reveal(fields)) ?? [];
}
