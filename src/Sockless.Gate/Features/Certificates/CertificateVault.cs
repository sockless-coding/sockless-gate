using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Certificates;

/// <summary>Keeps private keys encrypted in the database. The key material lives in the gate-keys volume.</summary>
public sealed class CertificateVault(IDataProtectionProvider protection)
{
    private readonly IDataProtector _protector = protection.CreateProtector("certificate-private-key");

    public void Store(Certificate certificate, ImportedCertificate import)
    {
        certificate.Subject = import.Subject;
        certificate.Issuer = import.Issuer;
        certificate.Thumbprint = import.Thumbprint;
        certificate.DnsNames = import.DnsNames;
        certificate.NotBefore = import.NotBefore;
        certificate.NotAfter = import.NotAfter;
        certificate.ChainPem = import.ChainPem;
        certificate.ChainLength = import.ChainLength;
        certificate.UploadedAt = DateTimeOffset.UtcNow;
        certificate.ProtectedKey = Convert.ToBase64String(_protector.Protect(import.Pkcs8Key));
        CryptographicOperations.ZeroMemory(import.Pkcs8Key);
    }

    public string KeyPem(Certificate certificate) =>
        PemEncoding.WriteString("PRIVATE KEY", _protector.Unprotect(Convert.FromBase64String(certificate.ProtectedKey))) + "\n";
}
