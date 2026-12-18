using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sockless.Gate.Features.Certificates;

/// <summary>A problem with an upload, worded for the person who uploaded it.</summary>
public sealed class CertificateImportException(string message) : Exception(message);

public sealed record ImportedCertificate(
    string Subject, string Issuer, string Thumbprint, List<string> DnsNames, DateTimeOffset NotBefore, DateTimeOffset NotAfter,
    string ChainPem, int ChainLength, byte[] Pkcs8Key);

/// <summary>Accepts what certificate authorities hand out: PFX/P12, or PEM/DER certificates with a separate key.</summary>
public static class CertificateImport
{
    /// <param name="files">Contents of the uploaded files, in any order: a PFX, or certificate, key and chain files.</param>
    public static ImportedCertificate Read(IReadOnlyList<byte[]> files, string? password, DateTimeOffset now)
    {
        var certificates = new List<X509Certificate2>();
        AsymmetricAlgorithm? key = null;
        try
        {
            foreach (var file in files)
                ReadFile(file, password, certificates, ref key);

            if (certificates.Count == 0)
                throw new CertificateImportException("No certificate was found in the uploaded files.");
            if (key is null)
                throw new CertificateImportException("No private key was found. Upload a PFX file, or add the key file.");

            var publicKey = key.ExportSubjectPublicKeyInfo();
            var leaf = certificates.Find(c => c.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey))
                ?? throw new CertificateImportException("The private key does not belong to this certificate.");

            if (leaf.NotAfter.ToUniversalTime() <= now)
                throw new CertificateImportException($"The certificate expired on {leaf.NotAfter:yyyy-MM-dd}.");

            var names = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>()
                .SelectMany(e => e.EnumerateDnsNames()).Select(n => n.ToLowerInvariant()).Distinct().ToList();
            if (names.Count == 0)
                throw new CertificateImportException("The certificate lists no DNS names (subject alternative names), so browsers would reject it.");

            var chain = Chain(leaf, certificates);
            return new(leaf.GetNameInfo(X509NameType.SimpleName, false), leaf.GetNameInfo(X509NameType.SimpleName, true), leaf.Thumbprint, names,
                leaf.NotBefore.ToUniversalTime(), leaf.NotAfter.ToUniversalTime(),
                string.Concat(chain.Select(c => c.ExportCertificatePem() + "\n")), chain.Count, key.ExportPkcs8PrivateKey());
        }
        finally
        {
            key?.Dispose();
            certificates.ForEach(c => c.Dispose());
        }
    }

    private static void ReadFile(byte[] file, string? password, List<X509Certificate2> certificates, ref AsymmetricAlgorithm? key)
    {
        var text = Encoding.UTF8.GetString(file);
        if (text.Contains("-----BEGIN ", StringComparison.Ordinal))
        {
            ReadPem(text, password, certificates, ref key);
            return;
        }

        try
        {
            if (X509Certificate2.GetCertContentType(file) == X509ContentType.Cert)
            {
                certificates.Add(X509CertificateLoader.LoadCertificate(file));
                return;
            }

            foreach (var certificate in X509CertificateLoader.LoadPkcs12Collection(file, password, X509KeyStorageFlags.Exportable))
            {
                certificates.Add(certificate);
                if (key is null && certificate.HasPrivateKey)
                    key = CopyKey(certificate);
            }
        }
        catch (CryptographicException)
        {
            throw new CertificateImportException("A file could not be read. Check the password, and that it is a PFX, PEM or CER file.");
        }
    }

    private static void ReadPem(string text, string? password, List<X509Certificate2> certificates, ref AsymmetricAlgorithm? key)
    {
        try
        {
            var rest = text.AsSpan();
            while (PemEncoding.TryFind(rest, out var found))
            {
                var label = rest[found.Label].ToString();
                var block = rest[found.Location];
                if (label == "CERTIFICATE")
                    certificates.Add(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(rest[found.Base64Data].ToString())));
                else if (label.EndsWith("PRIVATE KEY", StringComparison.Ordinal))
                    key ??= ReadPemKey(block.ToString(), label, password);
                rest = rest[found.Location.End..];
            }
        }
        catch (CryptographicException)
        {
            throw new CertificateImportException("A PEM file could not be read. The file may be damaged.");
        }
    }

    private static AsymmetricAlgorithm ReadPemKey(string pem, string label, string? password)
    {
        var encrypted = label == "ENCRYPTED PRIVATE KEY";
        if (pem.Contains("Proc-Type:", StringComparison.Ordinal))
            throw new CertificateImportException("This old encrypted key format is not supported. Convert it with 'openssl pkcs8 -topk8'.");
        if (encrypted && string.IsNullOrEmpty(password))
            throw new CertificateImportException("The private key is encrypted. Enter its password.");

        foreach (AsymmetricAlgorithm candidate in (AsymmetricAlgorithm[])[RSA.Create(), ECDsa.Create()])
        {
            try
            {
                if (encrypted) candidate.ImportFromEncryptedPem(pem, password);
                else candidate.ImportFromPem(pem);
                return candidate;
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException)
            {
                candidate.Dispose();
            }
        }

        throw new CertificateImportException(encrypted
            ? "The private key could not be opened. Check the password."
            : "The private key could not be read. Only RSA and ECDSA keys are supported.");
    }

    /// <summary>Windows refuses to export a PFX key in plain form, so it takes a detour through an encrypted copy.</summary>
    private static AsymmetricAlgorithm CopyKey(X509Certificate2 certificate)
    {
        using AsymmetricAlgorithm source = (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey()
            ?? throw new CertificateImportException("Only RSA and ECDSA keys are supported.");
        AsymmetricAlgorithm copy = source is RSA ? RSA.Create() : ECDsa.Create();
        const string transient = "in-memory";
        copy.ImportEncryptedPkcs8PrivateKey(transient,
            source.ExportEncryptedPkcs8PrivateKey(transient, new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1)), out _);
        return copy;
    }

    /// <summary>Leaf first, then each issuer. The root is left out: clients have it already or won't trust it anyway.</summary>
    private static List<X509Certificate2> Chain(X509Certificate2 leaf, List<X509Certificate2> all)
    {
        List<X509Certificate2> chain = [leaf];
        while (all.Find(c => !chain.Contains(c) && c.Subject != c.Issuer && c.SubjectName.RawData.AsSpan().SequenceEqual(chain[^1].IssuerName.RawData)) is { } issuer)
            chain.Add(issuer);
        return chain;
    }
}
