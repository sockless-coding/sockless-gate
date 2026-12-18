using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Sockless.Gate.Features.Certificates;

namespace Sockless.Gate.Tests;

/// <summary>Creates throwaway certificates: a root, an intermediate and a leaf.</summary>
public sealed record TestCertificate(X509Certificate2 Leaf, X509Certificate2 Intermediate, X509Certificate2 Root, AsymmetricAlgorithm Key)
{
    public byte[] Pfx(string password) => new X509Certificate2Collection(new[] { Leaf, Intermediate, Root }).Export(X509ContentType.Pfx, password)!;
    public byte[] CertPem => Encoding.ASCII.GetBytes(Leaf.ExportCertificatePem());
    public byte[] ChainPem => Encoding.ASCII.GetBytes(Root.ExportCertificatePem() + "\n" + Intermediate.ExportCertificatePem());
    public byte[] KeyPem => Encoding.ASCII.GetBytes(Key.ExportPkcs8PrivateKeyPem());

    public static TestCertificate Issue(string[] names, int days = 90, bool ecdsa = false)
    {
        var now = DateTimeOffset.UtcNow;
        var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var root = Authority("CN=Test Root", rootKey).CreateSelfSigned(now.AddYears(-2), now.AddYears(5));
        var middleKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var middle = Authority("CN=Test Issuing CA", middleKey).Create(root, now.AddYears(-1), now.AddYears(4), [1, 2, 3]);

        var subject = $"CN={names.FirstOrDefault() ?? "nameless"}";
        AsymmetricAlgorithm key = ecdsa ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : RSA.Create(2048);
        var request = key is RSA rsa
            ? new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, (ECDsa)key, HashAlgorithmName.SHA256);
        if (names.Length > 0)
        {
            var alternative = new SubjectAlternativeNameBuilder();
            foreach (var name in names)
                alternative.AddDnsName(name);
            request.CertificateExtensions.Add(alternative.Build());
        }

        using var bare = request.Create(middle.SubjectName, X509SignatureGenerator.CreateForECDsa(middleKey),
            now.AddDays(-100), now.AddDays(days), RandomNumberGenerator.GetBytes(8));
        var leaf = key is RSA r ? bare.CopyWithPrivateKey(r) : bare.CopyWithPrivateKey((ECDsa)key);
        return new(leaf, middle, X509CertificateLoader.LoadCertificate(root.RawData), key);
    }

    private static CertificateRequest Authority(string name, ECDsa key)
    {
        var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return request;
    }
}

public class CertificateImportTests
{
    private static ImportedCertificate Read(string? password, params byte[][] files) =>
        CertificateImport.Read(files, password, DateTimeOffset.UtcNow);

    private static string Error(string? password, params byte[][] files) =>
        Assert.Throws<CertificateImportException>(() => Read(password, files)).Message;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Reads_a_pfx_with_its_chain_but_without_the_root(bool ecdsa)
    {
        var issued = TestCertificate.Issue(["*.example.com", "example.com"], ecdsa: ecdsa);
        var import = Read("secret", issued.Pfx("secret"));

        Assert.Equal(["*.example.com", "example.com"], import.DnsNames);
        Assert.Equal("Test Issuing CA", import.Issuer);
        Assert.Equal(2, import.ChainLength);
        Assert.Equal(issued.Leaf.ExportCertificatePem() + "\n" + issued.Intermediate.ExportCertificatePem() + "\n", import.ChainPem);

        using var pair = X509Certificate2.CreateFromPem(import.ChainPem, PemEncoding.WriteString("PRIVATE KEY", import.Pkcs8Key));
        Assert.True(pair.HasPrivateKey);
    }

    [Fact]
    public void Reads_separate_pem_files_in_any_order()
    {
        var issued = TestCertificate.Issue(["wiki.example.com"]);
        var import = Read(null, issued.ChainPem, issued.KeyPem, issued.CertPem);
        Assert.Equal(issued.Leaf.Thumbprint, import.Thumbprint);
        Assert.Equal(2, import.ChainLength);
    }

    [Fact]
    public void Reads_a_der_certificate_with_an_encrypted_key()
    {
        var issued = TestCertificate.Issue(["wiki.example.com"]);
        var key = Encoding.ASCII.GetBytes(issued.Key.ExportEncryptedPkcs8PrivateKeyPem(
            "pw", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)));

        Assert.Equal(issued.Leaf.Thumbprint, Read("pw", issued.Leaf.RawData, key).Thumbprint);
        Assert.Contains("Enter its password", Error(null, issued.Leaf.RawData, key));
        Assert.Contains("Check the password", Error("wrong", issued.Leaf.RawData, key));
    }

    [Fact]
    public void Explains_what_is_wrong()
    {
        var issued = TestCertificate.Issue(["wiki.example.com"]);
        var other = TestCertificate.Issue(["other.example.com"]);
        Assert.Contains("password", Error("wrong", issued.Pfx("secret")));
        Assert.Contains("No private key", Error(null, issued.CertPem));
        Assert.Contains("does not belong", Error(null, issued.CertPem, other.KeyPem));
        Assert.Contains("No certificate", Error(null, issued.KeyPem));
        Assert.Contains("expired", Error("", TestCertificate.Issue(["old.example.com"], days: -1).Pfx("")));
        Assert.Contains("no DNS names", Error("", TestCertificate.Issue([]).Pfx("")));
        Assert.Contains("could not be read", Error(null, [1, 2, 3, 4]));
    }
}
