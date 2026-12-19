using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Issuers;

/// <summary>Adds, changes or removes a certificate issuer. Traefik restarts to read the change.</summary>
[Authorize(Capabilities.ManageServices)]
public sealed class EditIssuerModel(GateDbContext db, RoutingChange routing, SecretVault vault, IOptions<GateOptions> options) : PageModel
{
    public sealed class IssuerInput
    {
        [Required(ErrorMessage = "Enter a name to show on the host page."), StringLength(60)]
        public string Label { get; set; } = "";

        /// <summary>Only for a new issuer.</summary>
        public string? Name { get; set; }

        [Required, RegularExpression("production|staging|other", ErrorMessage = "Choose an issuer.")]
        public string Authority { get; set; } = "production";
        public string? CaServer { get; set; }

        [Required(ErrorMessage = "Enter an email address."), StringLength(254)]
        public string Email { get; set; } = "";
        [EnumDataType(typeof(AcmeChallenge), ErrorMessage = "Choose how the issuer checks your domain.")]
        public AcmeChallenge Challenge { get; set; }
        public string? DnsProvider { get; set; }
        [StringLength(64_000)]
        public string? CaCertificates { get; set; }
        [StringLength(200)]
        public string? EabKeyId { get; set; }
        [StringLength(1000)]
        public string? EabKey { get; set; }

        /// <summary>Only while taking over an issuer from traefik.yml.</summary>
        public string? Storage { get; set; }
    }

    [BindProperty(SupportsGet = true)] public Guid? Id { get; set; }
    [BindProperty] public IssuerInput Input { get; set; } = new();

    /// <summary>Null for a new issuer.</summary>
    public CertIssuer? Existing { get; private set; }
    public List<string> DnsLogins { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();
        if (Existing is { } issuer)
            Input = new()
            {
                Label = issuer.Label, Email = issuer.Email, Challenge = issuer.Challenge, DnsProvider = issuer.DnsProvider,
                Authority = issuer.CaServer switch { CertIssuer.LetsEncrypt => "production", CertIssuer.LetsEncryptStaging => "staging", _ => "other" },
                CaServer = issuer.CaServer is CertIssuer.LetsEncrypt or CertIssuer.LetsEncryptStaging ? "" : issuer.CaServer,
                CaCertificates = issuer.CaCertificates, EabKeyId = issuer.EabKeyId,
                // The names that traefik.example.yml used before Gate managed these.
                Storage = !issuer.InTraefikFile ? "" : issuer.Name switch { "le" => "acme.json", "le-http" => "acme-http.json", var name => $"{name}.json" },
            };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();
        if (!TryReadCertificates(Input.CaCertificates, out var roots))
            ModelState.AddModelError("Input.CaCertificates", "Paste one or more certificates in PEM form, without a private key.");
        if (!ModelState.IsValid)
            return Page();

        var left = 0;
        var violations = await routing.ApplyAsync(state =>
        {
            CertIssuer issuer;
            object? before = null;
            if (Id is null)
            {
                issuer = new() { Name = (Input.Name ?? "").Trim(), Label = "" };
                if (state.Issuers.Exists(i => i.Name == issuer.Name))
                    throw new ChangeRejectedException($"An issuer named '{issuer.Name}' already exists.", nameof(Input.Name));
                state.Issuers.Add(issuer);
            }
            else
            {
                issuer = Find(state);
                before = issuer.Snapshot();
            }

            var server = Input.Authority switch { "production" => CertIssuer.LetsEncrypt, "staging" => CertIssuer.LetsEncryptStaging, _ => (Input.CaServer ?? "").Trim() };
            if (issuer.InTraefikFile)
            {
                issuer.Storage = (Input.Storage ?? "").Trim();
                issuer.CaServer = server;
                issuer.InTraefikFile = false;
            }

            issuer.MoveTo(server);
            issuer.Label = Input.Label.Trim();
            issuer.Email = Input.Email.Trim();
            issuer.Challenge = Input.Challenge;
            issuer.DnsProvider = Input.Challenge == AcmeChallenge.Dns ? Input.DnsProvider : null;
            issuer.CaCertificates = roots;
            issuer.EabKeyId = (Input.EabKeyId ?? "").Trim();
            issuer.ProtectedEabKey = issuer.EabKeyId == "" ? "" : string.IsNullOrWhiteSpace(Input.EabKey) ? issuer.ProtectedEabKey : vault.Protect(Input.EabKey.Trim());
            left = state.Issuers.Count(i => i.InTraefikFile);
            return new(before is null ? "issuer.created" : "issuer.updated", issuer.Name, before, issuer.Snapshot());
        }, ct);

        if (violations.Count > 0)
        {
            this.AddViolations(violations, Input);
            return Page();
        }

        this.Notify(left > 0 ? $"Issuer saved. Complete the other {(left == 1 ? "one" : left.ToString())} too, and Traefik starts using these settings." : "Issuer saved. Traefik restarts to read it.");
        return Redirect("/issuers");
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        ModelState.Clear();
        if (!await LoadAsync(ct))
            return NotFound();
        var violations = await routing.ApplyAsync(state =>
        {
            var issuer = Find(state);
            if (issuer.Name == options.Value.OwnCertResolver)
                throw new ChangeRejectedException("Sockless Gate's own address uses this issuer, so it can't be deleted.");
            if (state.Hosts.Find(h => h.CertificateSource == CertificateSource.Acme && h.AcmeResolver == issuer.Name) is { } host)
                throw new ChangeRejectedException($"'{issuer.Label}' is still used by {host.Name}. Give that host another certificate first.");
            state.Issuers.Remove(issuer);
            return new("issuer.deleted", issuer.Name, issuer.Snapshot(), null);
        }, ct);

        if (violations.Count > 0)
        {
            this.AddViolations(violations, Input);
            return await OnGetAsync(ct);
        }

        this.Notify("Issuer deleted. Traefik restarts to forget it.");
        return Redirect("/issuers");
    }

    private CertIssuer Find(RoutingState state) => state.Issuers.Find(i => i.Id == Id) ?? throw new ChangeRejectedException("This issuer no longer exists.");

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        DnsLogins = await db.DnsAccounts.AsNoTracking().OrderBy(a => a.Provider).Select(a => a.Provider).ToListAsync(ct);
        Existing = Id is null ? null : await db.Issuers.AsNoTracking().FirstOrDefaultAsync(i => i.Id == Id, ct);
        return Id is null || Existing is not null;
    }

    /// <summary>Keeps only certificates, so that a key pasted along with them is never stored.</summary>
    private static bool TryReadCertificates(string? text, out string pem)
    {
        pem = "";
        if (string.IsNullOrWhiteSpace(text))
            return true;
        if (text.Contains("PRIVATE KEY", StringComparison.Ordinal))
            return false;
        var certificates = new X509Certificate2Collection();
        try
        {
            certificates.ImportFromPem(text);
            pem = string.Concat(certificates.Select(c => c.ExportCertificatePem() + "\n"));
            return certificates.Count > 0;
        }
        catch (CryptographicException)
        {
            return false;
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }
}
