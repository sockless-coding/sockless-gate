using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Certificates;

/// <summary>Adds a certificate, or replaces one in place so that its hosts switch to the new one together.</summary>
[Authorize(Capabilities.ManageCertificates), RequestSizeLimit(MaxUpload)]
public sealed class UploadCertificateModel(GateDbContext db, RoutingChange routing, CertificateVault vault, IOptions<GateOptions> options) : PageModel
{
    private const int MaxUpload = 1024 * 1024;

    public sealed class UploadInput
    {
        [StringLength(80)]
        public string? Name { get; set; }
        public List<IFormFile> Files { get; set; } = [];

        [DataType(DataType.Password)]
        public string? Password { get; set; }
        public bool AssignToCoveredHosts { get; set; }
    }

    [BindProperty(SupportsGet = true)] public Guid? Id { get; set; }
    [BindProperty] public UploadInput Input { get; set; } = new();
    public string? Replacing { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct) => await LoadAsync(ct) ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();
        if (Input.Files.Count == 0)
            ModelState.AddModelError("Input.Files", "Choose the certificate file.");
        if (!ModelState.IsValid)
            return Page();

        ImportedCertificate import;
        try
        {
            import = CertificateImport.Read(await Task.WhenAll(Input.Files.Select(f => ReadAsync(f, ct))), Input.Password, DateTimeOffset.UtcNow);
        }
        catch (CertificateImportException e)
        {
            ModelState.AddModelError("Input.Files", e.Message);
            return Page();
        }

        var assigned = new List<string>();
        var violations = await routing.ApplyAsync(state =>
        {
            Certificate certificate;
            object? before = null;
            if (Id is null)
            {
                var name = string.IsNullOrWhiteSpace(Input.Name) ? import.DnsNames[0] : Input.Name.Trim();
                if (state.Certificates.Exists(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase)))
                    throw new ChangeRejectedException($"A certificate named '{name}' already exists. Replace that one, or choose another name.", nameof(Input.Name));
                state.Certificates.Add(certificate = new() { Name = name });
            }
            else
            {
                certificate = state.Certificate(Id) ?? throw new ChangeRejectedException("This certificate was deleted in the meantime.");
                before = certificate.Snapshot();
            }

            vault.Store(certificate, import);
            if (Input.AssignToCoveredHosts)
            {
                foreach (var host in state.Hosts.Where(h => h.CertificateId != certificate.Id && h.Hostnames.All(certificate.Covers)))
                {
                    host.CertificateSource = CertificateSource.Uploaded;
                    host.CertificateId = certificate.Id;
                    host.AcmeResolver = null;
                    host.AcmeWildcard = false;
                    assigned.Add(host.Name);
                }

                if (state.Settings.OwnCertificateId != certificate.Id && certificate.Covers(options.Value.OwnHostname))
                {
                    state.Settings.UseOwnCertificate(certificate.Id);
                    assigned.Add("Sockless Gate");
                }
            }

            // Problems with hosts are reported first, by the validation that follows.
            if (state.Settings.OwnCertificateId == certificate.Id && state.OwnCertificateProblem(options.Value.OwnHostname) is { } problem &&
                state.Validate(options.Value.Limits).Count == 0)
                throw new ChangeRejectedException(problem, nameof(Input.Files));

            return new(before is null ? "certificate.uploaded" : "certificate.replaced", certificate.Name, before,
                new { Certificate = certificate.Snapshot(), AssignedTo = assigned });
        }, ct);

        if (violations.Count > 0)
        {
            this.AddViolations(violations, Input);
            return Page();
        }

        this.Notify(assigned.Count == 0 ? "Certificate saved." : $"Certificate saved and assigned to {string.Join(", ", assigned)}.");
        return Redirect("/certificates");
    }

    private static async Task<byte[]> ReadAsync(IFormFile file, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        await file.CopyToAsync(buffer, ct);
        return buffer.ToArray();
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        if (Id is null)
            return true;
        Replacing = await db.Certificates.Where(c => c.Id == Id).Select(c => c.Name).FirstOrDefaultAsync(ct);
        return Replacing is not null;
    }
}
