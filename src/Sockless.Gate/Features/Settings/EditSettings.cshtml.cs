using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Traefik;

namespace Sockless.Gate.Features.Settings;

[Authorize(Capabilities.ManageSettings)]
public sealed class EditSettingsModel(GateDbContext db, RoutingChange routing, TraefikApi traefik, IOptions<GateOptions> options) : PageModel
{
    public sealed class SettingsInput
    {
        [EnumDataType(typeof(OutageAction))]
        public OutageAction CrowdSecOutage { get; set; }

        /// <summary>For Gate's own address: "acme:{issuer}", "uploaded:{id}" or "none".</summary>
        [Required(ErrorMessage = "Choose a certificate.")]
        public string Certificate { get; set; } = "";
    }

    [BindProperty] public SettingsInput Input { get; set; } = new();

    /// <summary>Hosts with the WAF on that make their own choice, so the general setting doesn't touch them.</summary>
    public List<(string Name, OutageAction Action)> Exceptions { get; private set; } = [];

    public string OwnHostname => options.Value.OwnHostname;
    public List<SelectListItem> CertificateChoices { get; } = [];
    public ServedCertificate? Served { get; private set; }

    /// <summary>The saved choice, if it is an uploaded certificate.</summary>
    public Certificate? Uploaded { get; private set; }
    public bool UsesIssuer { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        var settings = await db.Settings.AsNoTracking().SingleAsync(ct);
        Input.CrowdSecOutage = settings.CrowdSecOutage;
        Input.Certificate = settings.OwnCertificateId is { } id ? $"uploaded:{id}" : settings.OwnIssuer is { } issuer ? $"acme:{issuer}" : "none";
        await LoadAsync(ct);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (ModelState.IsValid)
        {
            var violations = await routing.ApplyAsync(state =>
            {
                var before = state.Settings.Snapshot();
                state.Settings.CrowdSecOutage = Input.CrowdSecOutage;
                ChooseCertificate(state);
                return new("settings.updated", "General settings", before, state.Settings.Snapshot());
            }, ct);

            if (violations.Count == 0)
            {
                this.Notify("Settings saved. Traefik picks them up within a few seconds.");
                return Redirect("/settings");
            }

            this.AddViolations(violations, Input);
        }

        await LoadAsync(ct);
        return Page();
    }

    private void ChooseCertificate(RoutingState state)
    {
        const string field = nameof(Input.Certificate);
        switch (Input.Certificate.Split(':', 2))
        {
            case ["none"]:
                state.Settings.UseOwnIssuer(null);
                break;
            case ["acme", var name] when state.Issuers.Exists(i => i.Name == name):
                state.Settings.UseOwnIssuer(name);
                break;
            case ["uploaded", var text] when Guid.TryParse(text, out var id) && state.Certificate(id) is not null:
                state.Settings.UseOwnCertificate(id);
                if (state.OwnCertificateProblem(OwnHostname) is { } problem)
                    throw new ChangeRejectedException(problem, field);
                break;
            default:
                throw new ChangeRejectedException("Choose a certificate.", field);
        }
    }

    private async Task LoadAsync(CancellationToken ct)
    {
        var settings = await db.Settings.AsNoTracking().SingleAsync(ct);
        var acme = new SelectListGroup { Name = "Automatic (ACME)" };
        foreach (var issuer in await db.Issuers.AsNoTracking().OrderBy(i => i.Label).ThenBy(i => i.Name).ToListAsync(ct))
            CertificateChoices.Add(new(issuer.Label, $"acme:{issuer.Name}") { Group = acme });

        var uploaded = new SelectListGroup { Name = "Uploaded" };
        var certificates = await db.Certificates.AsNoTracking().OrderBy(c => c.Name).ToListAsync(ct);
        foreach (var c in certificates.Where(c => c.Covers(OwnHostname) || c.Id == settings.OwnCertificateId))
            CertificateChoices.Add(new($"{c.Name} ({string.Join(", ", c.DnsNames.Take(3))}; expires {c.NotAfter:yyyy-MM-dd})", $"uploaded:{c.Id}") { Group = uploaded });
        CertificateChoices.Add(new("None: Traefik's self-signed one, with a browser warning", "none"));

        Uploaded = certificates.Find(c => c.Id == settings.OwnCertificateId);
        UsesIssuer = settings.OwnIssuer is not null;
        Served = await traefik.GetServedCertificateAsync(OwnHostname, ct);

        var hosts = await db.Hosts.AsNoTracking().Where(h => h.WafEnabled && h.CrowdSecOutage != null).OrderBy(h => h.Name).ToListAsync(ct);
        Exceptions = [.. hosts.Select(h => (h.Name, h.CrowdSecOutage!.Value))];
    }
}
