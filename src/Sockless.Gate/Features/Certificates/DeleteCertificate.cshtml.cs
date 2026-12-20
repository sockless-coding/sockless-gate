using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Certificates;

[Authorize(Capabilities.ManageCertificates)]
public sealed class DeleteCertificateModel(GateDbContext db, RoutingChange routing) : PageModel
{
    [BindProperty(SupportsGet = true)] public Guid Id { get; set; }
    public string Name { get; private set; } = "";

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await db.Certificates.Where(c => c.Id == Id).Select(c => c.Name).FirstOrDefaultAsync(ct) is not { } name)
            return NotFound();
        Name = name;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var violations = await routing.ApplyAsync(state =>
        {
            if (state.Certificate(Id) is not { } certificate)
                return null;
            var users = state.Hosts.Where(h => h.CertificateId == Id).Select(h => h.Name).ToList();
            if (state.Settings.OwnCertificateId == Id)
                throw new ChangeRejectedException($"'{certificate.Name}' is still used by Sockless Gate itself. Choose another certificate for it under Settings first.");
            if (users.Count > 0)
                throw new ChangeRejectedException($"'{certificate.Name}' is still used by {string.Join(", ", users)}. Give those hosts another certificate first.");
            state.Certificates.Remove(certificate);
            return new("certificate.deleted", certificate.Name, certificate.Snapshot(), null);
        }, ct);

        if (violations.Count > 0)
        {
            this.AddViolations(violations, this);
            return await OnGetAsync(ct);
        }

        this.Notify("The certificate was deleted.");
        return Redirect("/certificates");
    }
}
