using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Settings;

[Authorize(Capabilities.ManageSettings)]
public sealed class EditSettingsModel(GateDbContext db, RoutingChange routing) : PageModel
{
    public sealed class SettingsInput
    {
        [EnumDataType(typeof(OutageAction))]
        public OutageAction CrowdSecOutage { get; set; }
    }

    [BindProperty] public SettingsInput Input { get; set; } = new();

    /// <summary>Hosts with the WAF on that make their own choice, so the general setting doesn't touch them.</summary>
    public List<(string Name, OutageAction Action)> Exceptions { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        Input.CrowdSecOutage = await db.Settings.Select(s => s.CrowdSecOutage).SingleAsync(ct);
        await LoadExceptionsAsync(ct);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (ModelState.IsValid)
        {
            var violations = await routing.ApplyAsync(state =>
            {
                var before = state.Settings.Snapshot();
                state.Settings.CrowdSecOutage = Input.CrowdSecOutage;
                return new("settings.updated", "General settings", before, state.Settings.Snapshot());
            }, ct);

            if (violations.Count == 0)
            {
                this.Notify("Settings saved. Traefik picks them up within a few seconds.");
                return Redirect("/settings");
            }

            this.AddViolations(violations, Input);
        }

        await LoadExceptionsAsync(ct);
        return Page();
    }

    private async Task LoadExceptionsAsync(CancellationToken ct)
    {
        var hosts = await db.Hosts.AsNoTracking().Where(h => h.WafEnabled && h.CrowdSecOutage != null).OrderBy(h => h.Name).ToListAsync(ct);
        Exceptions = [.. hosts.Select(h => (h.Name, h.CrowdSecOutage!.Value))];
    }
}
