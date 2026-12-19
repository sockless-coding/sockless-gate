using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.CrowdSec;

namespace Sockless.Gate.Features.Decisions;

/// <summary>Bans one address or range by hand.</summary>
[Authorize(Capabilities.ManageBans)]
public sealed class AddBanModel(CrowdSecApi crowdSec, GateDbContext db) : PageModel
{
    public static readonly (int Hours, string Label)[] Durations = [(4, "4 hours"), (24, "1 day"), (24 * 7, "1 week"), (24 * 30, "30 days"), (24 * 365, "1 year")];

    public sealed class BanInput
    {
        [Required(ErrorMessage = "Enter an address or range.")]
        public string Address { get; set; } = "";
        public int Hours { get; set; } = 24;
        [StringLength(100, ErrorMessage = "Use at most 100 characters.")]
        public string? Reason { get; set; }
    }

    [BindProperty] public BanInput Input { get; set; } = new();

    /// <param name="address">Filled in from the list of blocked requests.</param>
    public void OnGet(string? address) => Input.Address = address ?? "";

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var entries = AddressRange.Parse(Input.Address);
        if (!Durations.Any(d => d.Hours == Input.Hours))
            ModelState.AddModelError("Input.Hours", "Choose how long the ban lasts.");
        if (entries.Count > 1)
            ModelState.AddModelError("Input.Address", "Enter one address or range at a time.");
        else if (entries.Count == 1 && AddressRange.BanProblem(entries[0]) is { } problem)
            ModelState.AddModelError("Input.Address", problem);
        var reason = new string([.. (Input.Reason ?? "").Where(c => !char.IsControl(c))]).Trim();
        if (!ModelState.IsValid)
            return Page();

        var range = System.Net.IPNetwork.Parse(entries[0]);
        var single = range.PrefixLength == range.BaseAddress.GetAddressBytes().Length * 8;
        var (scope, value) = single ? ("Ip", range.BaseAddress.ToString()) : ("Range", range.ToString());
        if (!await crowdSec.AddBanAsync(scope, value, TimeSpan.FromHours(Input.Hours), reason == "" ? "Banned by hand" : reason, ct))
        {
            ModelState.AddModelError("", "The ban could not be added, because CrowdSec could not be reached.");
            return Page();
        }

        // The audit log is kept for good, so it gets a shortened address.
        db.Audit.Add(AuditEntry.For(User.Identity!.Name!, "ban.added", ListBansModel.Shorten(value), null, new { Input.Hours }));
        await db.SaveChangesAsync(ct);
        this.Notify($"{value} is banned. It can take a minute before every site refuses it.");
        return Redirect("/bans");
    }
}
