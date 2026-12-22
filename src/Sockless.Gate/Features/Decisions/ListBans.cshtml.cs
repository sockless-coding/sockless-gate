using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.CrowdSec;

namespace Sockless.Gate.Features.Decisions;

/// <summary>Who CrowdSec has banned and why, with a way to lift a ban. Viewers have no access, because it lists addresses.</summary>
[Authorize(Capabilities.ManageBans)]
public sealed class ListBansModel(CrowdSecApi crowdSec, GateDbContext db) : PageModel
{
    /// <summary>Null when CrowdSec can't be reached.</summary>
    public List<Ban>? Bans { get; private set; }
    public bool IsConfigured => crowdSec.IsConfigured;

    public async Task OnGetAsync(CancellationToken ct) => Bans = await crowdSec.GetBansAsync(ct);

    public async Task<IActionResult> OnPostLiftAsync(string? scope, string? value, CancellationToken ct)
    {
        // CrowdSec would take an empty value as "every ban", so only a real address or range gets through.
        if (!IsValid(scope, value))
            return BadRequest();

        if (await crowdSec.LiftBanAsync(scope!, value!, ct))
        {
            // The audit log is kept for good, so it gets a shortened address.
            db.Audit.Add(AuditEntry.For(User.Identity!.Name!, "ban.lifted", Shorten(value!), null, null));
            await db.SaveChangesAsync(ct);
            this.Notify($"The ban of {value} was lifted. It can take a minute before sites let the visitor in.");
            return Redirect("/bans");
        }

        ModelState.AddModelError("", "The ban could not be lifted, because CrowdSec could not be reached.");
        Bans = await crowdSec.GetBansAsync(ct);
        return Page();
    }

    private static bool IsValid(string? scope, string? value) => scope switch
    {
        "Ip" => IPAddress.TryParse(value, out _),
        "Range" => IPNetwork.TryParse(value, out _),
        _ => false,
    };

    internal static string Shorten(string value)
    {
        var address = value.Split('/')[0];
        return address.Contains(':') ? string.Join(':', address.Split(':').Take(3)) + "::x" : string.Join('.', address.Split('.').Take(3)) + ".x";
    }
}
