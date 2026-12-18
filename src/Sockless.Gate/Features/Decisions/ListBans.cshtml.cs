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
    private static readonly Dictionary<string, string> Reasons = new()
    {
        ["crowdsecurity/appsec-vpatch"] = "Tried several known exploits",
        ["crowdsecurity/http-path-traversal-probing"] = "Path traversal attempts",
        ["crowdsecurity/http-xss-probbing"] = "Cross-site scripting attempts", // CrowdSec's spelling
        ["crowdsecurity/http-sqli-probbing-detection"] = "SQL injection attempts",
        ["crowdsecurity/http-probing"] = "Scanned for pages that don't exist",
        ["crowdsecurity/http-crawl-non_statics"] = "Crawled too fast",
        ["crowdsecurity/http-sensitive-files"] = "Looked for sensitive files",
        ["crowdsecurity/http-bad-user-agent"] = "Known attack tool",
        ["crowdsecurity/http-admin-interface-probing"] = "Looked for admin pages",
        ["crowdsecurity/http-generic-bf"] = "Many failed sign-ins",
        ["LePresidente/http-generic-401-bf"] = "Many failed sign-ins",
        ["LePresidente/http-generic-403-bf"] = "Many refused requests",
    };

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

    public static string Describe(string reason) => Reasons.GetValueOrDefault(reason, "");

    public static string TimeLeft(DateTimeOffset until)
    {
        var left = until - DateTimeOffset.UtcNow;
        return left.TotalDays >= 2 ? $"{(int)left.TotalDays} days" : left.TotalHours >= 2 ? $"{(int)left.TotalHours} hours" : $"{Math.Max(1, (int)left.TotalMinutes)} min";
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
