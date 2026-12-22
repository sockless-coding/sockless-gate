using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.CrowdSec;

namespace Sockless.Gate.Features.AddressLookup;

/// <summary>
/// Answers "why was I blocked?": the bans of an address, what was refused lately, and what each site does with it now.
/// Changes nothing itself.
/// </summary>
[Authorize(Capabilities.ViewClientIps)]
[Authorize(Capabilities.ManageBans)]
public sealed class LookUpAddressModel(GateDbContext db, CrowdSecApi crowdSec) : PageModel
{
    public const int MaxRequests = 500;

    /// <summary>Requests that were refused for the same reason. Last is the newest.</summary>
    public sealed record Refusal(string Host, BlockedRequest Last, int Count);

    [BindProperty(SupportsGet = true)] public string? Address { get; set; }

    /// <summary>Null until a valid address was entered.</summary>
    public IPAddress? Visitor { get; private set; }

    /// <summary>The address, or for IPv6 the range that belongs to the same connection.</summary>
    public string Range { get; private set; } = "";
    public string Country { get; private set; } = "";
    public bool IsConfigured => crowdSec.IsConfigured;
    public bool CrowdSecDown { get; private set; }

    /// <summary>Null when CrowdSec doesn't say.</summary>
    public List<Ban>? Bans { get; private set; }
    public List<Refusal> Refusals { get; private set; } = [];
    public bool HasMore { get; private set; }
    public List<SiteAccess> Sites { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(Address))
            return;
        if (AddressRange.Parse(Address) is not [var entry] || Address.Contains('/') ||
            !IPNetwork.TryParse(entry, out var single))
        {
            ModelState.AddModelError(nameof(Address), "Enter one IP address, such as 203.0.113.7 or 2001:db8::7.");
            return;
        }

        Visitor = single.BaseAddress;
        var range = AddressRange.VisitorOf(Visitor);
        Range = Visitor.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? Visitor.ToString() : range.ToString();

        // Addresses are stored as text, and a local IPv6 one can end in the name of a network card (%).
        var requests = await db.BlockedRequests
            .FromSql($"""SELECT * FROM "BlockedRequests" WHERE NULLIF(split_part("ClientIp", '%', 1), '')::inet <<= {range.ToString()}::inet""")
            .AsNoTracking().Join(db.Hosts, b => b.HostId, h => h.Id, (b, h) => new { Request = b, h.Name })
            .OrderByDescending(x => x.Request.At).ThenByDescending(x => x.Request.Id).Take(MaxRequests + 1).ToListAsync(ct);
        HasMore = requests.Count > MaxRequests;
        Refusals = [.. requests.Take(MaxRequests).GroupBy(x => (x.Request.HostId, x.Request.Outcome, x.Request.Rule))
            .Select(g => new Refusal(g.First().Name, g.First().Request, g.Count()))];

        Bans = await crowdSec.GetBansOfAsync(Visitor, ct);
        CrowdSecDown = Bans is null && !await crowdSec.IsUpAsync(ct);
        Country = requests.Select(x => x.Request.Country).Concat((Bans ?? []).Select(b => b.Country)).FirstOrDefault(CountryCodes.IsKnown) ?? "";

        Sites = SiteAccess.Of(await db.LoadRoutingAsync(ct), new(Visitor, Country, Bans is { Count: > 0 }, CrowdSecDown));
        db.ChangeTracker.Clear();
    }

    public static string Explain(Outcome outcome) => outcome switch
    {
        Outcome.GeoBlocked => "The access policy didn't let this country in.",
        Outcome.Firewall => "The request looked like an attack.",
        Outcome.Banned => "The address was banned, or CrowdSec was down.",
        Outcome.OutsideLan => "Only the local network gets in.",
        Outcome.RateLimited => "Too many requests in a short time. This passes by itself.",
        _ => "",
    };
}
