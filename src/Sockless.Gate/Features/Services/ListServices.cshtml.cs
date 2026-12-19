using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Port;

namespace Sockless.Gate.Features.Services;

/// <summary>The programs Gate controls: whether they took the latest settings, and a way to restart them.</summary>
[Authorize(Capabilities.ManageServices)]
public sealed class ListServicesModel(
    GateDbContext db, PortApi port, [FromKeyedServices(ServiceSettings.Traefik)] ServiceSettings traefik, [FromKeyedServices(ServiceSettings.CrowdSec)] ServiceSettings crowdSec) : PageModel
{
    /// <param name="State">Null when the program never reported.</param>
    public sealed record Service(string Key, string Name, string Purpose, string Button, string Effect, bool IsAvailable, ServiceStatus? State, string Wanted)
    {
        public bool IsRefused => State is { Refused: not "" } && State.Refused == Wanted;

        public (string Label, string Tone) Badge => State switch
        {
            null => ("Unknown", ""),
            { Busy: true } => ("Restarting…", "warning"),
            _ when IsRefused => ("Running, change refused", "danger"),
            _ when State.Running != Wanted => ("Change waiting…", "warning"),
            _ => ("Running", "success"),
        };
    }

    public List<Service> Services { get; private set; } = [];

    /// <summary>Null without a connection to Sockless Port.</summary>
    public PortAnswer<PortStack>? Containers { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        Containers = await port.GetStackAsync(ct);
        Services =
        [
            new(ServiceSettings.Traefik, "Traefik", "Receives every visitor and passes them on to your sites.", "Restart Traefik",
                "Every site, and this page, is unavailable for a few seconds.", traefik.IsAvailable, traefik.Read(), await traefik.WantedAsync(ct)),
            new(ServiceSettings.CrowdSec, "CrowdSec", "Inspects requests and decides who is banned.", "Reload CrowdSec",
                "It reads its rules again. The firewall is away for about three seconds, in which hosts that block while CrowdSec is down refuse visitors.", crowdSec.IsAvailable, crowdSec.Read(), await crowdSec.WantedAsync(ct)),
        ];
    }

    /// <summary>Updates or restarts every container, Gate's own included. Sockless Port does the work, so it goes on without Gate.</summary>
    public async Task<IActionResult> OnPostContainersAsync(string? operation, CancellationToken ct)
    {
        if (operation is not (PortApi.Update or PortApi.Restart))
            return BadRequest();

        var answer = await port.StartAsync(operation, ct);
        if (answer?.Value is null)
        {
            ModelState.AddModelError("", answer?.Problem ?? "Connect Sockless Port first.");
            await OnGetAsync(ct);
            return Page();
        }

        db.Audit.Add(AuditEntry.For(User.Identity!.Name!, $"containers.{operation}", "All containers", null, null));
        await db.SaveChangesAsync(ct);
        this.Notify(operation == PortApi.Update ? "Sockless Port updates the containers. This page can be away for a moment." : "Sockless Port restarts the containers. This page is away for a moment.");
        return Redirect("/services");
    }

    public async Task<IActionResult> OnPostRestartAsync(string? service, CancellationToken ct)
    {
        var (name, settings) = service switch { ServiceSettings.Traefik => ("Traefik", traefik), ServiceSettings.CrowdSec => ("CrowdSec", crowdSec), _ => ("", null) };
        if (settings is not { IsAvailable: true })
            return BadRequest();

        await settings.RequestRestartAsync(ct);
        db.Audit.Add(AuditEntry.For(User.Identity!.Name!, "service.restarted", name, null, null));
        await db.SaveChangesAsync(ct);
        this.Notify($"{name} {(service == ServiceSettings.Traefik ? "restarts" : "reloads")}. Reload this page in a few seconds to see the result.");
        return Redirect("/services");
    }
}
