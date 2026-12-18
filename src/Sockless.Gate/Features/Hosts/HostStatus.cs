using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Traefik;

namespace Sockless.Gate.Features.Hosts;

/// <summary>What Traefik made of a host, compared with what we asked for.</summary>
public sealed record HostStatus(string Label, string Tone, string? Detail = null)
{
    public static HostStatus For(ProxyHost host, IReadOnlyDictionary<string, TraefikRouter>? routers)
    {
        if (routers is null)
            return new("Unknown", "", "Traefik could not be reached.");

        string[] names = [host.RouterName, .. host.Routes.Select(r => r.RouterName(host))];
        var found = names.Select(routers.GetValueOrDefault).OfType<TraefikRouter>().ToList();
        if (!host.Enabled)
            return found.Count == 0 ? new("Disabled", "") : new("Stopping…", "warning", "Traefik still serves this host.");

        if (found.Find(r => r.Status != "enabled") is { } broken)
            return new("Error", "danger", string.Join(" ", broken.Error ?? [$"Traefik reports the router as {broken.Status}."]));
        return found.Count == names.Length ? new("Serving", "success") : new("Applying…", "warning", "Traefik has not picked this up yet.");
    }
}
