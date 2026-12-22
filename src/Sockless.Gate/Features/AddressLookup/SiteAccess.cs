using System.Net;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.CrowdSec;

namespace Sockless.Gate.Features.AddressLookup;

public enum Verdict { GetsIn, Depends, Refused }

/// <summary>What is known about a visitor.</summary>
/// <param name="Country">Empty when unknown: only Traefik has the country database.</param>
public sealed record Visitor(IPAddress Address, string Country, bool Banned, bool CrowdSecDown);

/// <summary>
/// Whether a site lets an address in at this moment, from the settings alone. Must agree with TraefikConfigGenerator.
/// Single requests can still be refused, by the firewall or a limit.
/// </summary>
/// <param name="Path">Set for a path with an access policy of its own.</param>
/// <param name="HostStops">The host's own policy or maintenance is in the way, so changing those would help.</param>
/// <param name="CountryPolicy">The policy that may refuse the visitor's country, or null.</param>
public sealed record SiteAccess(ProxyHost Host, string? Path, Verdict Verdict, List<string> Reasons, AccessPolicy? CountryPolicy, bool HostStops)
{
    public static List<SiteAccess> Of(RoutingState state, Visitor visitor) =>
        [.. state.Hosts.Where(h => h.Enabled).OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase).SelectMany(host =>
            host.Routes.Where(r => r.AccessPolicyId is not null).OrderBy(r => r.PathPrefix, StringComparer.Ordinal)
                .Select(r => Of(state, host, r.PathPrefix, state.Policy(r.AccessPolicyId!.Value)!, visitor))
                .Prepend(Of(state, host, null, state.PolicyNow(host)!, visitor)))];

    private static SiteAccess Of(RoutingState state, ProxyHost host, string? path, AccessPolicy policy, Visitor visitor)
    {
        var (verdict, reasons) = (Verdict.GetsIn, new List<string>());
        var local = AddressRange.IsLocal(visitor.Address);
        void Add(Verdict found, string reason)
        {
            verdict = found > verdict ? found : verdict;
            reasons.Add(reason);
        }

        // Which addresses are the LAN is only written down in middlewares.yml, so Gate can't tell for sure.
        const string LanRanges = "This one does if lan-only in middlewares.yml includes it.";
        if (policy.Kind == AccessKind.LanOnly)
            Add(local ? Verdict.Depends : Verdict.Refused, $"Only the local network gets in.{(local ? $" {LanRanges}" : "")}");
        else if (host.InMaintenance(state.Now))
            Add(local ? Verdict.Depends : Verdict.Refused, $"In maintenance. Only the local network gets in.{(local ? $" {LanRanges}" : "")}");

        AccessPolicy? countryPolicy = null;
        if (policy.IsGeo && !local && !policy.RangesAt(state.Now).Exists(r => IPNetwork.Parse(r).Contains(visitor.Address)))
        {
            var refused = policy.Countries.Contains(visitor.Country) != (policy.Kind == AccessKind.AllowCountries);
            if (visitor.Country == "")
                Add(Verdict.Depends, $"Depends on the country, which isn't known here. {policy.Name}: {Countries(policy)}.");
            else if (refused)
                Add(Verdict.Refused, $"{CountryCodes.Name(visitor.Country)} is refused. {policy.Name}: {Countries(policy)}.");
            countryPolicy = visitor.Country == "" || refused ? policy : null;
        }

        var hostStops = path is null && verdict != Verdict.GetsIn;
        if (host.WafEnabled && visitor.Banned)
            Add(Verdict.Refused, "The address is banned.");
        if (host.WafEnabled && visitor.CrowdSecDown && state.CrowdSecOutage(host) == OutageAction.Block)
            Add(Verdict.Refused, "CrowdSec is down, and this site refuses everyone until it is back.");
        return new(host, path, verdict, reasons, countryPolicy, hostStops);
    }

    private static string Countries(AccessPolicy policy) =>
        $"{(policy.Kind == AccessKind.AllowCountries ? "only from" : "everywhere except")} {string.Join(", ", policy.Countries)}";
}
