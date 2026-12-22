using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Audit;

/// <summary>
/// A host, access policy, sign-in service or firewall rule as it was before a change, read from the audit log. Settings
/// that didn't exist then get their default. Certificates and issuers are left out, because the log never has their keys.
/// </summary>
public static class EarlierVersion
{
    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };

    /// <summary>Null when there is nothing before this change, or it can't be restored.</summary>
    public static object? Of(AuditEntry entry)
    {
        // Entries from before snapshots had an Id don't say which row they are about.
        if (entry.Before is null || JsonNode.Parse(entry.Before) is not JsonObject before || !before.ContainsKey("Id"))
            return null;
        try
        {
            return entry.Action.Split('.')[0] switch
            {
                "host" => WithHostId(before.Deserialize<ProxyHost>(Json)!),
                "policy" => before.Deserialize<AccessPolicy>(Json),
                "sign-in-service" => before.Deserialize<SignInService>(Json),
                "firewall-rule" => before.Deserialize<FirewallRule>(Json),
                _ => null,
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static ProxyHost WithHostId(ProxyHost host)
    {
        host.Routes.ForEach(r => r.HostId = host.Id);
        host.Exceptions.ForEach(e => e.HostId = host.Id);
        return host;
    }

    /// <summary>What was temporary then and is over by now doesn't come back.</summary>
    public static void RemoveEnded(object version, DateTimeOffset now)
    {
        if (version is ProxyHost host)
            host.RemoveEnded(now);
        else if (version is AccessPolicy policy)
            policy.RemoveEnded(now);
    }

    public static string NameOf(object version) => version switch
    {
        ProxyHost host => host.Name,
        AccessPolicy policy => policy.Name,
        SignInService service => service.Name,
        FirewallRule rule => rule.Name,
        _ => throw new ArgumentOutOfRangeException(nameof(version)),
    };

    public static object Snapshot(object version) => version switch
    {
        ProxyHost host => host.Snapshot(),
        AccessPolicy policy => policy.Snapshot(),
        SignInService service => service.Snapshot(),
        FirewallRule rule => rule.Snapshot(),
        _ => throw new ArgumentOutOfRangeException(nameof(version)),
    };

    /// <summary>The same thing as it is now, or null when it was deleted.</summary>
    public static object? Current(object version, RoutingState state) => version switch
    {
        ProxyHost host => state.Hosts.Find(h => h.Id == host.Id),
        AccessPolicy policy => state.Policies.Find(p => p.Id == policy.Id),
        SignInService service => state.SignInServices.Find(s => s.Id == service.Id),
        FirewallRule rule => state.FirewallRules.Find(r => r.Id == rule.Id),
        _ => throw new ArgumentOutOfRangeException(nameof(version)),
    };

    /// <summary>What a restore changes, setting by setting. Ids are replaced by names where they have one.</summary>
    public static List<(string Setting, string Now, string Restored)> Differences(object? current, object version, RoutingState state)
    {
        var now = current is null ? [] : JsonSerializer.SerializeToNode(Snapshot(current))!.AsObject();
        return [.. JsonSerializer.SerializeToNode(Snapshot(version))!.AsObject()
            .Where(p => p.Key != "Id" && (current is null || !JsonNode.DeepEquals(p.Value, now[p.Key])))
            .Select(p => (p.Key, current is null ? "" : Show(p.Key, now[p.Key], state), Show(p.Key, p.Value, state)))];
    }

    private static string Show(string setting, JsonNode? value, RoutingState state)
    {
        if (value is null)
            return "–";
        if (value is JsonArray list)
            return list.Count == 0 ? "None" : string.Join("\n", list.Select(item => Show(setting, item, state)));
        if (value is JsonObject item2)
            return string.Join(", ", item2.Where(p => p.Key != "Id" && p.Value is not null && p.Value.ToString() is not ("" or "false")).Select(p => $"{p.Key}: {Show(p.Key, p.Value, state)}"));
        var text = value.ToString();
        if (!Guid.TryParse(text, out var id))
            return text switch { "" => "–", "true" => "Yes", "false" => "No", _ => text };
        return setting switch
        {
            "AccessPolicyId" or "TemporaryPolicyId" => state.Policy(id)?.Name,
            "CertificateId" => state.Certificate(id)?.Name,
            "SignInServiceId" => state.SignInService(id)?.Name,
            "HostIds" => state.Hosts.Find(h => h.Id == id)?.Name,
            _ => text,
        } ?? "No longer exists";
    }
}
