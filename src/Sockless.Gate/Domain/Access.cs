using System.Security.Claims;

namespace Sockless.Gate.Domain;

public enum Role { Viewer, Operator, Admin }

/// <summary>What a user may do. Endpoints ask for a capability, never for a role.</summary>
public static class Capabilities
{
    public const string View = "view";
    public const string ViewClientIps = "view-client-ips";
    public const string ViewVisitedPages = "view-visited-pages";
    public const string ManageBans = "manage-bans";
    public const string ManageHosts = "manage-hosts";
    public const string ManagePolicies = "manage-policies";
    public const string ManageFirewallRules = "manage-firewall-rules";
    public const string ManageCertificates = "manage-certificates";
    public const string ManageSettings = "manage-settings";
    public const string ManageServices = "manage-services";
    public const string ManageAlerts = "manage-alerts";
    public const string ManageUsers = "manage-users";
    public const string ReadAudit = "read-audit";

    public static readonly IReadOnlyDictionary<string, Role[]> Grants = new Dictionary<string, Role[]>
    {
        [View] = [Role.Viewer, Role.Operator, Role.Admin],
        [ViewClientIps] = [Role.Operator, Role.Admin],
        [ViewVisitedPages] = [Role.Operator, Role.Admin],
        [ManageBans] = [Role.Operator, Role.Admin],
        [ManageHosts] = [Role.Operator, Role.Admin],
        [ManagePolicies] = [Role.Admin],
        [ManageFirewallRules] = [Role.Admin],
        [ManageCertificates] = [Role.Admin],
        [ManageSettings] = [Role.Admin],
        [ManageServices] = [Role.Admin],
        [ManageAlerts] = [Role.Admin],
        [ManageUsers] = [Role.Admin],
        [ReadAudit] = [Role.Admin],
    };

    public static bool Can(this ClaimsPrincipal user, string capability) =>
        Grants[capability].Any(role => user.IsInRole(role.ToString()));
}
