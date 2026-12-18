namespace Sockless.Gate.Domain;

/// <summary>Which rules inspect a site's requests. Each level has its own listener in CrowdSec.</summary>
public enum FirewallLevel
{
    /// <summary>Known exploits and a few generic rules. False alarms are rare.</summary>
    Standard,

    /// <summary>Adds the OWASP Core Rule Set. Stops generic attacks, but can refuse normal use of some apps.</summary>
    Strict,

    /// <summary>Strict, with the OWASP project's exceptions for Nextcloud.</summary>
    StrictNextcloud,
}

public static class FirewallLevels
{
    public static string Label(this FirewallLevel level) => level switch
    {
        FirewallLevel.Standard => "Standard",
        FirewallLevel.Strict => "Strict",
        _ => "Strict for Nextcloud",
    };
}
