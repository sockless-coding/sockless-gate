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

    /// <summary>Standard, and CrowdSec reports what Strict would refuse.</summary>
    StandardTryStrict,

    /// <summary>Standard, and CrowdSec reports what Strict for Nextcloud would refuse.</summary>
    StandardTryStrictNextcloud,
}

public static class FirewallLevels
{
    public static string Label(this FirewallLevel level) => level switch
    {
        FirewallLevel.Standard => "Standard",
        FirewallLevel.Strict => "Strict",
        FirewallLevel.StrictNextcloud => "Strict for Nextcloud",
        FirewallLevel.StandardTryStrict => "Standard, trying Strict",
        _ => "Standard, trying Strict for Nextcloud",
    };

    /// <summary>The level that is being tried, or null when this one tries nothing.</summary>
    public static FirewallLevel? Tries(this FirewallLevel level) => level switch
    {
        FirewallLevel.StandardTryStrict => FirewallLevel.Strict,
        FirewallLevel.StandardTryStrictNextcloud => FirewallLevel.StrictNextcloud,
        _ => null,
    };
}
