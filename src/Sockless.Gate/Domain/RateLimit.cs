namespace Sockless.Gate.Domain;

/// <summary>How many requests one visitor may make. An IPv6 visitor is a /64, because one connection usually has that many addresses.</summary>
public enum RateLimit
{
    Off,

    /// <summary>Far above normal use of most apps. Slows down scrapers and simple floods.</summary>
    Normal,

    /// <summary>For apps with small pages, or a backend that can't take much.</summary>
    Low,

    /// <summary>For the path of a sign-in page only. A whole app doesn't work with so few.</summary>
    SignIn,
}

public static class RateLimits
{
    public static string Label(this RateLimit limit) => limit switch
    {
        RateLimit.Off => "None",
        RateLimit.Normal => "Normal: 50 requests per second, 200 at once",
        RateLimit.Low => "Low: 10 requests per second, 50 at once",
        _ => "Sign-in page: 10 requests per minute, 10 at once",
    };

    /// <summary>So many requests per so many seconds on average, and how many may come at once.</summary>
    public static (int Average, int Seconds, int Burst) Numbers(this RateLimit limit) => limit switch
    {
        RateLimit.Normal => (50, 1, 200),
        RateLimit.Low => (10, 1, 50),
        RateLimit.SignIn => (10, 60, 10),
        _ => throw new ArgumentOutOfRangeException(nameof(limit)),
    };
}
