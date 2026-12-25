namespace Sockless.Gate.Domain;

/// <summary>What happened to a request. Stored as a number, so values must not be renumbered.</summary>
public enum Outcome
{
    Served = 0,
    BackendError = 1,
    GeoBlocked = 2,
    Firewall = 3,

    /// <summary>Refused because of a CrowdSec ban, or because CrowdSec was down and the host blocks then.</summary>
    Banned = 4,
    OutsideLan = 5,
    RateLimited = 6,

    /// <summary>Got the maintenance page. Neither an error nor a block: someone chose this.</summary>
    Maintenance = 7,
}

public static class Outcomes
{
    public static readonly Outcome[] Blocked = [Outcome.GeoBlocked, Outcome.Firewall, Outcome.Banned, Outcome.OutsideLan, Outcome.RateLimited];

    public static string Label(this Outcome outcome) => outcome switch
    {
        Outcome.Served => "Served",
        Outcome.BackendError => "Backend error",
        Outcome.GeoBlocked => "Country",
        Outcome.Firewall => "Firewall",
        Outcome.Banned => "Banned address",
        Outcome.RateLimited => "Too many requests",
        Outcome.Maintenance => "Maintenance",
        _ => "Outside the LAN",
    };
}

public enum BucketSize { Minute = 0, Hour = 1, Day = 2 }

/// <summary>Request totals for one period, host, outcome and country. Contains no personal data.</summary>
public sealed class TrafficBucket
{
    /// <summary>Upper limits in milliseconds of the first seven response time columns. The eighth has no limit.</summary>
    public static readonly int[] TimeLimits = [50, 100, 250, 500, 1000, 2500, 10000];

    public BucketSize Size { get; init; }
    public DateTimeOffset Start { get; init; }
    public Guid HostId { get; init; }
    public Outcome Outcome { get; init; }
    public string Country { get; init; } = "";
    public long Requests { get; init; }
    public long Bytes { get; init; }
    public long Time1 { get; init; }
    public long Time2 { get; init; }
    public long Time3 { get; init; }
    public long Time4 { get; init; }
    public long Time5 { get; init; }
    public long Time6 { get; init; }
    public long Time7 { get; init; }
    public long Time8 { get; init; }
}

/// <summary>What a count of page views is about. Stored as a number, so values must not be renumbered.</summary>
public enum VisitKind
{
    /// <summary>The path of the page, without anything that looks like a secret.</summary>
    Page = 0,

    /// <summary>The site a visitor came from. Empty when the browser didn't say.</summary>
    Referrer = 1,
    Browser = 2,

    /// <summary>The operating system.</summary>
    System = 3,
}

/// <summary>Page views for one period, host, and page, referring site, browser or system.</summary>
public sealed class VisitBucket
{
    public BucketSize Size { get; init; }
    public DateTimeOffset Start { get; init; }
    public Guid HostId { get; init; }
    public VisitKind Kind { get; init; }
    public string Name { get; init; } = "";
    public long Views { get; init; }
}

/// <summary>One refused request. The client address is personal data, so these are kept briefly.</summary>
public sealed class BlockedRequest
{
    public long Id { get; init; }
    public DateTimeOffset At { get; init; }
    public Guid HostId { get; init; }
    public Outcome Outcome { get; init; }
    public string ClientIp { get; init; } = "";
    public string Country { get; init; } = "";
    public string Method { get; init; } = "";
    public string Path { get; init; } = "";

    /// <summary>What the firewall objected to. Added shortly after the request, when CrowdSec has it.</summary>
    public string? Rule { get; set; }
}

/// <summary>
/// How many requests a rule of the Strict level would have refused on one path and day, while the host was only trying
/// it. A request can meet several rules, so there is also a row without a rule that counts each request once.
/// </summary>
public sealed class TrialMatch
{
    /// <summary>Stands for all paths beyond the first ones of a day, because attackers make them up.</summary>
    public const string OtherPaths = "";

    /// <summary>Marks the row that counts requests.</summary>
    public const string AnyRule = "";

    public DateTimeOffset Day { get; init; }
    public Guid HostId { get; init; }

    /// <summary>Without anything that looks like a secret.</summary>
    public string Path { get; init; } = "";

    /// <summary>An OWASP rule number.</summary>
    public string Rule { get; init; } = "";
    public string Description { get; set; } = "";
    public long Requests { get; set; }
}

/// <summary>The last CrowdSec alert that was counted in TrialMatch. There is at most one row.</summary>
public sealed class TrialPosition
{
    public const int OnlyId = 1;

    public int Id { get; init; } = OnlyId;
    public long AlertId { get; set; }
    public DateTimeOffset At { get; set; }
}

/// <summary>How far the access log has been read. There is at most one row.</summary>
public sealed class LogPosition
{
    public const int OnlyId = 1;

    public int Id { get; init; } = OnlyId;

    /// <summary>Hash of the file's first line, which identifies the file after it has been renamed.</summary>
    public string File { get; set; } = "";
    public long Offset { get; set; }
}
