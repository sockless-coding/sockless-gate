namespace Sockless.Gate.Features.Statistics;

/// <summary>
/// The browser and operating system behind a page view. Always names from these fixed lists and never the header itself,
/// because visitors can send anything, and the whole text can help to recognise someone.
/// </summary>
public sealed record Browser(string Name, string System)
{
    public const string Other = "Other";

    /// <summary>In this order, because most browsers also name the ones they want to be treated as.</summary>
    private static readonly (string Mark, string Name)[] Names =
    [
        ("compatible;", Other), // crawlers, some of which run Chrome
        ("Edg/", "Edge"), ("EdgA/", "Edge"), ("EdgiOS/", "Edge"),
        ("OPR/", "Opera"), ("OPT/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"),
        ("Chrome/", "Chrome"), ("CriOS/", "Chrome"),
    ];

    /// <summary>In this order, because iPhones also say "Mac OS X", and Android also says "Linux".</summary>
    private static readonly (string Mark, string Name)[] Systems =
    [
        ("iPhone", "iOS"), ("iPad", "iOS"), ("iPod", "iOS"),
        ("Android", "Android"),
        ("Windows NT", "Windows"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ];

    /// <summary>Returns null when there is no header, which is also so when Traefik doesn't log it.</summary>
    public static Browser? From(string userAgent) =>
        userAgent == "" ? null : new(Find(Names, userAgent) ?? (IsSafari(userAgent) ? "Safari" : Other), Find(Systems, userAgent) ?? Other);

    /// <summary>Nearly every browser says "Safari". Only Apple's own adds "Version", and only on Apple's systems.</summary>
    private static bool IsSafari(string userAgent) => Has(userAgent, "Safari/") && Has(userAgent, "Version/") && Has(userAgent, "Mac OS X");

    private static string? Find((string Mark, string Name)[] list, string userAgent) => list.FirstOrDefault(entry => Has(userAgent, entry.Mark)).Name;

    private static bool Has(string userAgent, string mark) => userAgent.Contains(mark, StringComparison.Ordinal);
}
