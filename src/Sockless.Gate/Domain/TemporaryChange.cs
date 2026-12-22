namespace Sockless.Gate.Domain;

/// <summary>
/// A change with an end is stored next to the normal setting, which stays as it is. Which of the two applies is decided
/// each time Traefik asks, so nothing has to be put back, and later edits are never undone by it.
/// </summary>
public static class TemporaryChange
{
    public static readonly (int Hours, string Label)[] Durations =
        [(1, "1 hour"), (2, "2 hours"), (4, "4 hours"), (8, "8 hours"), (24, "1 day"), (24 * 3, "3 days"), (24 * 7, "1 week"), (24 * 30, "30 days")];

    public static bool IsDuration(int hours) => Array.Exists(Durations, d => d.Hours == hours);

    public static string Show(DateTimeOffset until) => $"{until.UtcDateTime:yyyy-MM-dd HH:mm} UTC";
}

/// <summary>An address or range that a geo policy lets in for a while.</summary>
public sealed record TemporaryRange(string Range, DateTimeOffset Until);
