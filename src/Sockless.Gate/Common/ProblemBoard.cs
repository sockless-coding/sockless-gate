using System.Collections.Concurrent;

namespace Sockless.Gate.Common;

/// <summary>Where a slice says that something is wrong with it, so that alerts can pass it on without knowing the slice.</summary>
public sealed class ProblemBoard
{
    public const string Config = "config", Statistics = "statistics";

    private readonly ConcurrentDictionary<string, string> _problems = [];

    /// <summary>Null means that all is well.</summary>
    public string? this[string subject]
    {
        get => _problems.GetValueOrDefault(subject);
        set
        {
            if (value is null)
                _problems.TryRemove(subject, out _);
            else
                _problems[subject] = value;
        }
    }
}
