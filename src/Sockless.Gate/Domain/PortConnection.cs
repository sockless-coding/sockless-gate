namespace Sockless.Gate.Domain;

/// <summary>Where Sockless Port runs, for updating and restarting containers. There is at most one row.</summary>
public sealed class PortConnection
{
    public const int OnlyId = 1;

    public int Id { get; init; } = OnlyId;

    /// <summary>Without a slash at the end.</summary>
    public required string Url { get; set; }

    /// <summary>Encrypted with Data Protection.</summary>
    public string ProtectedToken { get; set; } = "";
}
