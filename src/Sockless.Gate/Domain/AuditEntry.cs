using System.Text.Json;

namespace Sockless.Gate.Domain;

public static class AuditActions
{
    public const string HostDeleted = "host.deleted";
}

public sealed class AuditEntry
{
    public long Id { get; private set; }
    public DateTimeOffset At { get; private set; } = DateTimeOffset.UtcNow;
    public string Actor { get; private set; } = "";
    public string Action { get; private set; } = "";
    public string Target { get; private set; } = "";
    public string? Before { get; private set; }
    public string? After { get; private set; }

    /// <summary>Snapshots must never contain key material or passwords.</summary>
    public static AuditEntry For(string actor, string action, string target, object? before, object? after) => new()
    {
        Actor = actor,
        Action = action,
        Target = target,
        Before = before is null ? null : JsonSerializer.Serialize(before),
        After = after is null ? null : JsonSerializer.Serialize(after),
    };
}
