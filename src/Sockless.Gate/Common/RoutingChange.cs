using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Common;

public sealed record AuditNote(string Action, string Target, object? Before, object? After);

/// <summary>Thrown inside a change to refuse it with a message for the user.</summary>
public sealed class ChangeRejectedException(string message, string formField = "") : Exception(message)
{
    public string Field => formField;
}

/// <summary>
/// The only way to change hosts, policies, certificates, issuers, firewall rules or sign-in services. The change is applied to the full routing state and saved,
/// with its audit entry, only if every rule still holds. A bad change therefore never reaches the config endpoint.
/// </summary>
public sealed class RoutingChange(GateDbContext db, IOptions<GateOptions> options, IHttpContextAccessor http)
{
    /// <summary>Returns the violations, or an empty list when saved. A null note means "nothing to change".</summary>
    public async Task<IReadOnlyList<RuleViolation>> ApplyAsync(Func<RoutingState, AuditNote?> change, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.LockAsync(GateLock.Routing, ct);

        db.ChangeTracker.Clear();
        var state = await db.LoadRoutingAsync(ct);
        (ProxyHost[] hosts, AccessPolicy[] policies, Certificate[] certificates) = ([.. state.Hosts], [.. state.Policies], [.. state.Certificates]);
        (CertIssuer[] issuers, DnsAccount[] accounts, FirewallRule[] rules) = ([.. state.Issuers], [.. state.DnsAccounts], [.. state.FirewallRules]);

        SignInService[] signIns = [.. state.SignInServices];

        AuditNote? note;
        try
        {
            note = change(state);
        }
        catch (ChangeRejectedException e)
        {
            db.ChangeTracker.Clear();
            return [new(null, e.Field, e.Message)];
        }

        if (note is null)
            return [];

        if (state.Validate(options.Value.Limits) is { Count: > 0 } violations)
        {
            db.ChangeTracker.Clear();
            return violations;
        }

        Track(hosts, state.Hosts);
        Track(policies, state.Policies);
        Track(certificates, state.Certificates);
        Track(issuers, state.Issuers);
        Track(accounts, state.DnsAccounts);
        Track(rules, state.FirewallRules);
        Track(signIns, state.SignInServices);
        db.Audit.Add(AuditEntry.For(http.HttpContext?.User.Identity?.Name ?? "system", note.Action, note.Target, note.Before, note.After));

        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return [];
    }

    private void Track<T>(T[] before, List<T> after) where T : class
    {
        db.AddRange(after.Except(before));
        db.RemoveRange(before.Except(after));
    }
}
