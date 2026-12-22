using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;

namespace Sockless.Gate.Features.TemporaryChanges;

/// <summary>
/// Clears temporary changes that are over and writes that down in the audit log. They stopped having an effect by
/// themselves, so nothing depends on this running.
/// </summary>
public sealed class EndTemporaryChanges(IServiceScopeFactory scopes, DatabaseStartup database, ILogger<EndTemporaryChanges> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await database.Ready.WaitAsync(ct);
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        while (await timer.WaitForNextTickAsync(ct))
        {
            try
            {
                await ClearAsync(ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogWarning(e, "Clearing temporary changes failed; trying again in a minute");
            }
        }
    }

    public async Task ClearAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
        var routing = scope.ServiceProvider.GetRequiredService<RoutingChange>();

        // Only to see what is over. The change itself looks again, under a lock.
        var now = DateTimeOffset.UtcNow;
        var hosts = await db.Hosts.AsNoTracking().Where(h => h.TemporaryPolicyUntil <= now || h.MaintenanceUntil <= now).Select(h => h.Id).ToListAsync(ct);
        var policies = (await db.AccessPolicies.AsNoTracking().ToListAsync(ct)).Where(p => p.RemoveEnded(now)).Select(p => p.Id).ToList();

        foreach (var id in hosts)
            Report(await routing.ApplyAsync(state =>
            {
                if (state.Hosts.Find(h => h.Id == id) is not { } host)
                    return null;
                var before = host.Snapshot();
                return host.RemoveEnded(state.Now) ? new("host.temporary-ended", host.Name, before, host.Snapshot()) : null;
            }, ct));
        foreach (var id in policies)
            Report(await routing.ApplyAsync(state =>
            {
                if (state.Policies.Find(p => p.Id == id) is not { } policy)
                    return null;
                var before = policy.Snapshot();
                return policy.RemoveEnded(state.Now) ? new("policy.temporary-ended", policy.Name, before, policy.Snapshot()) : null;
            }, ct));

        void Report(IReadOnlyList<Domain.RuleViolation> violations)
        {
            if (violations.Count > 0)
                logger.LogWarning("A temporary change that is over could not be cleared: {Problems}", string.Join(" ", violations.Select(v => v.Message)));
        }
    }
}
