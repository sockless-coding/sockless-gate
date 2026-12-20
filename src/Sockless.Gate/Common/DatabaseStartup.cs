using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Common;

/// <summary>Migrates the database, retrying while it starts. Until then the config endpoint answers with an error.</summary>
public sealed class DatabaseStartup(IServiceScopeFactory scopes, ILogger<DatabaseStartup> logger) : BackgroundService
{
    private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public bool IsReady => _ready.Task.IsCompletedSuccessfully;
    public Task Ready => _ready.Task;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!IsReady)
        {
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<GateDbContext>().Database.MigrateAsync(ct);
                // Before the first config is served: hosts refer to these.
                await TakeOverIssuersAsync(scope.ServiceProvider, ct);
                _ready.SetResult();
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogWarning("Database is not ready, retrying in 3 seconds: {Message}", e.Message);
                await Task.Delay(TimeSpan.FromSeconds(3), ct);
            }
        }
    }

    private static async Task TakeOverIssuersAsync(IServiceProvider services, CancellationToken ct)
    {
        var existing = services.GetRequiredService<IOptions<GateOptions>>().Value.CertResolvers;
        await services.GetRequiredService<RoutingChange>().ApplyAsync(state =>
        {
            if (state.Settings.IssuersTakenOver)
                return null;
            state.Settings.IssuersTakenOver = true;
            state.Issuers.AddRange(existing.Select(r => new CertIssuer
            {
                Name = r.Name, Label = r.Label == "" ? r.Name : r.Label, Challenge = r.Wildcard ? AcmeChallenge.Dns : AcmeChallenge.Http, InTraefikFile = true,
            }));
            // gate.yml used to name this one for Gate's own address.
            if (state.Issuers.Exists(i => i.Name == "le"))
                state.Settings.UseOwnIssuer("le");
            return new("issuers.taken-over", "From Gate__CertResolvers", null, state.Issuers.Select(i => i.Snapshot()).ToArray());
        }, ct);
    }
}
