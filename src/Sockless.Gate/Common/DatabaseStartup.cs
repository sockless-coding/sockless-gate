using Microsoft.EntityFrameworkCore;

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
                _ready.SetResult();
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogWarning("Database is not ready, retrying in 3 seconds: {Message}", e.Message);
                await Task.Delay(TimeSpan.FromSeconds(3), ct);
            }
        }
    }
}
