using System.Data;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;

namespace Sockless.Gate.Features.TraefikConfig;

/// <summary>
/// Polled by Traefik. The answer is always the complete config; anything else is an error status, on which Traefik
/// keeps the config it has.
/// </summary>
public static class GetConfig
{
    public const string Path = "/traefik/config";
    public const string KeyHeader = "X-Gate-Key";

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Exempt from sign-in because Traefik can't sign in. Protected by the shared key instead.</summary>
    public static void Map(IEndpointRouteBuilder app) => app.MapGet(Path, HandleAsync).AllowAnonymous();

    private static async Task<IResult> HandleAsync(
        HttpRequest request, GateDbContext db, DatabaseStartup startup, IOptions<GateOptions> options, ProblemBoard board, ILogger<TraefikDocument> logger, CancellationToken ct)
    {
        // Traefik asks for http://gate:8080. Whoever uses the hostname of the admin page comes through its public route.
        if (options.Value.ReservedHostnames.Contains(request.Host.Host, StringComparer.OrdinalIgnoreCase))
            return Results.NotFound();
        if (!KeyMatches(request.Headers[KeyHeader].ToString(), options.Value.TraefikConfigKey))
            return Results.StatusCode(StatusCodes.Status401Unauthorized);
        if (!startup.IsReady)
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

        try
        {
            // One snapshot for all queries, so a change saved half-way through can't produce a mixed config.
            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
            db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
            var state = await db.LoadRoutingAsync(ct);

            if (!await db.IsInitialisedAsync(state, ct))
            {
                logger.LogDebug("No hosts have been added yet, so no config is served");
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }

            var problems = state.Validate(options.Value.Limits).Select(v => v.Message).ToList();
            if (problems.Count == 0)
            {
                var document = TraefikConfigGenerator.Generate(state);
                problems = TraefikConfigGenerator.Check(document);
                if (problems.Count == 0)
                {
                    board[ProblemBoard.Config] = null;
                    return Results.Text(JsonSerializer.Serialize(document, Json), "application/json");
                }
            }

            logger.LogError("Config is invalid and was not served: {Problems}", string.Join(" ", problems));
            board[ProblemBoard.Config] = string.Join(" ", problems);
            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            logger.LogError(e, "Config could not be loaded");
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }

    private static bool KeyMatches(string given, string expected) => CryptographicOperations.FixedTimeEquals(
        SHA256.HashData(Encoding.UTF8.GetBytes(given)), SHA256.HashData(Encoding.UTF8.GetBytes(expected)));
}
