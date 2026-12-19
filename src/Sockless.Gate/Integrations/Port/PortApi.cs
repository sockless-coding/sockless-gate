using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;

namespace Sockless.Gate.Integrations.Port;

public sealed record PortService(string Name, string? Image, int Running, int Containers, bool? UpdateAvailable);

/// <param name="Status">running, succeeded, failed or canceled.</param>
public sealed record PortJob(string Operation, string Status, string? Message, DateTimeOffset Started, DateTimeOffset? Finished);

public sealed record PortStack(string Name, string Endpoint, string State, string? Problem, bool CanOperate, List<PortService>? Services, PortJob? LastJob);

/// <summary>An answer from Sockless Port, or why there is none.</summary>
public sealed record PortAnswer<T>(T? Value, string Problem = "") where T : class;

/// <summary>
/// Asks Sockless Port about the containers of this installation, and to update or restart them. Port has Docker access,
/// so Gate doesn't need it. The token works for one stack and these two actions only.
/// </summary>
public sealed class PortApi(HttpClient http, GateDbContext db, SecretVault vault, ILogger<PortApi> logger)
{
    public const string Update = "update", Restart = "restart";

    /// <summary>Null without a connection.</summary>
    public async Task<PortAnswer<PortStack>?> GetStackAsync(CancellationToken ct) =>
        await db.PortConnections.AsNoTracking().SingleOrDefaultAsync(ct) is { } connection
            ? await SendAsync<PortStack>(HttpMethod.Get, connection.Url, vault.Reveal(connection.ProtectedToken), "", ct) : null;

    public async Task<PortAnswer<PortJob>?> StartAsync(string operation, CancellationToken ct) =>
        await db.PortConnections.AsNoTracking().SingleOrDefaultAsync(ct) is { } connection
            ? await SendAsync<PortJob>(HttpMethod.Post, connection.Url, vault.Reveal(connection.ProtectedToken), $"/{operation}", ct) : null;

    /// <summary>For trying an address and token before they are saved.</summary>
    public Task<PortAnswer<PortStack>> TryAsync(string url, string token, CancellationToken ct) => SendAsync<PortStack>(HttpMethod.Get, url, token, "", ct);

    private async Task<PortAnswer<T>> SendAsync<T>(HttpMethod method, string url, string token, string path, CancellationToken ct) where T : class
    {
        try
        {
            using var request = new HttpRequestMessage(method, $"{url}/api/stack{path}") { Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) } };
            using var response = await http.SendAsync(request, ct);
            if (response.IsSuccessStatusCode && response.Content.Headers.ContentType?.MediaType == "application/json")
                return await response.Content.ReadFromJsonAsync<T>(ct) is { } value ? new(value) : new(null, "Sockless Port gave an empty answer.");
            return new(null, response.StatusCode switch
            {
                HttpStatusCode.Unauthorized => "Sockless Port doesn't accept the token. Make a new one there.",
                HttpStatusCode.Forbidden => "The token may only read. Make one in Sockless Port that may update and restart.",
                HttpStatusCode.Conflict => (await response.Content.ReadFromJsonAsync<Refusal>(ct))?.Message ?? "Sockless Port refused.",
                HttpStatusCode.TooManyRequests => "Sockless Port was asked too often. Wait a minute.",
                _ => "There is no Sockless Port with this API at that address. It needs a version that has the API tab on a stack's page.",
            });
        }
        catch (Exception e) when (e is HttpRequestException or JsonException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            logger.LogWarning("Sockless Port could not be reached: {Message}", e.Message);
            return new(null, "Sockless Port can't be reached. Check the address, and that compose.port.yaml is in use, which lets Gate reach your network.");
        }
    }

    private sealed record Refusal(string Message);
}
