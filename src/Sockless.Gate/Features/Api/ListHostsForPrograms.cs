using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Api;

/// <param name="Kind">Public, AllowCountries, BlockCountries or LanOnly.</param>
public sealed record ApiAccess(string Name, string Kind, string Summary);

/// <param name="Access">Null when the policy of the host applies.</param>
/// <param name="SkipsSignIn">Open without the sign-in service of the host.</param>
public sealed record ApiRoute(string Path, string Backend, ApiAccess? Access, bool SkipsSignIn);

/// <summary>What other programs get to see of a host. Adding a field is fine, changing one breaks them.</summary>
/// <param name="Backend">Null when visitors are sent to <paramref name="RedirectsTo"/> instead.</param>
/// <param name="RedirectsTo">Without the part after a question mark, which may hold a secret.</param>
/// <param name="Firewall">The level in words, or null when requests aren't inspected.</param>
/// <param name="SignIn">The service where visitors sign in first, or null.</param>
public sealed record ApiHost(Guid Id, string Name, string[] Hostnames, bool Enabled, bool Maintenance, string? Backend, string? RedirectsTo,
    ApiAccess Access, string? SignIn, string? Firewall, ApiRoute[] Routes);

public sealed record ApiHosts(ApiHost[] Hosts);

/// <summary>Every host and where it leads. Exempt from sign-in: the token of the program is checked here. It only reads.</summary>
public static class ListHostsForPrograms
{
    public const string Path = "/api/v1/hosts";
    private static readonly TimeSpan UseIsNoted = TimeSpan.FromMinutes(5);

    public static void Map(IEndpointRouteBuilder app) => app.MapGet(Path, HandleAsync).AllowAnonymous();

    private static async Task<IResult> HandleAsync(HttpContext context, GateDbContext db, DatabaseStartup startup, CancellationToken ct)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!startup.IsReady)
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        if (context.Request.Headers.Authorization.ToString() is not ['B', 'e', 'a', 'r', 'e', 'r', ' ', .. { Length: > 0 and <= 200 } secret])
            return Results.Unauthorized();
        var hash = ApiToken.HashOf(secret);
        if (await db.ApiTokens.AsNoTracking().FirstOrDefaultAsync(t => t.Hash == hash, ct) is not { } token)
            return Results.Unauthorized();
        var now = DateTimeOffset.UtcNow;
        if (token.LastUsedAt is null || now - token.LastUsedAt > UseIsNoted)
            await db.ApiTokens.Where(t => t.Id == token.Id).ExecuteUpdateAsync(t => t.SetProperty(x => x.LastUsedAt, now), ct);

        db.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
        await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, ct);
        var state = await db.LoadRoutingAsync(ct);
        // An empty list would say that nothing is exposed any more. A new or lost database doesn't know that.
        if (!await db.IsInitialisedAsync(state, ct))
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        return Results.Ok(new ApiHosts([.. state.Hosts.Select(h => Describe(state, h))]));
    }

    private static ApiHost Describe(RoutingState state, ProxyHost host) => new(host.Id, host.Name, [.. host.Hostnames], host.Enabled, host.InMaintenance(state.Now),
        host.RedirectTo is null ? host.BackendUrl : null, host.RedirectTo?.Split('?')[0], Access(state.PolicyNow(host)!), state.SignInService(host.SignInServiceId)?.Name,
        host.WafEnabled ? host.FirewallLevel.Label() : null,
        [.. host.Routes.Select(r => new ApiRoute(r.PathPrefix, r.BackendUrl, r.AccessPolicyId is { } id ? Access(state.Policy(id)!) : null, r.SkipSignIn))]);

    private static ApiAccess Access(AccessPolicy policy) => new(policy.Name, policy.Kind.ToString(), policy.Summary);
}
