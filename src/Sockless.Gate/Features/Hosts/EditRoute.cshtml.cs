using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Hosts;

/// <summary>Adds, changes or removes one path route of a host.</summary>
[Authorize(Capabilities.ManageHosts)]
public sealed class EditRouteModel(GateDbContext db, RoutingChange routing) : PageModel
{
    public sealed class RouteInput
    {
        [Required(ErrorMessage = "Enter a path, such as /api.")]
        public string PathPrefix { get; set; } = "";

        [Required(ErrorMessage = "Enter the address of the backend.")]
        public string BackendUrl { get; set; } = "";
        public bool SkipBackendTlsVerify { get; set; }
        public bool StripPrefix { get; set; }
        public bool SkipSignIn { get; set; }
        public Guid? AccessPolicyId { get; set; }
        [EnumDataType(typeof(RateLimit))]
        public RateLimit? RateLimit { get; set; }
    }

    [BindProperty(SupportsGet = true)] public Guid HostId { get; set; }
    [BindProperty(SupportsGet = true)] public Guid? RouteId { get; set; }
    [BindProperty] public RouteInput Input { get; set; } = new();

    public ProxyHost Host { get; private set; } = null!;
    public List<AccessPolicy> Policies { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        if (Host.Routes.Find(r => r.Id == RouteId) is { } route)
            Input = new()
            {
                PathPrefix = route.PathPrefix, BackendUrl = route.BackendUrl, SkipBackendTlsVerify = route.SkipBackendTlsVerify,
                StripPrefix = route.StripPrefix, SkipSignIn = route.SkipSignIn, AccessPolicyId = route.AccessPolicyId, RateLimit = route.RateLimit,
            };
        else
            Input.BackendUrl = Host.BackendUrl;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();
        if (!ModelState.IsValid)
            return Page();

        return await SaveAsync("Route saved. Traefik picks it up within a few seconds.", host =>
        {
            var route = host.Routes.Find(r => r.Id == RouteId);
            if (route is null)
            {
                if (RouteId is not null)
                    throw new ChangeRejectedException("This route was removed in the meantime.");
                host.Routes.Add(route = new() { HostId = host.Id, PathPrefix = "", BackendUrl = "" });
            }

            route.PathPrefix = "/" + Input.PathPrefix.Trim().Trim('/');
            route.BackendUrl = HostInput.NormalizeBackend(Input.BackendUrl);
            route.SkipBackendTlsVerify = Input.SkipBackendTlsVerify;
            route.StripPrefix = Input.StripPrefix;
            route.SkipSignIn = Input.SkipSignIn;
            route.AccessPolicyId = Input.AccessPolicyId;
            route.RateLimit = Input.RateLimit;
        }, ct);
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        ModelState.Clear();
        if (!await LoadAsync(ct))
            return NotFound();
        return await SaveAsync("Route deleted.", host => host.Routes.RemoveAll(r => r.Id == RouteId), ct);
    }

    private async Task<IActionResult> SaveAsync(string notice, Action<ProxyHost> change, CancellationToken ct)
    {
        var violations = await routing.ApplyAsync(state =>
        {
            if (state.Hosts.Find(h => h.Id == HostId) is not { } host)
                return null;
            var before = host.Snapshot();
            change(host);
            return new("host.updated", host.Name, before, host.Snapshot());
        }, ct);

        if (violations.Count > 0)
        {
            this.AddViolations(violations, Input, HostId);
            return Page();
        }

        this.Notify(notice);
        return Redirect($"/hosts/{HostId}");
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        Policies = await db.AccessPolicies.AsNoTracking().OrderBy(p => p.Name).ToListAsync(ct);
        if (await db.Hosts.AsNoTracking().Include(h => h.Routes).FirstOrDefaultAsync(h => h.Id == HostId, ct) is not { } host)
            return false;
        Host = host;
        return RouteId is null || host.Routes.Exists(r => r.Id == RouteId);
    }
}
