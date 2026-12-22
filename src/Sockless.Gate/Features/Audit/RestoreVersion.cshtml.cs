using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Audit;

/// <summary>Puts something back as it was before a change in the audit log, also when it was deleted. All rules still apply.</summary>
[Authorize(Capabilities.ReadAudit), Authorize(Capabilities.ManageHosts), Authorize(Capabilities.ManagePolicies), Authorize(Capabilities.ManageFirewallRules)]
public sealed class RestoreVersionModel(GateDbContext db, RoutingChange routing) : PageModel
{
    [BindProperty(SupportsGet = true)] public long Id { get; set; }

    public AuditEntry Entry { get; private set; } = null!;
    public object Version { get; private set; } = null!;
    public bool WasDeleted { get; private set; }
    public List<(string Setting, string Now, string Restored)> Differences { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct) => await LoadAsync(ct) ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        var name = EarlierVersion.NameOf(Version);
        var violations = await routing.ApplyAsync(state =>
        {
            var current = EarlierVersion.Current(Version, state);
            var before = current is null ? null : EarlierVersion.Snapshot(current);
            switch (Version)
            {
                case ProxyHost host:
                    Put(state.Hosts, (ProxyHost?)current, host);
                    if (current is ProxyHost live)
                    {
                        PutAll(live.Routes, host.Routes, r => r.Id);
                        PutAll(live.Exceptions, host.Exceptions, e => e.Id);
                    }

                    break;
                case AccessPolicy policy:
                    if (policy.BuiltIn)
                        throw new ChangeRejectedException("Built-in policies can't be changed.");
                    RefuseTwice(state.Policies.Exists(p => p.Id != policy.Id && Same(p.Name, name)));
                    Put(state.Policies, (AccessPolicy?)current, policy);
                    break;
                case SignInService service:
                    RefuseTwice(state.SignInServices.Exists(s => s.Id != service.Id && Same(s.Name, name)));
                    Put(state.SignInServices, (SignInService?)current, service);
                    break;
                case FirewallRule rule:
                    // Without any of its hosts, an old rule would not come back for all of them, but do nothing.
                    Put(state.FirewallRules, (FirewallRule?)current, rule);
                    break;
            }

            return new($"{Entry.Action.Split('.')[0]}.restored", name, before, EarlierVersion.Snapshot(Version));
        }, ct);

        if (violations.Count > 0)
        {
            foreach (var message in violations.Select(v => v.Message).Distinct())
                ModelState.AddModelError("", message);
            await LoadAsync(ct);
            return Page();
        }

        this.Notify($"{name} is back to how it was before this change.");
        return Redirect("/audit");

        void RefuseTwice(bool taken)
        {
            if (taken)
                throw new ChangeRejectedException($"Something else is called '{name}' now. Rename that first.");
        }
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>EF Core copies every stored property, so a new setting can't be forgotten here.</summary>
    private void Put<T>(List<T> all, T? current, T version) where T : class
    {
        if (current is null)
            all.Add(version);
        else
            db.Entry(current).CurrentValues.SetValues(version);
    }

    private void PutAll<T>(List<T> all, List<T> versions, Func<T, Guid> id) where T : class
    {
        all.RemoveAll(item => !versions.Exists(v => id(v) == id(item)));
        foreach (var version in versions)
            Put(all, all.Find(item => id(item) == id(version)), version);
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        if (await db.Audit.AsNoTracking().FirstOrDefaultAsync(a => a.Id == Id, ct) is not { } entry || EarlierVersion.Of(entry) is not { } version)
            return false;
        (Entry, Version) = (entry, version);
        EarlierVersion.RemoveEnded(version, DateTimeOffset.UtcNow);

        // Only to show. The change itself reads everything again, under a lock.
        var state = await db.LoadRoutingAsync(ct);
        var current = EarlierVersion.Current(version, state);
        WasDeleted = current is null;
        Differences = EarlierVersion.Differences(current, version, state);
        db.ChangeTracker.Clear();
        return true;
    }
}
