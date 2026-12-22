using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Hosts;

/// <summary>
/// Switches firewall rules off for one host when they refuse normal use. Usually opened from a blocked request, which
/// fills in the form.
/// </summary>
[Authorize(Capabilities.ManageFirewallRules)]
public sealed class EditExceptionsModel(GateDbContext db, RoutingChange routing) : PageModel
{
    public sealed class ExceptionInput
    {
        [Required(ErrorMessage = "Enter at least one rule."), StringLength(2000)]
        public string Rules { get; set; } = "";

        [StringLength(300)]
        public string? PathPrefix { get; set; }
    }

    [BindProperty(SupportsGet = true)] public Guid HostId { get; set; }

    /// <summary>The blocked request this is about, if any.</summary>
    [BindProperty(SupportsGet = true, Name = "request")] public long? BlockedId { get; set; }

    /// <summary>Or a path where Strict, which the host is only trying, would refuse requests.</summary>
    [BindProperty(SupportsGet = true, Name = "trial")] public string? TrialPath { get; set; }
    [BindProperty] public ExceptionInput Input { get; set; } = new();

    public ProxyHost Host { get; private set; } = null!;
    public BlockedRequest? Blocked { get; private set; }
    public List<(string Rule, string Description)> BlockedBy { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        Input.Rules = string.Join(", ", BlockedBy.Select(b => b.Rule.Split('/')[^1]));
        Input.PathPrefix = Blocked?.Path.TrimEnd('/') ?? PathFrom(TrialPath);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();
        if (!ModelState.IsValid)
            return Page();

        var rules = RuleException.Parse(Input.Rules);
        var path = (Input.PathPrefix ?? "").Trim().Trim('/');
        path = path == "" ? "" : $"/{path}";
        var descriptions = BlockedBy.ToDictionary(b => b.Rule, b => b.Description);

        return await SaveAsync("Saved. The firewall follows within a few seconds.", host =>
        {
            foreach (var rule in rules.Where(rule => !host.Exceptions.Exists(e => e.Rule == rule && (e.PathPrefix == path || e.PathPrefix == ""))))
                host.Exceptions.Add(new() { HostId = host.Id, Rule = rule, PathPrefix = path, Description = descriptions.GetValueOrDefault(rule, "") });
        }, ct);
    }

    public async Task<IActionResult> OnPostRemoveAsync(Guid exceptionId, CancellationToken ct)
    {
        ModelState.Clear();
        if (!await LoadAsync(ct))
            return NotFound();
        return await SaveAsync("The rule is active again within a few seconds.", host => host.Exceptions.RemoveAll(e => e.Id == exceptionId), ct);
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
        return Redirect($"/hosts/{HostId}/exceptions");
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        if (await db.Hosts.AsNoTracking().Include(h => h.Exceptions).FirstOrDefaultAsync(h => h.Id == HostId, ct) is not { } host)
            return false;
        Host = host;
        if (BlockedId is { } id)
            Blocked = await db.BlockedRequests.AsNoTracking().FirstOrDefaultAsync(b => b.Id == id && b.HostId == HostId, ct);
        BlockedBy = RuleException.FromText(Blocked?.Rule);
        if (Blocked is null && TrialPath is { } path)
        {
            var tried = await db.TrialMatches.AsNoTracking().Where(t => t.HostId == HostId && t.Path == path && t.Rule != TrialMatch.AnyRule)
                .OrderByDescending(t => t.Day).ToListAsync(ct);
            BlockedBy = [.. tried.DistinctBy(t => t.Rule).Where(t => !host.Exceptions.Exists(e => e.Covers(t.Rule, path))).OrderBy(t => t.Rule).Select(t => (t.Rule, t.Description))];
        }

        return true;
    }

    /// <summary>Stops before a part that was replaced because it looked like a key: an exception needs the real path.</summary>
    private static string? PathFrom(string? path) =>
        path is null ? null : string.Join('/', path.Split('/').TakeWhile(part => part != "…")).TrimEnd('/');
}
