using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Issuers;

/// <summary>The login at a DNS provider. Secrets are write-only: the page never shows a saved one.</summary>
[Authorize(Capabilities.ManageServices)]
public sealed class EditDnsLoginModel(GateDbContext db, RoutingChange routing, SecretVault vault) : PageModel
{
    private const int MaxLength = 2000;

    [BindProperty(SupportsGet = true)] public string Provider { get; set; } = "";
    [BindProperty] public Dictionary<string, string?> Values { get; set; } = [];

    public DnsProvider Definition { get; private set; } = null!;
    public bool Exists { get; private set; }
    public bool InUse { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await LoadAsync(ct) is not { } saved)
            return NotFound();
        Values = Definition.Fields.ToDictionary(f => f.Variable, f => f.Secret ? "" : saved.GetValueOrDefault(f.Variable));
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (await LoadAsync(ct) is not { } saved)
            return NotFound();

        var fields = new Dictionary<string, string>();
        foreach (var field in Definition.Fields)
        {
            var value = Values.GetValueOrDefault(field.Variable)?.Trim() ?? "";
            if (value == "" && field.Secret)
                value = saved.GetValueOrDefault(field.Variable, "");
            if (value == "")
                ModelState.AddModelError($"Values[{field.Variable}]", "This is required.");
            else if (value.Length > MaxLength || value.Any(char.IsControl))
                ModelState.AddModelError($"Values[{field.Variable}]", "This must be one line.");
            fields[field.Variable] = value;
        }

        if (!ModelState.IsValid)
            return Page();

        return Finish($"The login for {Definition.Name} was saved.", await routing.ApplyAsync(state =>
        {
            var account = state.DnsAccounts.Find(a => a.Provider == Provider);
            var isNew = account is null;
            if (account is null)
                state.DnsAccounts.Add(account = new() { Provider = Provider });
            account.ProtectedFields = vault.ProtectFields(fields);
            account.UpdatedAt = DateTimeOffset.UtcNow;
            return new(isNew ? "dns-login.created" : "dns-login.updated", Definition.Name, null, null); // never what was typed
        }, ct));
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        ModelState.Clear();
        if (await LoadAsync(ct) is null)
            return NotFound();
        return Finish($"The login for {Definition.Name} was deleted.", await routing.ApplyAsync(state =>
        {
            if (state.DnsAccounts.Find(a => a.Provider == Provider) is not { } account)
                return null;
            if (state.Issuers.Find(i => i.DnsProvider == Provider) is { } issuer)
                throw new ChangeRejectedException($"This login is still used by the issuer '{issuer.Label}'.");
            state.DnsAccounts.Remove(account);
            return new("dns-login.deleted", Definition.Name, null, null);
        }, ct));
    }

    private IActionResult Finish(string notice, IReadOnlyList<RuleViolation> violations)
    {
        if (violations.Count > 0)
        {
            this.AddViolations(violations, new object());
            return Page();
        }

        this.Notify(InUse ? $"{notice} Traefik restarts to read it." : notice);
        return Redirect("/issuers");
    }

    private async Task<Dictionary<string, string>?> LoadAsync(CancellationToken ct)
    {
        if (DnsProviders.Find(Provider) is not { } definition)
            return null;
        Definition = definition;
        InUse = await db.Issuers.AnyAsync(i => i.DnsProvider == Provider, ct);
        var account = await db.DnsAccounts.AsNoTracking().FirstOrDefaultAsync(a => a.Provider == Provider, ct);
        Exists = account is not null;
        return vault.RevealFields(account?.ProtectedFields ?? "");
    }
}
