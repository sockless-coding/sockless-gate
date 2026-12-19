using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Hosts;

/// <summary>
/// Adds hosts from a file exported from Nginx Proxy Manager, in two steps: read the file, then choose. The list goes
/// through the browser in between, encrypted, so nothing is stored until it is imported.
/// </summary>
[Authorize(Capabilities.ManageHosts), RequestSizeLimit(MaxUpload)]
public sealed class ImportHostsModel(GateDbContext db, RoutingChange routing, IOptions<GateOptions> options, IDataProtectionProvider protection)
    : HostChoicesPage(db, options.Value)
{
    private const int MaxUpload = 2 * 1024 * 1024;
    private readonly GateDbContext _db = db;
    private readonly GateOptions _options = options.Value;
    private readonly ITimeLimitedDataProtector _protector = protection.CreateProtector("hosts.import").ToTimeLimitedDataProtector();

    public sealed class Choice
    {
        public bool Import { get; set; }
        public Guid AccessPolicyId { get; set; }
        public string? Certificate { get; set; }
    }

    private sealed record Reading(List<ImportedHost> Hosts, List<string> LeftOut);

    [BindProperty] public IFormFile? Export { get; set; }
    [BindProperty] public string? Payload { get; set; }
    [BindProperty] public List<Choice> Rows { get; set; } = [];

    public List<ImportedHost> Found { get; private set; } = [];

    /// <summary>What Nginx Proxy Manager serves that Gate has no equivalent for.</summary>
    public List<string> LeftOut { get; private set; } = [];

    /// <summary>Why a host can't be imported, per row. Empty when it can.</summary>
    public List<List<string>> Problems { get; } = [];

    public void OnGet() { }

    public async Task<IActionResult> OnPostReadAsync(CancellationToken ct)
    {
        if (Export is null)
        {
            ModelState.AddModelError(nameof(Export), "Choose the exported file.");
            return Page();
        }

        using var buffer = new MemoryStream();
        await Export.CopyToAsync(buffer, ct);
        if (NpmExport.Read(buffer.ToArray()) is not { } export)
        {
            ModelState.AddModelError(nameof(Export), "This is not a file made by export-npm.sh.");
            return Page();
        }

        Found = [.. export.Hosts()];
        if (Found.Count == 0)
        {
            ModelState.AddModelError(nameof(Export), "The file has no proxy hosts. Make it again as an administrator of Nginx Proxy Manager, because other users may only see their own.");
            return Page();
        }

        LeftOut =
        [
            .. (export.RedirectionHosts ?? []).Select(r => $"Redirection: {string.Join(", ", r.DomainNames ?? [])}"),
            .. (export.DeadHosts ?? []).Select(d => $"404 host: {string.Join(", ", d.DomainNames ?? [])}"),
            .. (export.Streams ?? []).Select(s => $"Stream: port {s.IncomingPort}"),
        ];
        Payload = _protector.Protect(JsonSerializer.Serialize(new Reading(Found, LeftOut)), TimeSpan.FromHours(2));

        await LoadAsync(ct);
        var certificates = (await _db.LoadRoutingAsync(ct)).Certificates;
        Rows = [.. Found.Select((host, i) => new Choice
        {
            Import = Problems[i].Count == 0,
            AccessPolicyId = host.Input.AccessPolicyId,
            Certificate = Suggest(host, certificates),
        })];
        return Page();
    }

    public async Task<IActionResult> OnPostImportAsync(CancellationToken ct)
    {
        try
        {
            (Found, LeftOut) = JsonSerializer.Deserialize<Reading>(_protector.Unprotect(Payload ?? ""))!;
        }
        catch (CryptographicException)
        {
            Payload = null;
            ModelState.AddModelError("", "The list is no longer valid. Choose the file again.");
            return Page();
        }

        if (Rows.Count != Found.Count)
            return BadRequest();

        List<(int Row, ProxyHost Host)> chosen = [];
        for (var i = 0; i < Rows.Count; i++)
        {
            if (!Rows[i].Import)
                continue;
            Found[i].Input.AccessPolicyId = Rows[i].AccessPolicyId;
            Found[i].Input.Certificate = Rows[i].Certificate ?? "";
            chosen.Add((i, Found[i].NewHost()));
        }

        if (chosen.Count == 0)
            ModelState.AddModelError("", "Choose at least one host.");

        if (ModelState.IsValid)
        {
            // All or nothing, so that a corrected list can be sent again.
            var violations = await routing.ApplyAsync(state =>
            {
                state.Hosts.AddRange(chosen.Select(c => c.Host));
                return new("hosts.imported", $"{chosen.Count} from Nginx Proxy Manager", null, chosen.Select(c => c.Host.Snapshot()).ToArray());
            }, ct);

            if (violations.Count == 0)
            {
                this.Notify($"{(chosen.Count == 1 ? "1 host was" : $"{chosen.Count} hosts were")} imported and switched off. Open each one to check it and start serving it.");
                return Redirect("/hosts");
            }

            AddErrors(chosen, violations);
        }

        await LoadAsync(ct);
        return Page();
    }

    private void AddErrors(List<(int Row, ProxyHost Host)> chosen, IReadOnlyList<RuleViolation> violations)
    {
        var shown = new HashSet<string>();
        foreach (var (row, host) in chosen)
        {
            foreach (var violation in violations.Where(v => v.HostId == host.Id))
            {
                ModelState.AddModelError($"Rows[{row}].{(violation.Field == nameof(Choice.Certificate) ? nameof(Choice.Certificate) : nameof(Choice.Import))}", violation.Message);
                shown.Add(violation.Message);
            }
        }

        foreach (var message in violations.Select(v => v.Message).Distinct().Where(m => !shown.Contains(m)))
            ModelState.AddModelError("", message);
    }

    private async Task LoadAsync(CancellationToken ct)
    {
        await LoadChoicesAsync(ct);

        // Each host is tried against the real rules on its own. The certificate is left out: it is chosen on this page.
        var state = await _db.LoadRoutingAsync(ct);
        foreach (var found in Found)
        {
            var host = found.NewHost();
            state.Hosts.Add(host);
            Problems.Add([.. state.Validate(_options.Limits)
                .Where(v => v.HostId == host.Id && v.Field != nameof(Choice.Certificate))
                .Select(v => v.Message).Distinct()]);
            state.Hosts.Remove(host);
        }
    }

    private string Suggest(ImportedHost host, List<Certificate> certificates)
    {
        var names = HostInput.ParseHostnames(host.Input.Hostnames);
        if (certificates.Find(c => c.NotAfter > DateTimeOffset.UtcNow && names.All(c.Covers)) is { } uploaded)
            return $"uploaded:{uploaded.Id}";

        // The same kind of challenge as today, because that is known to work for the domain. A LAN-only site can't be
        // reached for the HTTP challenge.
        var dns = host.DnsChallenge || host.Input.AccessPolicyId == AccessPolicy.LanOnlyId;
        var resolver = _options.CertResolvers.Find(r => r.Wildcard == dns) ?? _options.CertResolvers.FirstOrDefault();
        return resolver is null ? "" : $"{(host.Wildcard && resolver.Wildcard ? "acme-wildcard" : "acme")}:{resolver.Name}";
    }
}
