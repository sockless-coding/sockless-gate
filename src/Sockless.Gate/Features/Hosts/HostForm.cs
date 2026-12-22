using System.ComponentModel.DataAnnotations;
using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Hosts;

/// <summary>The add and edit forms share this. Field names match RuleViolation.Field, so errors land on the right input.</summary>
public sealed class HostInput : IValidatableObject
{
    [StringLength(80)]
    public string? Name { get; set; }

    [Required(ErrorMessage = "Enter at least one hostname.")]
    public string Hostnames { get; set; } = "";

    public string? BackendUrl { get; set; }
    public bool SkipBackendTlsVerify { get; set; }
    public string? RedirectTo { get; set; }
    public bool RedirectKeepsPath { get; set; } = true;
    public bool RedirectPermanent { get; set; }
    public bool Enabled { get; set; } = true;
    public bool Maintenance { get; set; }
    public Guid AccessPolicyId { get; set; } = AccessPolicy.PublicId;
    public Guid? SignInServiceId { get; set; }
    public bool WafEnabled { get; set; } = true;
    [EnumDataType(typeof(FirewallLevel))]
    public FirewallLevel FirewallLevel { get; set; }
    [EnumDataType(typeof(OutageAction))]
    public OutageAction? CrowdSecOutage { get; set; }
    [EnumDataType(typeof(RateLimit))]
    public RateLimit RateLimit { get; set; }
    public bool SecureHeaders { get; set; } = true;
    public bool Compress { get; set; }

    /// <summary>"acme:{resolver}", "acme-wildcard:{resolver}" or "uploaded:{id}".</summary>
    [Required(ErrorMessage = "Choose a certificate.")]
    public string Certificate { get; set; } = "";

    public static HostInput From(ProxyHost host) => new()
    {
        Name = host.Name,
        Hostnames = string.Join("\n", host.Hostnames),
        BackendUrl = host.BackendUrl,
        SkipBackendTlsVerify = host.SkipBackendTlsVerify,
        RedirectTo = host.RedirectTo,
        RedirectKeepsPath = host.RedirectKeepsPath,
        RedirectPermanent = host.RedirectPermanent,
        Enabled = host.Enabled,
        Maintenance = host.Maintenance,
        AccessPolicyId = host.AccessPolicyId,
        SignInServiceId = host.SignInServiceId,
        WafEnabled = host.WafEnabled,
        FirewallLevel = host.FirewallLevel,
        CrowdSecOutage = host.CrowdSecOutage,
        RateLimit = host.RateLimit,
        SecureHeaders = host.SecureHeaders,
        Compress = host.Compress,
        Certificate = host.CertificateSource == CertificateSource.Uploaded ? $"uploaded:{host.CertificateId}"
            : $"{(host.AcmeWildcard ? "acme-wildcard" : "acme")}:{host.AcmeResolver}",
    };

    public IEnumerable<ValidationResult> Validate(ValidationContext context)
    {
        if (string.IsNullOrWhiteSpace(BackendUrl) && string.IsNullOrWhiteSpace(RedirectTo))
            yield return new("Enter the address of the backend, or one to redirect to.", [nameof(BackendUrl)]);
    }

    public ProxyHost NewHost()
    {
        var host = new ProxyHost { Name = "", Hostnames = [], BackendUrl = "" };
        ApplyTo(host);
        return host;
    }

    public void ApplyTo(ProxyHost host)
    {
        host.Hostnames = ParseHostnames(Hostnames);
        host.Name = string.IsNullOrWhiteSpace(Name) ? host.Hostnames.FirstOrDefault()?.Split('.')[0] ?? "" : Name.Trim();
        host.RedirectTo = string.IsNullOrWhiteSpace(RedirectTo) ? null : NormalizeRedirect(RedirectTo);
        host.RedirectKeepsPath = RedirectKeepsPath;
        host.RedirectPermanent = RedirectPermanent;
        host.BackendUrl = string.IsNullOrWhiteSpace(BackendUrl) ? "" : NormalizeBackend(BackendUrl);
        host.SkipBackendTlsVerify = SkipBackendTlsVerify;
        host.Enabled = Enabled;
        if (!Maintenance || !host.Maintenance)
            host.MaintenanceUntil = null;
        host.Maintenance = Maintenance;
        host.AccessPolicyId = AccessPolicyId;
        host.SignInServiceId = SignInServiceId;
        host.WafEnabled = WafEnabled;
        host.FirewallLevel = FirewallLevel;
        host.CrowdSecOutage = CrowdSecOutage;
        host.RateLimit = RateLimit;
        host.SecureHeaders = SecureHeaders;
        host.Compress = Compress;

        var (kind, value) = Certificate.Split(':', 2) is [var k, var v] ? (k, v) : ("", "");
        host.CertificateSource = kind == "uploaded" ? CertificateSource.Uploaded : CertificateSource.Acme;
        host.CertificateId = kind == "uploaded" && Guid.TryParse(value, out var id) ? id : null;
        host.AcmeResolver = kind is "acme" or "acme-wildcard" ? value : null;
        host.AcmeWildcard = kind == "acme-wildcard";
    }

    /// <summary>Accepts what people paste: several names, capitals, full URLs and international names.</summary>
    public static List<string> ParseHostnames(string text) =>
        [.. text.Split([',', ' ', ';', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries).Select(entry =>
        {
            var name = Uri.TryCreate(entry, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" ? new Uri(entry).Host : entry;
            name = name.TrimEnd('.');
            try { return new IdnMapping().GetAscii(name).ToLowerInvariant(); }
            catch (ArgumentException) { return name.ToLowerInvariant(); } // reported by the hostname rule
        }).Distinct()];

    /// <summary>Without a scheme, https is meant. International names become what browsers send.</summary>
    public static string NormalizeRedirect(string text)
    {
        text = text.Trim();
        if (!text.Contains("://", StringComparison.Ordinal))
            text = $"https://{text}";
        // Anything unusual is kept as it is, so that validation can refuse it.
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || uri.UserInfo != "" || uri.Fragment != "")
            return text;
        var host = uri.HostNameType == UriHostNameType.Dns ? uri.IdnHost : uri.Host;
        return $"{uri.Scheme}://{host}{(uri.IsDefaultPort ? "" : $":{uri.Port}")}{(uri.PathAndQuery == "/" ? "" : uri.PathAndQuery)}";
    }

    public static string NormalizeBackend(string text)
    {
        text = text.Trim().TrimEnd('/');
        return text.Contains("://", StringComparison.Ordinal) ? text : $"http://{text}";
    }
}

/// <summary>What a host can be set to, for pages that let the user choose.</summary>
public abstract class HostChoicesPage(GateDbContext db) : PageModel
{
    public List<AccessPolicy> Policies { get; private set; } = [];
    public List<SelectListItem> SignInServices { get; private set; } = [];
    public OutageAction DefaultOutage { get; private set; }
    public List<SelectListItem> CertificateChoices { get; } = [];

    protected async Task LoadChoicesAsync(CancellationToken ct)
    {
        Policies = await db.AccessPolicies.AsNoTracking().OrderBy(p => p.Name).ToListAsync(ct);

        SignInServices = await db.SignInServices.OrderBy(s => s.Name).Select(s => new SelectListItem(s.Name, s.Id.ToString())).ToListAsync(ct);

        DefaultOutage = await db.Settings.Select(s => s.CrowdSecOutage).SingleAsync(ct);

        var acme = new SelectListGroup { Name = "Automatic (ACME)" };
        foreach (var resolver in await db.Issuers.AsNoTracking().OrderBy(i => i.Label).ThenBy(i => i.Name).ToListAsync(ct))
        {
            CertificateChoices.Add(new(resolver.Label, $"acme:{resolver.Name}") { Group = acme });
            if (resolver.CanIssueWildcards)
                CertificateChoices.Add(new($"{resolver.Label}, wildcard", $"acme-wildcard:{resolver.Name}") { Group = acme });
        }

        var uploaded = new SelectListGroup { Name = "Uploaded" };
        foreach (var c in await db.Certificates.AsNoTracking().OrderBy(c => c.Name).Select(c => new { c.Id, c.Name, c.DnsNames, c.NotAfter }).ToListAsync(ct))
            CertificateChoices.Add(new($"{c.Name} ({string.Join(", ", c.DnsNames.Take(3))}; expires {c.NotAfter:yyyy-MM-dd})", $"uploaded:{c.Id}") { Group = uploaded });
    }
}

public abstract class HostFormPage(GateDbContext db) : HostChoicesPage(db)
{
    [BindProperty] public HostInput Input { get; set; } = new();
}
