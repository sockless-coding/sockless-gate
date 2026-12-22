using System.Net;
using System.Text.RegularExpressions;

namespace Sockless.Gate.Domain;

/// <param name="Field">Name of the form field the problem belongs to, or empty.</param>
public sealed record RuleViolation(Guid? HostId, string Field, string Message);

/// <summary>What the deployment allows, as opposed to what users configure.</summary>
public sealed record RoutingLimits(IReadOnlyList<string> ReservedHostnames, IReadOnlyList<string> ReservedBackends);

/// <summary>Everything that decides the Traefik config. Rules here hold for every change and every poll.</summary>
public sealed partial class RoutingState
{
    /// <summary>Decides which temporary changes still apply.</summary>
    public DateTimeOffset Now { get; init; } = DateTimeOffset.UtcNow;
    public RoutingSettings Settings { get; init; } = new();
    public List<ProxyHost> Hosts { get; init; } = [];
    public List<AccessPolicy> Policies { get; init; } = [];
    public List<Certificate> Certificates { get; init; } = [];
    public List<CertIssuer> Issuers { get; init; } = [];
    public List<DnsAccount> DnsAccounts { get; init; } = [];
    public List<FirewallRule> FirewallRules { get; init; } = [];
    public List<SignInService> SignInServices { get; init; } = [];

    public OutageAction CrowdSecOutage(ProxyHost host) => host.CrowdSecOutage ?? Settings.CrowdSecOutage;

    public AccessPolicy? Policy(Guid id) => Policies.Find(p => p.Id == id);
    public AccessPolicy? PolicyNow(ProxyHost host) => Policy(host.PolicyAt(Now));
    public SignInService? SignInService(Guid? id) => SignInServices.Find(s => s.Id == id);
    public Certificate? Certificate(Guid? id) => Certificates.Find(c => c.Id == id);

    /// <summary>Uploaded certificates that Traefik needs: those of enabled hosts and the one for Gate's own address.</summary>
    public IEnumerable<Certificate> CertificatesInUse() =>
        Certificates.Where(c => c.Id == Settings.OwnCertificateId || Hosts.Any(h => h.Enabled && h.CertificateSource == CertificateSource.Uploaded && h.CertificateId == c.Id));

    /// <summary>
    /// Why the chosen certificate doesn't fit Gate's own address. Checked when it changes and not in Validate: the address
    /// comes from .env, and changing it there must not take every site down.
    /// </summary>
    public string? OwnCertificateProblem(string hostname) =>
        Certificate(Settings.OwnCertificateId) is { } certificate && !certificate.Covers(hostname)
            ? $"The certificate '{certificate.Name}' does not cover {hostname}, the address of Sockless Gate itself." : null;

    /// <summary>
    /// Traefik picks certificates by server name, across all hosts. An uploaded certificate that also covers this
    /// hostname can be served instead of the chosen one, and stops Traefik requesting an ACME certificate.
    /// </summary>
    public IEnumerable<Certificate> CompetingCertificates(ProxyHost host) =>
        CertificatesInUse().Where(c =>
            !(host.CertificateSource == CertificateSource.Uploaded && host.CertificateId == c.Id) && host.Hostnames.Any(c.Covers));

    public List<RuleViolation> Validate(RoutingLimits limits)
    {
        var violations = new List<RuleViolation>();

        foreach (var host in Hosts)
        {
            void Add(string field, string message) => violations.Add(new(host.Id, field, message));

            if (host.Hostnames.Count == 0)
                Add(nameof(host.Hostnames), "Enter at least one hostname.");
            foreach (var name in host.Hostnames)
            {
                if (!HostnamePattern().IsMatch(name) || name.Length > 253)
                    Add(nameof(host.Hostnames), $"'{name}' is not a valid hostname.");
                else if (limits.ReservedHostnames.Contains(name, StringComparer.OrdinalIgnoreCase))
                    Add(nameof(host.Hostnames), $"'{name}' is used by Sockless Gate itself.");
            }

            if (host.RedirectTo is { } target)
                CheckRedirect(host, target, message => Add(nameof(host.RedirectTo), message));
            else
                CheckBackend(host.BackendUrl, limits, message => Add(nameof(host.BackendUrl), message));
            CheckProtection(host, host.AccessPolicyId, message => Add(nameof(host.WafEnabled), message));
            // Checked whatever the time is, so that neither the start nor the end can break a rule.
            if (host.TemporaryPolicyId is { } temporary)
            {
                CheckProtection(host, temporary, message => Add(nameof(host.TemporaryPolicyId), message));
                if (host.TemporaryPolicyUntil is null)
                    Add(nameof(host.TemporaryPolicyUntil), "A temporary access policy needs an end.");
            }

            CheckCertificate(host, Add);
            if (host.SignInServiceId is { } signIn && SignInService(signIn) is null)
                Add(nameof(host.SignInServiceId), "The sign-in service no longer exists.");
            if (host.Maintenance && Policy(host.AccessPolicyId)?.Kind == AccessKind.LanOnly)
                Add(nameof(host.Maintenance), "A LAN-only host can't show a maintenance page, because the local network always gets through. Turn the host off instead.");

            foreach (var route in host.Routes)
            {
                if (!PathPattern().IsMatch(route.PathPrefix))
                    Add(nameof(route.PathPrefix), $"'{route.PathPrefix}' is not a valid path. Start with / and use letters, digits, '-', '_', '.', '~' and '/'.");
                CheckBackend(route.BackendUrl, limits, message => Add(nameof(route.BackendUrl), message));
                CheckProtection(host, route.AccessPolicyId ?? host.AccessPolicyId,
                    message => Add(nameof(route.AccessPolicyId), $"{route.PathPrefix}: {message}"));
            }

            foreach (var exception in host.Exceptions)
            {
                if (!RuleException.IsAllowed(exception.Rule))
                    Add("Rules", $"'{exception.Rule}' is not a rule that can be switched off. Use an OWASP number from 911000 to 948999, or a name that starts with vpatch- or generic-.");
                if (exception.PathPrefix != "" && !PathPattern().IsMatch(exception.PathPrefix))
                    Add(nameof(RuleException.PathPrefix), $"'{exception.PathPrefix}' is not a valid path. Start with / and use letters, digits, '-', '_', '.', '~' and '/'.");
            }

            if (host.Exceptions.Count > RuleException.MaxPerHost)
                Add("Rules", $"A host can have at most {RuleException.MaxPerHost} exceptions. Consider the Standard level instead.");
            if (host.Exceptions.Sum(e => e.Rule.Length + e.PathPrefix.Length) > 4000)
                Add(nameof(RuleException.PathPrefix), "The paths are too long together. Use a shorter path that covers several.");

            foreach (var path in host.Routes.GroupBy(r => r.PathPrefix).Where(g => g.Count() > 1))
                Add(nameof(HostRoute.PathPrefix), $"The path '{path.Key}' is used more than once.");
        }

        foreach (var taken in Hosts.SelectMany(h => h.Hostnames.Select(name => (Host: h, Name: name)))
                     .GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1))
            foreach (var (host, _) in taken)
                violations.Add(new(host.Id, nameof(host.Hostnames), $"'{taken.Key}' is used more than once."));

        foreach (var policy in Policies.Where(p => p.IsGeo))
        {
            if (policy.Countries.Count == 0)
                violations.Add(new(null, nameof(policy.Countries), $"Policy '{policy.Name}' needs at least one country."));
            foreach (var code in policy.Countries.Where(c => !CountryCodes.IsKnown(c)))
                violations.Add(new(null, nameof(policy.Countries), $"'{code}' is not a two-letter country code."));
            foreach (var problem in policy.AllowedRanges.Select(AddressRange.Problem).OfType<string>())
                violations.Add(new(null, nameof(policy.AllowedRanges), problem));
            foreach (var problem in policy.TemporaryRanges.Select(r => AddressRange.Problem(r.Range)).OfType<string>())
                violations.Add(new(null, nameof(policy.TemporaryRanges), problem));
            if (policy.AllowedRanges.Count + policy.TemporaryRanges.Count > AddressRange.MaxPerPolicy)
                violations.Add(new(null, nameof(policy.AllowedRanges), $"A policy can have at most {AddressRange.MaxPerPolicy} address ranges."));
        }

        foreach (var service in SignInServices)
        {
            if (!Uri.TryCreate(service.Address, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || uri.UserInfo != "" || uri.Fragment != "" || uri.Host == "")
                violations.Add(new(null, nameof(service.Address), "Enter the address as http://name:port/path or https://name/path."));
            else if (IsOurOwn(uri, limits))
                violations.Add(new(null, nameof(service.Address), $"'{uri.Host}' is part of the proxy itself."));
            foreach (var header in service.ResponseHeaders.Where(h => !Domain.SignInService.IsAllowedHeader(h)))
                violations.Add(new(null, nameof(service.ResponseHeaders), $"'{header}' can't be used. Write names like Remote-User, with letters, digits and '-'."));
            if (service.ResponseHeaders.Count > Domain.SignInService.MaxHeaders)
                violations.Add(new(null, nameof(service.ResponseHeaders), $"There can be at most {Domain.SignInService.MaxHeaders} headers."));
        }

        foreach (var issuer in Issuers)
            CheckIssuer(issuer, (field, message) => violations.Add(new(null, field, message)));

        foreach (var (field, message) in FirewallRules.SelectMany(r => r.Problems()))
            violations.Add(new(null, field, message));
        if (FirewallRules.Count > FirewallRule.MaxRules)
            violations.Add(new(null, "", $"There can be at most {FirewallRule.MaxRules} firewall rules."));

        return violations;
    }

    /// <summary>Whether every issuer can be handed to Traefik. Until then, the ones in traefik.yml stay in use.</summary>
    public bool ManagesIssuers => Issuers.TrueForAll(i => !i.InTraefikFile);

    private void CheckIssuer(CertIssuer issuer, Action<string, string> add)
    {
        if (!CertIssuer.IsValidName(issuer.Name))
            add(nameof(issuer.Name), "Use lower-case letters, digits and '-' for the name, at most 32.");
        if (Issuers.Exists(i => i != issuer && i.Name == issuer.Name))
            add(nameof(issuer.Name), $"The name '{issuer.Name}' is used more than once.");
        if (issuer.InTraefikFile)
            return;

        if (!CertIssuer.IsValidStorage(issuer.Storage))
            add(nameof(issuer.Storage), "The file name ends with .json and has only letters, digits, '-' and '_' before that.");
        else if (Issuers.Exists(i => i != issuer && string.Equals(i.Storage, issuer.Storage, StringComparison.OrdinalIgnoreCase)))
            add(nameof(issuer.Storage), $"The file '{issuer.Storage}' is used by another issuer. Each needs its own.");
        if (!System.Net.Mail.MailAddress.TryCreate(issuer.Email, out var mail) || mail.Address != issuer.Email)
            add(nameof(issuer.Email), "Enter an email address.");
        if (!Uri.TryCreate(issuer.CaServer, UriKind.Absolute, out var server) || server.Scheme != Uri.UriSchemeHttps || server.UserInfo != "")
            add(nameof(issuer.CaServer), "Enter the issuer's ACME address. It starts with https://.");
        if (issuer.Challenge == AcmeChallenge.Dns && !DnsAccounts.Exists(a => a.Provider == issuer.DnsProvider))
            add(nameof(issuer.DnsProvider), "Choose a DNS provider with a saved login.");
        if ((issuer.EabKeyId == "") != (issuer.ProtectedEabKey == ""))
            add(nameof(issuer.EabKeyId), "Account binding needs both a key ID and a key.");
    }

    public static bool IsValidPath(string path) => PathPattern().IsMatch(path);

    private void CheckProtection(ProxyHost host, Guid policyId, Action<string> add)
    {
        if (Policy(policyId) is not { } policy)
            add("The access policy no longer exists.");
        else if (!host.WafEnabled && policy.Kind != AccessKind.LanOnly)
            add("The WAF can only be turned off when access is limited to the local network.");
    }

    private void CheckCertificate(ProxyHost host, Action<string, string> add)
    {
        const string field = "Certificate";
        if (host.CertificateSource == CertificateSource.Acme)
        {
            var resolver = Issuers.Find(r => r.Name == host.AcmeResolver);
            if (resolver is null)
                add(field, "Choose a certificate.");
            else if (host.AcmeWildcard && !resolver.CanIssueWildcards)
                add(field, $"{resolver.Label} cannot issue wildcard certificates.");
            else if (host.AcmeWildcard && host.Hostnames.Any(h => h.Count(c => c == '.') < 2))
                add(field, "A wildcard certificate needs hostnames below a domain, such as app.example.com.");
            return;
        }

        if (Certificate(host.CertificateId) is not { } certificate)
            add(field, "Choose a certificate.");
        else
            foreach (var name in host.Hostnames.Where(h => !certificate.Covers(h)))
                add(field, $"The certificate '{certificate.Name}' does not cover {name}.");
    }

    private static void CheckRedirect(ProxyHost host, string target, Action<string> add)
    {
        if (host.BackendUrl != "")
            add("Enter either a backend or an address to redirect to, not both.");
        if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || uri.Host == "" || uri.UserInfo != "" ||
            uri.Fragment != "" || target.Length > 2000 || target.Any(c => c is <= ' ' or >= (char)127))
            add("Enter the address as https://new.example.com, with a path if you want one.");
        else if (host.RedirectKeepsPath && uri.Query != "")
            add("An address with a question mark can't keep the path that visitors ask for.");
        else if (host.Hostnames.Contains(uri.IdnHost, StringComparer.OrdinalIgnoreCase))
            add($"This leads back to {uri.IdnHost} itself, so visitors would go in circles.");
    }

    private static void CheckBackend(string url, RoutingLimits limits, Action<string> add)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") ||
            uri.UserInfo != "" || uri.PathAndQuery != "/" || uri.Fragment != "" || uri.Host == "")
        {
            add("Enter the backend as http://address:port or https://address:port, without a path.");
            return;
        }

        // Publishing Gate, Traefik or CrowdSec through a generated route would expose the control plane.
        if (IsOurOwn(uri, limits))
            add($"'{uri.Host}' is part of the proxy itself and cannot be a backend.");
    }

    private static bool IsOurOwn(Uri uri, RoutingLimits limits) =>
        limits.ReservedBackends.Contains(uri.Host, StringComparer.OrdinalIgnoreCase) || uri.IsLoopback ||
        (IPAddress.TryParse(uri.Host.Trim('[', ']'), out var ip) && (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)));

    [GeneratedRegex(@"^(?=.*[a-z])([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z")]
    private static partial Regex HostnamePattern();

    [GeneratedRegex(@"^/[A-Za-z0-9._~/-]*[A-Za-z0-9._~-]\z")]
    private static partial Regex PathPattern();
}
