using System.Text.Json;
using System.Text.Json.Serialization;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Hosts;

/// <summary>
/// The file written by deploy/export-npm.sh: answers of Nginx Proxy Manager's API, unchanged. Only what the import
/// needs is read. The answers can also hold custom configuration with secrets in it, which must not go any further.
/// </summary>
public sealed record NpmExport(
    List<NpmHost>? ProxyHosts, List<NpmCertificate>? Certificates, List<NpmRedirection>? RedirectionHosts, List<NpmOther>? DeadHosts, List<NpmStream>? Streams)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        Converters = { new LenientBool() },
    };

    /// <summary>Looked up here because the hosts themselves come without the certificate's challenge.</summary>
    public IEnumerable<ImportedHost> Hosts() =>
        (ProxyHosts ?? []).Select(h => ImportedHost.From(h, CertificateOf(h.CertificateId)))
            .Concat((RedirectionHosts ?? []).Where(r => r.IsComplete).Select(r => ImportedHost.From(r, CertificateOf(r.CertificateId))));

    private NpmCertificate? CertificateOf(int id) => id > 0 ? Certificates?.Find(c => c.Id == id) : null;

    /// <summary>Null when this isn't such a file.</summary>
    public static NpmExport? Read(ReadOnlySpan<byte> file)
    {
        if (file.StartsWith("\uFEFF"u8))
            file = file[3..];
        try
        {
            var export = JsonSerializer.Deserialize<NpmExport>(file, Json);
            return export?.ProxyHosts?.TrueForAll(IsComplete) == true && NoGaps(export.Certificates) && NoGaps(export.RedirectionHosts)
                && NoGaps(export.DeadHosts) && NoGaps(export.Streams) ? export : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool IsComplete(NpmHost? host) =>
        host is { DomainNames.Count: > 0, ForwardHost: not null, ForwardScheme: not null } && NoGaps(host.DomainNames) &&
        (host.Locations ?? []).TrueForAll(l => l is { Path: not null, ForwardHost: not null, ForwardScheme: not null });

    private static bool NoGaps<T>(List<T>? list) where T : class => list?.Contains(null!) != true;

    /// <summary>Older versions answer with 0 and 1.</summary>
    private sealed class LenientBool : JsonConverter<bool>
    {
        public override bool Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) => reader.TokenType switch
        {
            JsonTokenType.True => true,
            JsonTokenType.False => false,
            JsonTokenType.Number => reader.GetInt32() != 0,
            _ => throw new JsonException(),
        };

        public override void Write(Utf8JsonWriter writer, bool value, JsonSerializerOptions options) => writer.WriteBooleanValue(value);
    }
}

public sealed record NpmHost(
    List<string> DomainNames, string ForwardScheme, string ForwardHost, int ForwardPort, bool Enabled, int AccessListId, int CertificateId,
    string? AdvancedConfig, List<NpmLocation>? Locations, NpmAccessList? AccessList);

public sealed record NpmLocation(
    string Path, string ForwardScheme, string ForwardHost, int ForwardPort, string? ForwardPath, int AccessListId, string? AdvancedConfig);

public sealed record NpmAccessList(string? Name);
public sealed record NpmCertificate(int Id, string? Provider, string? NiceName, List<string>? DomainNames, NpmCertificateMeta? Meta);
public sealed record NpmCertificateMeta(bool DnsChallenge);
public sealed record NpmOther(List<string>? DomainNames);

public sealed record NpmRedirection(
    List<string>? DomainNames, string? ForwardScheme, string? ForwardDomainName, int ForwardHttpCode, bool PreservePath, bool Enabled, int CertificateId, string? AdvancedConfig)
{
    public bool IsComplete => DomainNames is { Count: > 0 } && !DomainNames.Contains(null!) && !string.IsNullOrWhiteSpace(ForwardDomainName);
}

public sealed record NpmStream(int IncomingPort);

public sealed record ImportedRoute(string PathPrefix, string BackendUrl, bool StripPrefix, bool LanOnly);

/// <summary>A host as it would be added, with what the user should know before choosing it.</summary>
public sealed record ImportedHost(HostInput Input, List<ImportedRoute> Routes, List<string> Notes, bool DnsChallenge, bool Wildcard)
{
    public static ImportedHost From(NpmHost source, NpmCertificate? certificate)
    {
        var notes = new List<string>();
        var routes = new List<ImportedRoute>();
        var backend = Backend(source.ForwardScheme, source.ForwardHost, source.ForwardPort);
        var restricted = source.AccessListId > 0;

        foreach (var location in source.Locations ?? [])
        {
            var path = location.Path.Trim();
            if (path.StartsWith("^~ ", StringComparison.Ordinal)) // an ordinary prefix with a higher priority
                path = path[3..].Trim();
            path = path.TrimEnd('/');

            // Nginx puts the forward path in place of the matched part. Gate can keep that part or remove it.
            var target = (location.ForwardPath ?? "").TrimEnd('/');
            var keeps = string.IsNullOrEmpty(location.ForwardPath) || target == path;
            var supported = (keeps || target == "") && !location.ForwardHost.Contains('/');

            if (!string.IsNullOrWhiteSpace(location.AdvancedConfig))
                notes.Add($"The path {location.Path} has custom Nginx configuration, which is not taken over.");

            if (path == "" && supported)
            {
                // Replaces the host's own backend in Nginx Proxy Manager too.
                backend = Backend(location.ForwardScheme, location.ForwardHost, location.ForwardPort);
                restricted |= location.AccessListId > 0;
            }
            else if (supported && RoutingState.IsValidPath(path))
            {
                routes.Add(new(path, Backend(location.ForwardScheme, location.ForwardHost, location.ForwardPort), !keeps, location.AccessListId > 0));
                if (location.AccessListId > 0)
                    notes.Add($"The path {path} has an access list, which Gate doesn't have. It becomes LAN only.");
            }
            else
            {
                notes.Add($"The path {location.Path} can't be taken over. Its requests go to the backend above until you add a path route" +
                    $"{(location.AccessListId > 0 ? ", and its access list no longer protects it" : "")}.");
            }
        }

        if (restricted)
            notes.Add($"Uses the access list{(source.AccessList?.Name is { } list ? $" '{list}'" : "")}. Gate has no passwords or address lists for sites, so LAN only is suggested.");
        if (!string.IsNullOrWhiteSpace(source.AdvancedConfig))
            notes.Add("Has custom Nginx configuration, which is not taken over. Check whether the site needs it.");
        if (IsHttps(backend) || routes.Exists(r => IsHttps(r.BackendUrl)))
            notes.Add("The certificate of the https backend is not checked, as in Nginx Proxy Manager.");
        foreach (var name in routes.Select(r => r.BackendUrl).Prepend(backend).Select(ContainerName).OfType<string>().Distinct())
            notes.Add($"The backend '{name}' looks like a container name. Traefik needs a Docker network in common with it.");
        return Complete(new()
        {
            BackendUrl = backend,
            SkipBackendTlsVerify = IsHttps(backend),
            AccessPolicyId = restricted ? AccessPolicy.LanOnlyId : AccessPolicy.PublicId,
        }, source.DomainNames, source.Enabled, routes, notes, certificate);
    }

    public static ImportedHost From(NpmRedirection source, NpmCertificate? certificate)
    {
        var notes = new List<string>();
        if (!string.IsNullOrWhiteSpace(source.AdvancedConfig))
            notes.Add("Has custom Nginx configuration, which is not taken over. Check whether the redirection needs it.");
        return Complete(new()
        {
            // "auto" keeps the visitor's scheme, which is always https here.
            RedirectTo = HostInput.NormalizeRedirect($"{(source.ForwardScheme == "http" ? "http" : "https")}://{source.ForwardDomainName}"),
            RedirectKeepsPath = source.PreservePath,
            RedirectPermanent = source.ForwardHttpCode is 300 or 301 or 308,
        }, source.DomainNames!, source.Enabled, [], notes, certificate);
    }

    private static ImportedHost Complete(HostInput input, List<string> domainNames, bool enabled, List<ImportedRoute> routes, List<string> notes, NpmCertificate? certificate)
    {
        if (certificate is { Provider: "other" } own)
            notes.Add($"Uses the uploaded certificate '{own.NiceName}'. To keep it, upload it under Certificates.");
        if (!enabled)
            notes.Add("Is switched off in Nginx Proxy Manager.");

        var names = HostInput.ParseHostnames(string.Join('\n', domainNames));
        var dns = certificate is { Provider: "letsencrypt", Meta.DnsChallenge: true };
        input.Hostnames = string.Join('\n', names);
        // Off, so that nothing is served and no certificate is requested before the site's DNS points here.
        input.Enabled = false;
        return new(input, routes, notes, dns, dns && names.All(name => certificate!.DomainNames?.Contains($"*.{name[(name.IndexOf('.') + 1)..]}") == true));
    }

    public ProxyHost NewHost()
    {
        var host = Input.NewHost();
        host.Routes.AddRange(Routes.Select(r => new HostRoute
        {
            HostId = host.Id, PathPrefix = r.PathPrefix, BackendUrl = r.BackendUrl, SkipBackendTlsVerify = IsHttps(r.BackendUrl),
            StripPrefix = r.StripPrefix, AccessPolicyId = r.LanOnly ? AccessPolicy.LanOnlyId : null,
        }));
        return host;
    }

    private static string Backend(string scheme, string host, int port) =>
        $"{scheme}://{(host.Contains(':') && !host.StartsWith('[') ? $"[{host}]" : host)}:{port}";

    private static bool IsHttps(string url) => url.StartsWith("https:", StringComparison.Ordinal);

    private static string? ContainerName(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.HostNameType == UriHostNameType.Dns && !uri.Host.Contains('.') && !uri.IsLoopback ? uri.Host : null;
}
