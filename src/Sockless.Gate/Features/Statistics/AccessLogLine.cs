using System.Globalization;
using System.Net;
using System.Text.Json;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Statistics;

/// <summary>The host behind a router, and which access policy applies there.</summary>
public sealed record RouterInfo(Guid HostId, AccessKind Access);

/// <summary>
/// One line of Traefik's JSON access log, reduced to what statistics need. Everything in it can come from a visitor,
/// so headers are only believed where our own middleware must have set them.
/// </summary>
public sealed record AccessLogLine(
    DateTimeOffset At, Guid HostId, Outcome Outcome, string Country, long Bytes, double? Milliseconds, string ClientIp, string Method, string Path)
{
    /// <summary>The status the bouncer gives banned visitors (remediationStatusCode in middlewares.yml).</summary>
    public const int BannedStatus = 429;

    private const int MaxPath = 300;

    /// <summary>Returns null for lines that aren't about one of our hosts, or can't be read.</summary>
    public static AccessLogLine? Parse(ReadOnlyMemory<byte> json, IReadOnlyDictionary<string, RouterInfo> routers)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var line = document.RootElement;
            if (line.ValueKind != JsonValueKind.Object || !Text(line, "RouterName").EndsWith("@http", StringComparison.Ordinal) ||
                !routers.TryGetValue(Text(line, "RouterName")[..^5], out var router) ||
                !DateTimeOffset.TryParse(Text(line, "StartUTC"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at))
                return null;

            var status = Number(line, "DownstreamStatus");
            return new(at.ToUniversalTime(), router.HostId, OutcomeOf(line, router, status), CountryOf(line, router),
                Math.Max(0, Number(line, "DownstreamContentSize")),
                // A WebSocket's duration is how long it stayed open, not a response time.
                status == 101 ? null : Number(line, "Duration") / 1_000_000.0,
                ClientIpOf(line), Clean(Text(line, "RequestMethod"), 16), PathOf(line));
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException)
        {
            return null;
        }
    }

    private static Outcome OutcomeOf(JsonElement line, RouterInfo router, long status)
    {
        // Without an origin status the request never reached the backend, so a middleware must have answered it.
        // This keeps visitors and backends from faking a block by sending these headers themselves.
        if (Number(line, "OriginStatus") == 0)
        {
            if (router.Access is AccessKind.AllowCountries or AccessKind.BlockCountries &&
                status == 403 && Text(line, "downstream_X-Gate-Remediation") == "" &&
                Text(line, "request_X-Geoblock-Decision").StartsWith("block:", StringComparison.Ordinal))
                return Outcome.GeoBlocked;
            if (Text(line, "downstream_X-Gate-Remediation") != "")
                return status == BannedStatus ? Outcome.Banned : Outcome.Firewall;
            if (router.Access == AccessKind.LanOnly && status == 403)
                return Outcome.OutsideLan;
        }

        return status >= 500 ? Outcome.BackendError : Outcome.Served;
    }

    /// <summary>LAN-only hosts have no country lookup, so there the header could only come from the visitor.</summary>
    private static string CountryOf(JsonElement line, RouterInfo router)
    {
        var country = router.Access == AccessKind.LanOnly ? "" : Text(line, "request_X-Ipcountry");
        return country == "PRIVATE" ? "LAN" : CountryCodes.IsKnown(country) ? country : "";
    }

    private static string ClientIpOf(JsonElement line)
    {
        // Behind a trusted proxy this is a list, and the last entry is the one that proxy saw.
        var client = Text(line, "ClientHost").Split(',')[^1].Trim();
        return IPAddress.TryParse(client, out var ip) ? (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString() : "";
    }

    /// <summary>The query string is dropped, because it can contain tokens.</summary>
    private static string PathOf(JsonElement line)
    {
        var path = Text(line, "RequestPath");
        var end = path.AsSpan().IndexOfAny('?', '#');
        return CleanPath(end < 0 ? path : path[..end]);
    }

    internal static string CleanPath(string path) => Clean(path, MaxPath);

    /// <summary>PostgreSQL refuses some characters, and one bad line must not stop the rest.</summary>
    internal static string Clean(string text, int length) =>
        string.Concat((text.Length > length ? text[..length] : text).Select(c => char.IsControl(c) || char.IsSurrogate(c) ? '\uFFFD' : c));

    private static string Text(JsonElement line, string name) =>
        line.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString()! : "";

    private static long Number(JsonElement line, string name) =>
        line.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number) ? number : 0;
}
