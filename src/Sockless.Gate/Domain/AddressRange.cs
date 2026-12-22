using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Sockless.Gate.Domain;

/// <summary>
/// Public addresses that a geo policy lets in whatever their country. Always stored as a range in its shortest form,
/// such as 203.0.113.0/24, because the geo plugin refuses its whole configuration over one entry it can't read.
/// </summary>
public static class AddressRange
{
    public const int MaxPerPolicy = 100;

    // The geo plugin lets these in before it looks at any list, so an entry here would have no effect.
    private static readonly IPNetwork[] Local =
        [.. new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128" }.Select(n => IPNetwork.Parse(n))];

    /// <summary>Splits what was typed. An entry that isn't an address is kept as it is, so that validation can name it.</summary>
    public static List<string> Parse(string? text) =>
        [.. (text ?? "").Split([',', ' ', ';', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries)
            .Select(entry => TryRead(entry, out var range) ? range.ToString() : entry).Distinct().Order(StringComparer.Ordinal)];

    /// <summary>What is wrong with a stored range, or null.</summary>
    public static string? Problem(string entry) => Problem(entry, "is on the local network, which always passes. Leave it out.");

    /// <summary>The same for a ban. Local addresses are refused, because a ban would lock out your own devices.</summary>
    public static string? BanProblem(string entry) => Problem(entry, "is on the local network. Banning it would lock out your own devices.");

    /// <summary>On a private network. Geo policies always let these in.</summary>
    public static bool IsLocal(IPAddress address) => Array.Exists(Local, l => l.Contains(address));

    /// <summary>
    /// What belongs to the same visitor. An IPv6 connection has a whole /64 and changes its address within it all the time.
    /// </summary>
    public static IPNetwork VisitorOf(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork ? new(address, 32) : IPNetwork.Parse(Parse($"{address}/64")[0]);

    private static string? Problem(string entry, string whenLocal)
    {
        if (!TryRead(entry, out var range) || range.ToString() != entry)
            return $"'{entry}' is not an IP address or range. Write it like 203.0.113.7 or 203.0.113.0/24.";
        if (Array.Exists(Local, l => l.PrefixLength <= range.PrefixLength && l.Contains(range.BaseAddress)))
            return $"'{entry}' {whenLocal}";
        var widest = range.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? 8 : 16;
        return range.PrefixLength < widest ? $"'{entry}' covers too many addresses. The widest range allowed is /{widest}." : null;
    }

    private static bool TryRead(string entry, out IPNetwork range)
    {
        range = default;
        var parts = entry.Split('/');
        // .NET also reads "10.1" and "010.0.0.1" as addresses, but not as the ones people mean.
        if (parts.Length > 2 || parts[0].Contains('%') || !IPAddress.TryParse(parts[0], out var address) || address.IsIPv4MappedToIPv6 ||
            (address.AddressFamily == AddressFamily.InterNetwork ? address.ToString() != parts[0] : parts[0].Contains('[')))
            return false;

        var bytes = address.GetAddressBytes();
        var prefix = bytes.Length * 8;
        if (parts.Length == 2 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > bytes.Length * 8))
            return false;

        // 203.0.113.7/24 means the range that address is in.
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] &= (byte)(0xFF << (8 - Math.Clamp(prefix - (i * 8), 0, 8)));
        range = new(new IPAddress(bytes), prefix);
        return true;
    }
}
