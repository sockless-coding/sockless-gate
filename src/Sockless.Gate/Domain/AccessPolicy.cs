using System.Globalization;

namespace Sockless.Gate.Domain;

public enum AccessKind { Public, AllowCountries, BlockCountries, LanOnly }

public sealed class AccessPolicy
{
    public static readonly Guid PublicId = new("00000000-0000-0000-0000-000000000001");
    public static readonly Guid LanOnlyId = new("00000000-0000-0000-0000-000000000002");

    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Name { get; set; }
    public required AccessKind Kind { get; set; }
    public List<string> Countries { get; set; } = [];

    /// <summary>Let in whatever their country, see <see cref="AddressRange"/>. Only for geo policies.</summary>
    public List<string> AllowedRanges { get; set; } = [];

    /// <summary>The same with an end.</summary>
    public List<TemporaryRange> TemporaryRanges { get; set; } = [];

    /// <summary>Everything that is let in at this moment.</summary>
    public List<string> RangesAt(DateTimeOffset now) =>
        [.. AllowedRanges.Concat(TemporaryRanges.Where(r => r.Until > now).Select(r => r.Range)).Distinct().Order(StringComparer.Ordinal)];

    public bool RemoveEnded(DateTimeOffset now)
    {
        if (TemporaryRanges.TrueForAll(r => r.Until > now))
            return false;
        TemporaryRanges = TemporaryRanges.FindAll(r => r.Until > now);
        return true;
    }

    public bool IsGeo => Kind is AccessKind.AllowCountries or AccessKind.BlockCountries;

    /// <summary>The two built-in policies can be assigned but not changed or removed.</summary>
    public bool BuiltIn => Id == PublicId || Id == LanOnlyId;

    public string Summary => Kind switch
    {
        AccessKind.Public => "Anyone, from any country",
        AccessKind.LanOnly => "Local network only",
        AccessKind.AllowCountries => $"Only from {string.Join(", ", Countries)}{Extra}",
        _ => $"Everywhere except {string.Join(", ", Countries)}{Extra}",
    };

    private string Extra => RangesAt(DateTimeOffset.UtcNow).Count switch
    {
        0 => "",
        1 => ", plus 1 address range",
        var count => $", plus {count} address ranges",
    };

    public object Snapshot() => new { Id, Name, Kind = Kind.ToString(), Countries, AllowedRanges, TemporaryRanges };
}

public static class CountryCodes
{
    private static readonly HashSet<string> Known = [.. (
        "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ " +
        "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR " +
        "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP " +
        "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT " +
        "MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW " +
        "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ " +
        "UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW").Split(' ')];

    public static bool IsKnown(string code) => Known.Contains(code);

    public static List<string> Parse(string? text) =>
        [.. (text ?? "").ToUpperInvariant().Split([',', ' ', ';', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries).Distinct().Order(StringComparer.Ordinal)];

    public static string Name(string code)
    {
        try { return new RegionInfo(code).EnglishName; }
        catch (ArgumentException) { return code; }
    }
}
