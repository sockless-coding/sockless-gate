using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Statistics;

namespace Sockless.Gate.Tests;

/// <summary>Access log lines as Traefik 3.7 writes them, with only the fields that matter here.</summary>
internal static class Log
{
    public static string Line(string router, DateTimeOffset at, int status = 200, int? origin = 200, string path = "/", string client = "198.51.100.7",
        string method = "GET", double ms = 20, params (string Name, string Value)[] headers)
    {
        var line = new Dictionary<string, object>
        {
            ["ClientHost"] = client, ["DownstreamContentSize"] = 1000, ["DownstreamStatus"] = status, ["Duration"] = (long)(ms * 1_000_000),
            ["RequestMethod"] = method, ["RequestPath"] = path, ["RequestHost"] = "wiki.example.com", ["RouterName"] = $"{router}@http", ["StartUTC"] = at.UtcDateTime.ToString("O"),
        };
        if (origin is { } o)
            line["OriginStatus"] = o;
        foreach (var (name, value) in headers)
            line[name] = value;
        return JsonSerializer.Serialize(line);
    }
}

public class AccessLogTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 18, 12, 0, 30, TimeSpan.Zero);
    private static readonly Dictionary<string, RouterInfo> Routers = new()
    {
        ["public"] = new(Guid.NewGuid(), AccessKind.Public),
        ["geo"] = new(Guid.NewGuid(), AccessKind.AllowCountries),
        ["lan"] = new(Guid.NewGuid(), AccessKind.LanOnly),
        ["limited"] = new(Guid.NewGuid(), AccessKind.Public, Limited: true),
    };

    private static AccessLogLine? Parse(string line) => AccessLogLine.Parse(Encoding.UTF8.GetBytes(line), Routers);

    private static Outcome OutcomeOf(string router, int status, int? origin, params (string, string)[] headers) =>
        Parse(Log.Line(router, At, status, origin, headers: headers))!.Outcome;

    [Fact]
    public void Tells_outcomes_apart()
    {
        Assert.Equal(Outcome.Served, OutcomeOf("public", 200, 200));
        Assert.Equal(Outcome.Served, OutcomeOf("public", 404, 404));
        Assert.Equal(Outcome.BackendError, OutcomeOf("public", 500, 500));
        Assert.Equal(Outcome.BackendError, OutcomeOf("public", 502, null));
        Assert.Equal(Outcome.GeoBlocked, OutcomeOf("geo", 403, null, ("request_X-Geoblock-Decision", "block:default_allow")));
        Assert.Equal(Outcome.Firewall, OutcomeOf("public", 403, null, ("downstream_X-Gate-Remediation", "ban")));
        Assert.Equal(Outcome.Firewall, OutcomeOf("geo", 403, null, ("downstream_X-Gate-Remediation", "ban"), ("request_X-Geoblock-Decision", "pass:allowed_country")));
        Assert.Equal(Outcome.Banned, OutcomeOf("public", 429, null, ("downstream_X-Gate-Remediation", "ban")));
        Assert.Equal(Outcome.OutsideLan, OutcomeOf("lan", 403, null));
        Assert.Equal(Outcome.RateLimited, OutcomeOf("limited", 429, null));
        Assert.Equal(Outcome.Banned, OutcomeOf("limited", 429, null, ("downstream_X-Gate-Remediation", "ban")));
        Assert.Equal(Outcome.Served, OutcomeOf("limited", 429, 429)); // the backend's own limit
        Assert.Equal(Outcome.Maintenance, OutcomeOf("public", 503, 503, ("ServiceName", "maintenance@file")));
        Assert.Equal(Outcome.BackendError, OutcomeOf("public", 503, 503, ("ServiceName", "public@http")));
    }

    [Fact]
    public void Visitors_and_backends_cannot_fake_a_block()
    {
        (string, string)[] faked = [("request_X-Geoblock-Decision", "block:blocked_country"), ("downstream_X-Gate-Remediation", "ban")];
        Assert.Equal(Outcome.Served, OutcomeOf("geo", 403, 403, faked));
        Assert.Equal(Outcome.Served, OutcomeOf("public", 403, null, ("request_X-Geoblock-Decision", "block:blocked_country")));

        // Only hosts with a country lookup overwrite this header.
        Assert.Equal("", Parse(Log.Line("lan", At, headers: ("request_X-Ipcountry", "SE")))!.Country);
        Assert.Equal("SE", Parse(Log.Line("public", At, headers: ("request_X-Ipcountry", "SE")))!.Country);
        Assert.Equal("LAN", Parse(Log.Line("public", At, headers: ("request_X-Ipcountry", "PRIVATE")))!.Country);
        Assert.Equal("", Parse(Log.Line("public", At, headers: ("request_X-Ipcountry", "<script>")))!.Country);
    }

    [Fact]
    public void Keeps_no_query_string_and_tidies_what_it_keeps()
    {
        Assert.Equal("/reset", Parse(Log.Line("public", At, path: "/reset?token=secret"))!.Path);
        Assert.Equal(300, Parse(Log.Line("public", At, path: "/" + new string('a', 5000)))!.Path.Length);
        Assert.DoesNotContain('\0', Parse(Log.Line("public", At, path: "/a\0b"))!.Path);
        Assert.Equal("203.0.113.9", Parse(Log.Line("public", At, client: "10.9.9.9, 203.0.113.9"))!.ClientIp);
        Assert.Equal("", Parse(Log.Line("public", At, client: "not an address"))!.ClientIp);
        Assert.Null(Parse(Log.Line("public", At, status: 101, origin: 101, ms: 3_600_000))!.Milliseconds);
    }

    private static readonly (string, string) Document = ("request_Sec-Fetch-Dest", "document");

    [Fact]
    public void Only_pages_that_were_served_are_page_views()
    {
        PageView? View(int status = 200, string method = "GET", params (string, string)[] headers) =>
            Parse(Log.Line("public", At, status, status, "/docs?q=1", method: method, headers: headers))!.View;

        Assert.Equal("/docs", View(headers: Document)!.Page);
        Assert.NotNull(View(304, headers: Document));
        Assert.Null(View());
        Assert.Null(View(headers: ("request_Sec-Fetch-Dest", "image")));
        Assert.Null(View(302, headers: Document));
        Assert.Null(View(404, headers: Document));
        Assert.Null(View(500, headers: Document));
        Assert.Null(View(method: "POST", headers: Document));
        Assert.Null(Parse(Log.Line("lan", At, 403, null, headers: Document))!.View);
    }

    [Theory]
    [InlineData("https://www.Search.example.net/find?q=private", "search.example.net")]
    [InlineData("http://203.0.113.5:8080/", "203.0.113.5")]
    [InlineData("https://wiki.example.com/other", null)]
    [InlineData("https://www.wiki.example.com/", null)]
    [InlineData("", "")]
    [InlineData("android-app://com.example.mail/", "")]
    [InlineData("javascript:alert(1)", "")]
    [InlineData("https://", "")]
    public void Keeps_only_the_site_a_visitor_came_from(string referer, string? expected) =>
        Assert.Equal(expected, Parse(Log.Line("public", At, headers: [Document, ("request_Referer", referer)]))!.View!.Referrer);

    [Theory]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Chrome", "Windows")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0", "Edge", "Windows")]
    [InlineData("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 OPR/125.0.0.0", "Opera", "Linux")]
    [InlineData("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/29.0 Chrome/136.0.0.0 Mobile Safari/537.36", "Samsung Internet", "Android")]
    [InlineData("Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0", "Firefox", "Linux")]
    [InlineData("Mozilla/5.0 (Android 15; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0", "Firefox", "Android")]
    [InlineData("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Version/26.1 Safari/605.1.15", "Safari", "macOS")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1", "Safari", "iOS")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) CriOS/143.0.0.0 Mobile/15E148 Safari/604.1", "Chrome", "iOS")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) FxiOS/146.0 Mobile/15E148 Safari/605.1.15", "Firefox", "iOS")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) EdgiOS/143.0.0.0 Version/18.0 Mobile/15E148 Safari/604.1", "Edge", "iOS")]
    [InlineData("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Chrome", "Other")]
    [InlineData("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ExampleBot/2.1) Chrome/143.0.0.0 Safari/537.36", "Other", "Other")]
    [InlineData("<script>alert(1)</script>", "Other", "Other")]
    public void Recognises_browsers_and_systems(string userAgent, string browser, string system) =>
        Assert.Equal(new Browser(browser, system), Parse(Log.Line("public", At, headers: [Document, ("request_User-Agent", userAgent)]))!.View!.Browser);

    [Fact]
    public void Without_the_header_there_is_no_browser() => Assert.Null(Parse(Log.Line("public", At, headers: Document))!.View!.Browser);

    [Theory]
    [InlineData("/", "/")]
    [InlineData("/docs/getting-started-2026", "/docs/getting-started-2026")]
    [InlineData("/wiki/GettingStartedWithTraefik", "/wiki/GettingStartedWithTraefik")]
    [InlineData("/wiki/%C3%85ngstr%C3%B6m", "/wiki/%C3%85ngstr%C3%B6m")]
    [InlineData("/photos/20261220/1234", "/photos/20261220/1234")]
    [InlineData("/s/Xq7RtLmPz2KwBnE", "/s/…")]
    [InlineData("/s/XqRtLmPzKwBnEaa/download", "/s/…/download")]
    [InlineData("/reset/0b9f3c1e-6a52-4f0e-9d7b-2f1c8a7e5d43", "/reset/…")]
    [InlineData("/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "/reset/…")]
    [InlineData("/invite/abcdefghijklmnopqrstuvwxyzabcdef", "/invite/…")]
    public void Hides_parts_of_a_page_that_look_like_a_key(string path, string expected) =>
        Assert.Equal(expected, AccessLogLine.WithoutSecrets(path));

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"RouterName":"public@file","StartUTC":"2026-12-18T12:00:00Z"}""")]
    [InlineData("""{"RouterName":"unknown@http","StartUTC":"2026-12-18T12:00:00Z"}""")]
    [InlineData("""{"RouterName":"public@http","StartUTC":"yesterday"}""")]
    [InlineData("""{"RouterName":"public@http","StartUTC":"2026-12-18T12:00:00Z","RequestPath":"\ud800"}""")]
    public void Ignores_lines_it_cannot_use(string line) => Assert.Null(Parse(line));
}

public sealed class AccessLogFileTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"gate-log-{Guid.NewGuid():N}.log");
    private string? _file;
    private long _offset;

    public void Dispose()
    {
        File.Delete(_path);
        File.Delete(_path + ".1");
    }

    /// <summary>Reads until there is nothing more, like the collector does.</summary>
    private string ReadAll(int maxBytes = 1000)
    {
        var lines = new List<string>();
        while (AccessLogFile.Read(_path, _file, _offset, maxBytes) is { } chunk)
        {
            lines.AddRange(chunk.Lines.Select(l => Encoding.UTF8.GetString(l.Span)));
            (_file, _offset) = (chunk.File, chunk.Offset);
            if (!chunk.More)
                break;
        }

        return string.Join(",", lines);
    }

    private void Rotate() => File.Move(_path, _path + ".1", overwrite: true);

    [Fact]
    public void Reads_every_line_once_across_rotations()
    {
        Assert.Equal("", ReadAll());
        File.WriteAllText(_path, "a1\na2\na3 unfinis");
        Assert.Equal("a1,a2", ReadAll());
        File.AppendAllText(_path, "hed\n");
        Assert.Equal("a3 unfinished", ReadAll());
        Assert.Equal("", ReadAll());

        // Traefik may still write to the renamed file until it opens the new one.
        File.AppendAllText(_path, "a4\n");
        Rotate();
        Assert.Equal("a4", ReadAll());
        File.AppendAllText(_path + ".1", "a5\n");
        File.WriteAllText(_path, "b1\n");
        Assert.Equal("a5,b1", ReadAll());

        File.AppendAllText(_path, "b2\n");
        Rotate();
        File.WriteAllText(_path, "");
        Assert.Equal("b2", ReadAll());
        File.AppendAllText(_path, "c1\n");
        Assert.Equal("c1", ReadAll());
    }

    [Fact]
    public void Reads_both_files_on_first_use_and_after_missed_rotations()
    {
        File.WriteAllText(_path + ".1", "a1\na2\n");
        File.WriteAllText(_path, "b1\n");
        Assert.Equal("a1,a2,b1", ReadAll());

        File.WriteAllText(_path + ".1", "x1\n");
        File.WriteAllText(_path, "y1\n");
        Assert.Equal("x1,y1", ReadAll());
    }

    [Fact]
    public void Skips_a_line_that_is_larger_than_the_buffer()
    {
        File.WriteAllText(_path, "a1\n" + new string('x', 5000) + "\na2\n");
        Assert.StartsWith("a1,", ReadAll());
        Assert.Equal("", ReadAll());
        File.AppendAllText(_path, "a3\n");
        Assert.Equal("a3", ReadAll());
    }
}

public sealed class StatisticsTests(PostgresFixture postgres) : IAsyncDisposable
{
    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private CollectStatistics Collector => _app.Services.GetRequiredService<CollectStatistics>();

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private Task<string> RouterAsync(string host) => QueryAsync(async db => (await db.Hosts.SingleAsync(h => h.Name == host, Ct)).RouterName);

    private async Task CollectAsync(DateTimeOffset now, params string[] lines)
    {
        await File.AppendAllLinesAsync(_app.AccessLogPath, lines, Ct);
        while (await Collector.CollectAsync(now, Ct)) { }
    }

    [Fact]
    public async Task Counts_every_request_once_in_every_bucket_size()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        var router = await RouterAsync("wiki");
        var now = DateTimeOffset.UtcNow;

        await CollectAsync(now, Log.Line(router, now), Log.Line(router, now, 502, null), "garbage");
        await CollectAsync(now, Log.Line(router, now));
        await CollectAsync(now);

        foreach (var size in Enum.GetValues<BucketSize>())
        {
            Assert.Equal(2, await QueryAsync(db => db.Traffic.Where(t => t.Size == size && t.Outcome == Outcome.Served).SumAsync(t => t.Requests, Ct)));
            Assert.Equal(1, await QueryAsync(db => db.Traffic.Where(t => t.Size == size && t.Outcome == Outcome.BackendError).SumAsync(t => t.Requests, Ct)));
        }
    }

    [Fact]
    public async Task Overview_shows_figures_and_hides_addresses_from_viewers()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var viewer = await _app.SignedInAsync(Role.Viewer);
        var host = await @operator.AddHostAsync("wiki.example.com");
        await @operator.AddHostAsync("shop.example.com");
        var (wiki, shop) = (await RouterAsync("wiki"), await RouterAsync("shop"));
        var now = DateTimeOffset.UtcNow;
        (string, string)[] refused = [("downstream_X-Gate-Remediation", "ban"), ("request_X-Ipcountry", "SE")];
        await CollectAsync(now,
            Log.Line(wiki, now), Log.Line(wiki, now), Log.Line(shop, now),
            Log.Line(wiki, now, 403, null, "/<script>?token=s3cret", headers: refused));

        foreach (var period in (string[])["24h", "7d", "30d", "nonsense"])
        {
            var all = await @operator.GetStringAsync($"/overview?period={period}", Ct);
            Assert.Contains("<strong>4</strong>", all);
            Assert.Contains("25.0% of requests", all);
            Assert.Contains("Sweden", all);
            Assert.Contains("198.51.100.7", all);
        }

        Assert.Contains("<strong>3</strong>", await @operator.GetStringAsync(host.Replace("/hosts/", "/overview/"), Ct));

        var blocked = await @operator.GetStringAsync("/blocked?reason=Firewall", Ct);
        Assert.Contains("198.51.100.7", blocked);
        Assert.Contains("&lt;script&gt;", blocked);
        Assert.DoesNotContain("s3cret", blocked);
        Assert.Contains("No blocked requests", await @operator.GetStringAsync("/blocked?reason=Banned", Ct));

        foreach (var url in (string[])["/overview", "/blocked"])
        {
            var page = await viewer.GetStringAsync(url, Ct);
            Assert.Contains("wiki", page);
            Assert.DoesNotContain("198.51.100.7", page);
        }
    }

    private static string Visit(string router, DateTimeOffset at, string path, string referer = "") =>
        Log.Line(router, at, path: path, headers: [("request_Sec-Fetch-Dest", "document"), ("request_Referer", referer)]);

    [Fact]
    public async Task Overview_shows_where_visitors_came_from_and_hides_pages_from_viewers()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var viewer = await _app.SignedInAsync(Role.Viewer);
        var host = (await @operator.AddHostAsync("wiki.example.com")).Replace("/hosts/", "/overview/");
        await @operator.AddHostAsync("shop.example.com");
        var (wiki, shop) = (await RouterAsync("wiki"), await RouterAsync("shop"));
        var now = DateTimeOffset.UtcNow;
        await CollectAsync(now, Visit(wiki, now, "/handbook?key=s3cret", "https://search.example.net/?q=s3cret"), Log.Line(wiki, now, path: "/logo.svg"));
        await CollectAsync(now, Visit(wiki, now, "/handbook"), Visit(wiki, now, "/<b>"), Visit(shop, now, "/basket", "https://forum.example.org/"));

        foreach (var size in Enum.GetValues<BucketSize>())
            Assert.Equal(2, await QueryAsync(db => db.Visits.Where(v => v.Size == size && v.Name == "/handbook").SumAsync(v => v.Views, Ct)));

        foreach (var period in (string[])["24h", "7d", "30d"])
        {
            var all = await @operator.GetStringAsync($"/overview?period={period}", Ct);
            Assert.Contains("wiki: /handbook", all);
            Assert.Contains("shop: /basket", all);
            Assert.Contains("/&lt;b&gt;", all);
            Assert.Contains("search.example.net", all);
            Assert.Contains("Direct or unknown", all);
            Assert.DoesNotContain("s3cret", all);
            Assert.DoesNotContain("logo.svg", all);
        }

        var one = await @operator.GetStringAsync(host, Ct);
        Assert.Contains("/handbook", one);
        Assert.DoesNotContain("/basket", one);
        Assert.DoesNotContain("forum.example.org", one);

        foreach (var url in (string[])["/overview", host])
        {
            var page = await viewer.GetStringAsync(url, Ct);
            Assert.Contains("search.example.net", page);
            Assert.DoesNotContain("handbook", page);
            Assert.DoesNotContain("Most visited pages", page);
        }
    }

    [Fact]
    public async Task Overview_shows_browsers_and_systems_to_viewers()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var viewer = await _app.SignedInAsync(Role.Viewer);
        var host = (await @operator.AddHostAsync("wiki.example.com")).Replace("/hosts/", "/overview/");
        await @operator.AddHostAsync("shop.example.com");
        var (wiki, shop) = (await RouterAsync("wiki"), await RouterAsync("shop"));
        var now = DateTimeOffset.UtcNow;
        string With(string router, string userAgent, string kind = "document") =>
            Log.Line(router, now, headers: [("request_Sec-Fetch-Dest", kind), ("request_User-Agent", userAgent)]);
        const string firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0";
        await CollectAsync(now, With(wiki, firefox), With(wiki, firefox), With(wiki, firefox, "image"),
            With(shop, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"));

        Assert.Equal(2, await QueryAsync(db => db.Visits.Where(v => v.Size == BucketSize.Day && v.Kind == VisitKind.Browser && v.Name == "Firefox").SumAsync(v => v.Views, Ct)));
        Assert.Equal(2, await QueryAsync(db => db.Visits.Where(v => v.Size == BucketSize.Day && v.Kind == VisitKind.System && v.Name == "Linux").SumAsync(v => v.Views, Ct)));

        foreach (var period in (string[])["24h", "7d", "30d"])
        {
            var all = await viewer.GetStringAsync($"/overview?period={period}", Ct);
            Assert.All((string[])["<td>Firefox<", "<td>Linux<", "<td>Chrome<", "<td>Windows<"], cell => Assert.Contains(cell, all));
            Assert.DoesNotContain("146.0", all);
        }

        var one = await viewer.GetStringAsync(host, Ct);
        Assert.Contains("<td>Firefox<", one);
        Assert.DoesNotContain("<td>Chrome<", one);
    }

    [Fact]
    public async Task Made_up_pages_cannot_fill_the_database()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        var router = await RouterAsync("wiki");
        var now = DateTimeOffset.UtcNow;
        var day = new DateTimeOffset(now.UtcDateTime.Date.AddDays(-1), TimeSpan.Zero);

        string[] Pages(int minute) => [.. Enumerable.Range(0, 150).Select(i => Visit(router, day.AddMinutes(minute), $"/{minute}-{i}"))];
        await CollectAsync(now, [.. Pages(0), .. Pages(1), .. Pages(2), Visit(router, day, "/0-1")]);

        Task<int> Count(BucketSize size) => QueryAsync(db => db.Visits.CountAsync(v => v.Size == size && v.Kind == VisitKind.Page, Ct));
        Assert.Equal(3 * CollectStatistics.MaxNamesPerMinute, await Count(BucketSize.Day));
        Assert.Equal(450 + 1, await QueryAsync(db => db.Traffic.Where(t => t.Size == BucketSize.Day).SumAsync(t => t.Requests, Ct)));

        await Collector.CleanUpAsync(now, Ct);
        Assert.Equal(CollectStatistics.MaxNamesKept, await Count(BucketSize.Hour));
        Assert.Equal(CollectStatistics.MaxNamesKept, await Count(BucketSize.Day));
        Assert.Equal(2, await QueryAsync(db => db.Visits.Where(v => v.Size == BucketSize.Day && v.Name == "/0-1").SumAsync(v => v.Views, Ct)));
    }

    [Fact]
    public async Task Lists_a_limited_number_of_blocked_requests_but_counts_them_all()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        var router = await RouterAsync("wiki");
        var now = DateTimeOffset.UtcNow;
        await CollectAsync(now, [.. Enumerable.Repeat(Log.Line(router, now, 429, null, headers: ("downstream_X-Gate-Remediation", "ban")), 250)]);

        Assert.Equal(250, await QueryAsync(db => db.Traffic.Where(t => t.Size == BucketSize.Day).SumAsync(t => t.Requests, Ct)));
        Assert.Equal(CollectStatistics.MaxBlockedPerMinute, await QueryAsync(db => db.BlockedRequests.CountAsync(Ct)));
        Assert.Contains("Show older", await @operator.GetStringAsync("/blocked", Ct));
    }

    [Fact]
    public async Task Old_data_and_data_of_deleted_hosts_is_removed()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        var shop = await @operator.AddHostAsync("shop.example.com");
        var (wiki, gone) = (await RouterAsync("wiki"), await RouterAsync("shop"));
        var now = DateTimeOffset.UtcNow;
        (string, string) ban = ("downstream_X-Gate-Remediation", "ban");
        await CollectAsync(now, Log.Line(wiki, now, 429, null, headers: ban), Log.Line(gone, now, 429, null, headers: ban),
            Visit(wiki, now, "/"), Visit(gone, now, "/"));

        await @operator.SubmitAsync($"{shop}/delete", []);
        await Collector.CleanUpAsync(now, Ct);
        Assert.Equal(1, await QueryAsync(db => db.BlockedRequests.CountAsync(Ct)));
        Assert.Equal(6, await QueryAsync(db => db.Traffic.CountAsync(Ct))); // served and banned, per minute, hour and day
        Assert.Equal(6, await QueryAsync(db => db.Visits.CountAsync(Ct))); // a page and a referrer, likewise

        await Collector.CleanUpAsync(now.AddDays(15), Ct);
        Assert.Equal(0, await QueryAsync(db => db.BlockedRequests.CountAsync(Ct)));
        Assert.Equal([BucketSize.Hour, BucketSize.Day], await QueryAsync(db => db.Traffic.Select(t => t.Size).Distinct().Order().ToListAsync(Ct)));
        Assert.Equal([BucketSize.Hour, BucketSize.Day], await QueryAsync(db => db.Visits.Select(v => v.Size).Distinct().Order().ToListAsync(Ct)));

        await Collector.CleanUpAsync(now.AddDays(33), Ct);
        Assert.Equal(0, await QueryAsync(db => db.Visits.CountAsync(Ct)));
        Assert.Equal([BucketSize.Day], await QueryAsync(db => db.Traffic.Select(t => t.Size).Distinct().ToListAsync(Ct)));

        await Collector.CleanUpAsync(now.AddDays(400), Ct);
        Assert.Equal(0, await QueryAsync(db => db.Traffic.CountAsync(Ct)));
    }

    [Fact]
    public async Task A_missing_log_is_reported_and_does_not_affect_routing()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        Assert.False(await Collector.CollectAsync(DateTimeOffset.UtcNow, Ct));
        Assert.Contains("New statistics are not coming in", await @operator.GetStringAsync("/overview", Ct));
        Assert.Equal(HttpStatusCode.OK, (await _app.GetConfigAsync()).StatusCode);
    }
}
