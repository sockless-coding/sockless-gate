using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Alerts;

namespace Sockless.Gate.Tests;

public sealed class WeeklySummaryTests(PostgresFixture postgres) : IAsyncLifetime
{
    /// <summary>The Monday after today, so that turning it on now comes before it.</summary>
    private static readonly DateTimeOffset Monday = SendWeeklySummary.MondayOf(DateTimeOffset.UtcNow).AddDays(7);

    private FakeNeighbours _neighbours = null!;
    private GateApp _app = null!;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _neighbours = await FakeNeighbours.StartAsync();
        _app = new(postgres.NewDatabase(), new() { ["Gate:TraefikApiUrl"] = _neighbours.Url, ["Gate:CrowdSecApiUrl"] = _neighbours.Url });
    }

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        await _neighbours.DisposeAsync();
    }

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private Dictionary<string, string> Fields(string summary = "true") => new()
    {
        ["Input.WebhookFormat"] = "Ntfy", ["Input.WebhookUrl"] = $"{_neighbours.Url}/hook/s3cret", ["Input.MailPort"] = "587", ["Input.WeeklySummary"] = summary,
    };

    private async Task<HttpClient> AdminAsync()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var saved = await admin.SubmitAsync("/alerts", Fields());
        Assert.True(saved.StatusCode == HttpStatusCode.Redirect, await saved.TextAsync());
        return admin;
    }

    private Task CheckAsync(DateTimeOffset now) => _app.Services.GetRequiredService<SendWeeklySummary>().CheckAsync(now, Ct);

    private string NextMessage()
    {
        Assert.True(_neighbours.Messages.TryDequeue(out var message), "No message was sent.");
        return message;
    }

    private static TrafficBucket Day(Guid host, double day, Outcome outcome, long requests, BucketSize size = BucketSize.Day) =>
        new() { Size = size, Start = Monday.AddDays(day), HostId = host, Outcome = outcome, Country = "SE", Requests = requests };

    [Fact]
    public async Task Tells_what_happened_from_monday_to_sunday()
    {
        var admin = await AdminAsync();
        var wiki = Guid.Parse((await admin.AddHostAsync("wiki.example.com")).Split('/')[^1]);
        var shop = Guid.Parse((await admin.AddHostAsync("shop.example.com")).Split('/')[^1]);
        await QueryAsync(db =>
        {
            db.Traffic.AddRange(
                Day(wiki, -7, Outcome.Served, 1000), Day(wiki, -1, Outcome.Served, 200), Day(wiki, -1, Outcome.GeoBlocked, 30), Day(wiki, -2, Outcome.Firewall, 50), Day(shop, -3, Outcome.BackendError, 20),
                Day(shop, -14, Outcome.Served, 1000), // the week before
                Day(shop, 0, Outcome.Served, 7777), Day(shop, -15, Outcome.Served, 7777), Day(Guid.NewGuid(), -2, Outcome.Served, 7777), Day(shop, -2, Outcome.Served, 7777, BucketSize.Hour)); // not counted
            db.LastBackup.Add(new() { At = Monday.AddHours(-20), Bytes = 1 });
            db.Alerts.AddRange(new Alert { Key = "crowdsec", Title = "CrowdSec is down", AnnouncedAt = Monday }, new Alert { Key = "backup", Title = "Only just noticed" });
            return db.SaveChangesAsync(Ct);
        });

        await CheckAsync(Monday.AddHours(7));
        Assert.Equal($"""
            Sockless Gate: {Monday.AddDays(-7):yyyy-MM-dd} to {Monday.AddDays(-1):yyyy-MM-dd}
            Open problems: CrowdSec is down.
            Requests: 1,300, 30% more than the week before.
            Refused: 80 (6.2%). Firewall 50, Country 30.
            Errors: 20 (1.5%). Most on shop 20.
            Busiest sites: wiki 1,280, shop 20.
            Last backup: {Monday.AddHours(-20):yyyy-MM-dd HH:mm} UTC.
            """.ReplaceLineEndings("\n"), NextMessage());
    }

    [Fact]
    public async Task Comes_once_a_week_and_later_when_gate_was_off()
    {
        await AdminAsync();
        await CheckAsync(DateTimeOffset.UtcNow); // turned on in the middle of a week
        await CheckAsync(Monday.AddHours(5.9));
        Assert.Empty(_neighbours.Messages);

        await CheckAsync(Monday.AddDays(2));
        Assert.Contains("There are no statistics of this week", NextMessage());
        await CheckAsync(Monday.AddDays(6.9));
        Assert.Empty(_neighbours.Messages);
        await CheckAsync(Monday.AddDays(7).AddHours(6));
        NextMessage();
    }

    [Fact]
    public async Task A_summary_that_does_not_arrive_is_sent_again()
    {
        var admin = await AdminAsync();
        _neighbours.WebhookStatus = 500;
        await CheckAsync(Monday.AddHours(7));
        Assert.Contains("answered with status 500", await admin.GetStringAsync("/alerts", Ct));

        _neighbours.WebhookStatus = 200;
        await CheckAsync(Monday.AddHours(8));
        NextMessage();
        Assert.DoesNotContain("status 500", await admin.GetStringAsync("/alerts", Ct));
    }

    [Fact]
    public async Task Does_not_compare_with_a_week_that_was_only_partly_counted()
    {
        var admin = await AdminAsync();
        var wiki = Guid.Parse((await admin.AddHostAsync("wiki.example.com")).Split('/')[^1]);
        await QueryAsync(db =>
        {
            db.Traffic.AddRange(Day(wiki, -9, Outcome.Served, 10), Day(wiki, -4, Outcome.Served, 1000));
            return db.SaveChangesAsync(Ct);
        });
        await CheckAsync(Monday.AddHours(7));
        var message = NextMessage();
        Assert.Contains("Requests: 1,000.\nRefused: none.\nErrors: none.", message);
    }

    [Fact]
    public async Task Can_be_sent_now_without_replacing_the_next_one()
    {
        var admin = await AdminAsync();
        Assert.Equal("/alerts", (await admin.SubmitAsync("/alerts", [], "?handler=Summary")).Headers.Location?.ToString());
        Assert.Contains($"to {Monday.AddDays(-8):yyyy-MM-dd}", NextMessage());
        await CheckAsync(Monday.AddHours(7));
        NextMessage();
    }

    [Fact]
    public async Task Is_off_until_someone_turns_it_on_and_needs_a_receiver()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var refused = await admin.SubmitAsync("/alerts", new() { ["Input.WebhookFormat"] = "Off", ["Input.MailPort"] = "587", ["Input.WeeklySummary"] = "true" });
        Assert.Contains("the summary has nowhere to go", await refused.TextAsync());
        await admin.SubmitAsync("/alerts", Fields("false"));
        await CheckAsync(Monday.AddHours(7));
        Assert.Empty(_neighbours.Messages);
    }

    [Fact]
    public async Task Only_admins_can_send_it()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        Assert.Equal("/access-denied", (await @operator.PostAsync("/alerts?handler=Summary", null, Ct)).Headers.Location?.AbsolutePath);
    }

    [Theory]
    [InlineData("2026-12-21T00:00:00Z", "2026-12-21")]
    [InlineData("2026-12-27T23:59:59Z", "2026-12-21")]
    [InlineData("2026-12-28T00:30:00+01:00", "2026-12-21")] // still Sunday in UTC
    public void Weeks_start_on_monday_in_utc(string now, string monday) =>
        Assert.Equal(monday, SendWeeklySummary.MondayOf(DateTimeOffset.Parse(now, System.Globalization.CultureInfo.InvariantCulture)).ToString("yyyy-MM-dd"));
}
