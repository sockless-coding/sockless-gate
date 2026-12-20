using System.Net;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Tests;

/// <summary>The sample data of the dev environment, which would otherwise break unnoticed when the database changes.</summary>
public sealed partial class SampleDataTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static Task<byte[]> FileAsync(string name) => File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "dev", name), Ct);

    [Fact]
    public async Task Sample_hosts_can_be_imported_and_filled_with_statistics()
    {
        var connectionString = postgres.NewDatabase();
        await using var app = new GateApp(connectionString);
        var admin = await app.SignedInAsync(Role.Admin);

        var sweden = new AccessPolicy { Name = "Sweden", Kind = AccessKind.AllowCountries, Countries = ["SE"] };
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
            db.AccessPolicies.Add(sweden);
            await db.SaveChangesAsync(Ct);
        }

        // As a user would: accept what the page suggests, and give one host a geo policy.
        var html = await (await admin.SubmitAsync("/hosts/import", [], "?handler=Read", [("sample-hosts.json", await FileAsync("sample-hosts.json"))], "Export")).TextAsync();
        Assert.DoesNotContain("Can't be imported", html);
        var fields = new Dictionary<string, string> { ["Payload"] = PayloadPattern().Match(html).Groups[1].Value };
        for (var i = 0; i < 6; i++)
        {
            fields[$"Rows[{i}].Import"] = "true";
            fields[$"Rows[{i}].AccessPolicyId"] = (i == 3 ? AccessPolicy.LanOnlyId : i == 5 ? sweden.Id : AccessPolicy.PublicId).ToString();
            fields[$"Rows[{i}].Certificate"] = "acme:le";
        }

        var imported = await admin.SubmitAsync("/hosts/import", fields, "?handler=Import");
        Assert.True(imported.StatusCode == HttpStatusCode.Redirect, await imported.TextAsync());

        await using (var connection = new NpgsqlConnection(connectionString))
        {
            await connection.OpenAsync(Ct);
            var sql = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "dev", "sample-statistics.sql"), Ct);
            for (var run = 0; run < 2; run++) // a second time replaces the first
            {
                await using var command = new NpgsqlCommand(sql, connection);
                await command.ExecuteNonQueryAsync(Ct);
            }
        }

        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<GateDbContext>();
            var now = DateTimeOffset.UtcNow;
            var traffic = await db.Traffic.AsNoTracking().ToListAsync(Ct);
            var blocked = await db.BlockedRequests.AsNoTracking().OrderBy(b => b.Id).ToListAsync(Ct);

            Assert.Equal(Enum.GetValues<Outcome>(), traffic.Select(t => t.Outcome).Distinct().Order());
            Assert.Equal(6, traffic.Select(t => t.HostId).Distinct().Count());
            Assert.DoesNotContain(traffic, t => t.Start > now);
            Assert.Equal(traffic.Where(t => t.Size == BucketSize.Hour).Sum(t => t.Requests), traffic.Where(t => t.Size == BucketSize.Day).Sum(t => t.Requests));
            Assert.All(traffic, t => Assert.Equal(Outcomes.Blocked.Contains(t.Outcome) || t.Outcome == Outcome.Maintenance ? 0 : t.Requests,
                t.Time1 + t.Time2 + t.Time3 + t.Time4 + t.Time5 + t.Time6 + t.Time7 + t.Time8));

            var visits = await db.Visits.AsNoTracking().ToListAsync(Ct);
            Assert.Equal(Enum.GetValues<VisitKind>(), visits.Select(v => v.Kind).Distinct().Order());
            Assert.DoesNotContain(visits, v => v.Start > now);
            Assert.Equal(visits.Where(v => v.Size == BucketSize.Hour).Sum(v => v.Views), visits.Where(v => v.Size == BucketSize.Day).Sum(v => v.Views));

            Assert.Equal(Outcomes.Blocked, blocked.Select(b => b.Outcome).Distinct().Order());
            Assert.Equal(blocked.Select(b => b.At), blocked.Select(b => b.At).Order());
            Assert.All(blocked, b => Assert.True(b.At <= now && IPAddress.TryParse(b.ClientIp, out _) && (b.Rule != null) == (b.Outcome == Outcome.Firewall)));
            var dayAgo = new DateTimeOffset(now.AddDays(-1).UtcTicks / TimeSpan.TicksPerHour * TimeSpan.TicksPerHour, TimeSpan.Zero);
            Assert.Equal(traffic.Where(t => t.Size == BucketSize.Minute && t.Start >= dayAgo && Outcomes.Blocked.Contains(t.Outcome)).Sum(t => t.Requests), blocked.Count(b => b.At >= dayAgo));
        }

        foreach (var page in (string[])["/overview?period=24h", "/overview?period=7d", "/overview?period=30d", "/blocked"])
            Assert.Contains(">cloud<", await admin.GetStringAsync(page, Ct));
    }

    [GeneratedRegex("""name="Payload"[^>]*value="([^"]+)""")]
    private static partial Regex PayloadPattern();
}
