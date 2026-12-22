using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Alerts;

namespace Sockless.Gate.Tests;

/// <summary>Plays Traefik's API, CrowdSec and the receiver of a webhook.</summary>
public sealed class FakeNeighbours : IAsyncDisposable
{
    private readonly WebApplication _app;

    public string Url => _app.Urls.First();
    public ConcurrentQueue<string> Messages { get; } = [];
    public bool CrowdSecIsUp { get; set; } = true;
    public string Routers { get; set; } = "[]";
    public string Checks { get; set; } = "[]";
    public int WebhookStatus { get; set; } = 200;

    private FakeNeighbours()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        _app = builder.Build();
        _app.Urls.Add("http://127.0.0.1:0");
        _app.MapGet("/health", () => CrowdSecIsUp ? Results.Ok() : Results.StatusCode(503));
        _app.MapGet("/api/http/routers", () => Results.Text(Routers, "application/json"));
        _app.MapGet("/api/tcp/services", () => Results.Text(Checks, "application/json"));
        _app.MapPost("/hook/s3cret", async (HttpRequest request) =>
        {
            if (WebhookStatus == 200)
                Messages.Enqueue(await new StreamReader(request.Body).ReadToEndAsync());
            return Results.StatusCode(WebhookStatus);
        });
    }

    public static async Task<FakeNeighbours> StartAsync()
    {
        var fake = new FakeNeighbours();
        await fake._app.StartAsync();
        return fake;
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}

public sealed class AlertTests(PostgresFixture postgres) : IAsyncLifetime
{
    private FakeNeighbours _neighbours = null!;
    private GateApp _app = null!;

    private DateTimeOffset _now = DateTimeOffset.UtcNow;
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

    private static Dictionary<string, string> Webhook(string url, string format = "Json") => new()
    {
        ["Input.WebhookFormat"] = format, ["Input.WebhookUrl"] = url, ["Input.MailPort"] = "587",
        // Statistics and backups are left out: these tests have no access log and no backup.
        ["Input.Kinds[0]"] = "Certificates", ["Input.Kinds[1]"] = "Services", ["Input.Kinds[2]"] = "Errors", ["Input.Kinds[3]"] = "Blocked", ["Input.Kinds[4]"] = "Backends",
    };

    private async Task<HttpClient> AdminAsync(string format = "Json")
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var saved = await admin.SubmitAsync("/alerts", Webhook($"{_neighbours.Url}/hook/s3cret", format));
        Assert.True(saved.StatusCode == HttpStatusCode.Redirect, await saved.TextAsync());
        return admin;
    }

    /// <summary>Adds a host that Traefik serves, and returns it.</summary>
    private async Task<ProxyHost> ServedHostAsync(HttpClient admin, string hostname)
    {
        await admin.AddHostAsync(hostname);
        var hosts = await QueryAsync(db => db.Hosts.AsNoTracking().ToListAsync(Ct));
        _neighbours.Routers = $"[{string.Join(',', hosts.Select(h => $$"""{"name":"{{h.RouterName}}@http","status":"enabled"}"""))}]";
        return hosts.Single(h => h.PrimaryHostname == hostname);
    }

    private async Task PassAsync(double minutes)
    {
        _now += TimeSpan.FromMinutes(minutes);
        await _app.Services.GetRequiredService<WatchForProblems>().CheckAsync(_now, Ct);
    }

    private string NextMessage()
    {
        Assert.True(_neighbours.Messages.TryDequeue(out var message), "No message was sent.");
        return message.Replace("\\u0027", "'"); // JSON writes it that way
    }

    [Fact]
    public async Task An_outage_gives_one_message_after_a_while_and_one_when_it_is_over()
    {
        var admin = await AdminAsync();
        await ServedHostAsync(admin, "wiki.example.com");
        await PassAsync(0);
        _neighbours.CrowdSecIsUp = false;
        await PassAsync(1);
        Assert.Empty(_neighbours.Messages); // it may only be restarting
        Assert.Contains("CrowdSec is down", await admin.GetStringAsync("/alerts", Ct));

        await PassAsync(3);
        var message = NextMessage();
        Assert.Contains("CrowdSec is down", message);
        Assert.Contains("refuse visitors: wiki", message);
        await PassAsync(60);
        Assert.Empty(_neighbours.Messages);

        // Coming back for a moment doesn't count.
        _neighbours.CrowdSecIsUp = true;
        await PassAsync(1);
        _neighbours.CrowdSecIsUp = false;
        await PassAsync(1);
        _neighbours.CrowdSecIsUp = true;
        await PassAsync(1);
        Assert.Empty(_neighbours.Messages);
        await PassAsync(11);
        Assert.Contains("Solved: CrowdSec is down", NextMessage());
        Assert.Empty(await QueryAsync(db => db.Alerts.ToListAsync(Ct)));
    }

    [Fact]
    public async Task A_message_that_does_not_arrive_is_sent_again()
    {
        var admin = await AdminAsync();
        await ServedHostAsync(admin, "wiki.example.com");
        _neighbours.CrowdSecIsUp = false;
        _neighbours.WebhookStatus = 404;
        await PassAsync(0);
        await PassAsync(4);
        var page = await (await admin.GetAsync("/alerts", Ct)).TextAsync();
        Assert.Contains("answered with status 404", page);
        Assert.DoesNotContain("s3cret", page);

        _neighbours.WebhookStatus = 200;
        await PassAsync(1);
        Assert.Contains("CrowdSec is down", NextMessage());
        Assert.DoesNotContain("status 404", await admin.GetStringAsync("/alerts", Ct));
    }

    [Fact]
    public async Task Routes_that_Traefik_refuses_are_reported_and_stay_open_while_it_is_away()
    {
        var admin = await AdminAsync();
        var host = await ServedHostAsync(admin, "wiki.example.com");
        _neighbours.Routers = $$"""[{"name":"{{host.RouterName}}@http","status":"disabled","error":["the plugin is missing"]}]""";
        await PassAsync(0);
        await PassAsync(3);
        Assert.Contains("the plugin is missing", NextMessage());

        _neighbours.Routers = "not json";
        await PassAsync(20);
        await PassAsync(4);
        var message = NextMessage();
        Assert.Contains("Traefik can't be reached", message);
        Assert.DoesNotContain("Solved", message);
    }

    [Fact]
    public async Task Errors_and_blocks_count_when_there_are_many()
    {
        var admin = await AdminAsync();
        var (broken, fine, attacked, usual) = (await ServedHostAsync(admin, "broken.example.com"), await ServedHostAsync(admin, "fine.example.com"),
            await ServedHostAsync(admin, "attacked.example.com"), await ServedHostAsync(admin, "usual.example.com"));
        var minute = new DateTimeOffset(_now.UtcTicks / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute, TimeSpan.Zero).AddMinutes(-2);
        TrafficBucket Bucket(ProxyHost host, Outcome outcome, long requests, BucketSize size = BucketSize.Minute, DateTimeOffset? start = null) =>
            new() { Size = size, Start = start ?? minute, HostId = host.Id, Outcome = outcome, Country = "SE", Requests = requests };
        await QueryAsync(db =>
        {
            db.Traffic.AddRange(Bucket(broken, Outcome.Served, 50), Bucket(broken, Outcome.BackendError, 40),
                Bucket(fine, Outcome.Served, 1000), Bucket(fine, Outcome.BackendError, 40), Bucket(fine, Outcome.Maintenance, 900),
                Bucket(attacked, Outcome.Firewall, 400), Bucket(attacked, Outcome.Banned, 100),
                Bucket(usual, Outcome.Firewall, 400), Bucket(usual, Outcome.Firewall, 100_000, BucketSize.Hour, minute.AddHours(-30)));
            return db.SaveChangesAsync(Ct);
        });

        await PassAsync(0);
        var message = NextMessage();
        Assert.Contains("broken has many errors", message);
        Assert.Contains("40 of 90", message);
        Assert.Contains("Many blocked requests on attacked", message);
        Assert.Contains("500 in the last 10 minutes, mostly for this reason: Firewall", message);
        Assert.DoesNotContain("fine", message);
        Assert.DoesNotContain("usual", message);
        await PassAsync(1);
        Assert.Empty(_neighbours.Messages);
    }

    [Fact]
    public async Task An_uploaded_certificate_is_reported_again_when_it_gets_urgent()
    {
        var admin = await AdminAsync();
        await ServedHostAsync(admin, "wiki.example.com");
        await admin.SubmitAsync("/certificates/new", new() { ["Input.Name"] = "Company", ["Input.AssignToCoveredHosts"] = "true" },
            files: [("c.pfx", TestCertificate.Issue(["*.example.com"]).Pfx(""))]);
        async Task ExpiresInAsync(double days)
        {
            var at = _now.AddDays(days);
            await QueryAsync(db => db.Certificates.ExecuteUpdateAsync(s => s.SetProperty(c => c.NotAfter, at), Ct));
            await PassAsync(0);
        }

        await ExpiresInAsync(60);
        Assert.Empty(_neighbours.Messages);
        await ExpiresInAsync(20);
        Assert.Contains("expires on", NextMessage());
        await ExpiresInAsync(19);
        Assert.Empty(_neighbours.Messages);
        await ExpiresInAsync(5);
        Assert.Contains("expires on", NextMessage());
        await ExpiresInAsync(-1);
        Assert.Contains("has expired", NextMessage());
    }

    /// <summary>What Traefik says about each address. The names don't matter, except for where they came from.</summary>
    private void TraefikSees(params (string Address, string Status)[] backends) => _neighbours.Checks =
        $"[{string.Join(',', backends.Select((b, i) => $$$"""{"name":"check-{{{i}}}@http","serverStatus":{"{{{b.Address}}}":"{{{b.Status}}}"}}"""))}]";

    private async Task<string> BackendOfAsync(ProxyHost host, string url)
    {
        await QueryAsync(db => db.Hosts.Where(h => h.Id == host.Id).ExecuteUpdateAsync(s => s.SetProperty(h => h.BackendUrl, url), Ct));
        return url["http://".Length..];
    }

    [Fact]
    public async Task A_backend_that_is_down_is_one_problem_for_all_its_sites()
    {
        var admin = await AdminAsync();
        var shared = await BackendOfAsync(await ServedHostAsync(admin, "wiki.example.com"), "http://192.0.2.40:8080");
        await BackendOfAsync(await ServedHostAsync(admin, "docs.example.com"), "http://192.0.2.40:8080");
        var other = await BackendOfAsync(await ServedHostAsync(admin, "photos.example.com"), "http://192.0.2.41:8080");

        TraefikSees((shared, "DOWN"), (other, "UP"));
        await PassAsync(0);
        Assert.Empty(_neighbours.Messages); // it may only be restarting
        Assert.Contains("doesn't answer", await (await admin.GetAsync("/alerts", Ct)).TextAsync());
        await PassAsync(3);
        var message = NextMessage();
        Assert.Contains("The backend of ", message);
        Assert.Contains("wiki", message);
        Assert.Contains("docs", message);
        Assert.DoesNotContain("photos", message);
        Assert.DoesNotContain("192.0.2.40", message);

        // Traefik says "UP" for a moment after every change of the config.
        TraefikSees((shared, "UP"), (other, "UP"));
        await PassAsync(1);
        TraefikSees((shared, "DOWN"), (other, "UP"));
        await PassAsync(60);
        Assert.Empty(_neighbours.Messages);

        TraefikSees((shared, "UP"), (other, "UP"));
        await PassAsync(11);
        Assert.Contains("Solved: The backend of", NextMessage());
    }

    [Fact]
    public async Task A_backend_that_was_not_checked_is_neither_down_nor_back()
    {
        var admin = await AdminAsync();
        var address = await BackendOfAsync(await ServedHostAsync(admin, "wiki.example.com"), "http://192.0.2.40:8080");
        await PassAsync(0);
        await PassAsync(5);
        Assert.Empty(_neighbours.Messages);
        TraefikSees((address, "DOWN"));
        await PassAsync(0);
        await PassAsync(3);
        Assert.Contains("doesn't answer", NextMessage());
        foreach (var answer in (string[])["[]", "not json"])
        {
            _neighbours.Checks = answer;
            await PassAsync(20);
            Assert.Empty(_neighbours.Messages);
        }
    }

    [Fact]
    public async Task A_host_in_maintenance_may_have_its_backend_down()
    {
        var admin = await AdminAsync();
        var host = await ServedHostAsync(admin, "wiki.example.com");
        TraefikSees((await BackendOfAsync(host, "http://192.0.2.40:8080"), "DOWN"));
        await QueryAsync(db => db.Hosts.ExecuteUpdateAsync(s => s.SetProperty(h => h.Maintenance, true), Ct));
        await PassAsync(0);
        await PassAsync(5);
        Assert.Empty(_neighbours.Messages);
    }

    private Task BackupAsync(DateTimeOffset at) => QueryAsync(async db =>
    {
        await db.LastBackup.ExecuteDeleteAsync(Ct);
        db.LastBackup.Add(new() { At = at, Bytes = 5_000_000 });
        return await db.SaveChangesAsync(Ct);
    });

    private async Task<HttpClient> BackupAdminAsync(string days = "2")
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var saved = await admin.SubmitAsync("/alerts", new(Webhook($"{_neighbours.Url}/hook/s3cret")) { ["Input.Kinds[5]"] = "Backups", ["Input.BackupDays"] = days });
        Assert.True(saved.StatusCode == HttpStatusCode.Redirect, await saved.TextAsync());
        return admin;
    }

    [Fact]
    public async Task Backups_that_stop_are_reported_until_there_is_a_new_one()
    {
        var admin = await BackupAdminAsync();
        await BackupAsync(_now);
        await PassAsync(0);
        Assert.Contains("Last backup:", await admin.GetStringAsync("/alerts", Ct));
        await PassAsync(49 * 60); // one night was missed, and the next one is running
        Assert.Empty(_neighbours.Messages);
        await PassAsync(2 * 60);
        Assert.Contains("No backup since", NextMessage());
        await PassAsync(24 * 60);
        Assert.Empty(_neighbours.Messages);

        await BackupAsync(_now);
        await PassAsync(11);
        Assert.Contains("Solved: No backup since", NextMessage());
    }

    [Fact]
    public async Task An_installation_without_any_backup_gets_time_to_make_one()
    {
        var admin = await BackupAdminAsync();
        await PassAsync(0);
        await PassAsync(47 * 60);
        Assert.Empty(_neighbours.Messages);
        Assert.Contains("There is no backup yet", await admin.GetStringAsync("/alerts", Ct));
        await PassAsync(60);
        Assert.Contains("There is no backup yet", NextMessage());
    }

    [Fact]
    public async Task Backups_can_be_expected_less_often()
    {
        var admin = await BackupAdminAsync("7");
        await BackupAsync(_now);
        await PassAsync(6 * 24 * 60);
        Assert.Empty(_neighbours.Messages);
        await PassAsync(2 * 24 * 60);
        Assert.Contains("No backup since", NextMessage());
        Assert.Contains("from 1 to 90", await (await admin.SubmitAsync("/alerts", new(Webhook("")) { ["Input.BackupDays"] = "0" })).TextAsync());
    }

    [Fact]
    public async Task A_config_that_breaks_a_rule_is_reported()
    {
        var admin = await AdminAsync();
        await ServedHostAsync(admin, "wiki.example.com");
        await QueryAsync(db => db.Hosts.ExecuteUpdateAsync(s => s.SetProperty(h => h.WafEnabled, false), Ct));
        Assert.Equal(HttpStatusCode.InternalServerError, (await _app.GetConfigAsync()).StatusCode);
        await PassAsync(0);
        await PassAsync(1);
        Assert.Contains("Changes don't reach Traefik", NextMessage());
        await QueryAsync(db => db.Hosts.ExecuteUpdateAsync(s => s.SetProperty(h => h.WafEnabled, true), Ct));
        Assert.Equal(HttpStatusCode.OK, (await _app.GetConfigAsync()).StatusCode);
        await PassAsync(11);
        Assert.Contains("Solved", NextMessage());
    }

    [Theory]
    [InlineData("Slack", """{"text":"Sockless Gate: test message\nAlerts from Sockless Gate arrive here."}""")]
    [InlineData("Discord", """{"content":"Sockless Gate: test message\nAlerts from Sockless Gate arrive here.","allowed_mentions":{"parse":[]}}""")]
    [InlineData("Ntfy", "Sockless Gate: test message\nAlerts from Sockless Gate arrive here.")]
    public async Task Each_receiver_gets_its_own_format(string format, string expected)
    {
        var admin = await AdminAsync(format);
        Assert.Equal("/alerts", (await admin.SubmitAsync("/alerts", [], "?handler=Test")).Headers.Location?.ToString());
        Assert.Equal(expected, NextMessage());
    }

    [Fact]
    public async Task Secrets_are_encrypted_and_never_shown()
    {
        var admin = await AdminAsync();
        var fields = Webhook("");
        foreach (var (key, value) in new Dictionary<string, string>
        {
            ["MailServer"] = "mail.example.com", ["MailUser"] = "gate", ["MailPassword"] = "mail-s3cret", ["MailFrom"] = "gate@example.com", ["MailTo"] = "a@example.com, b@example.com",
        })
            fields[$"Input.{key}"] = value;
        Assert.Equal("/alerts", (await admin.SubmitAsync("/alerts", fields)).Headers.Location?.ToString());

        var saved = await QueryAsync(db => db.AlertSettings.AsNoTracking().SingleAsync(Ct));
        Assert.Equal("127.0.0.1", saved.WebhookHost); // an empty address keeps the saved one
        Assert.Equal([AlertKind.Statistics, AlertKind.Backups], saved.Muted);
        Assert.DoesNotContain("s3cret", saved.ProtectedWebhookUrl + saved.ProtectedMailPassword);
        foreach (var url in (string[])["/alerts", "/audit"])
            Assert.DoesNotContain("s3cret", await admin.GetStringAsync(url, Ct));

        // The password stays with the server it was entered for, and is never sent in the clear.
        fields["Input.MailPassword"] = "";
        Assert.Equal("/alerts", (await admin.SubmitAsync("/alerts", fields)).Headers.Location?.ToString());
        Assert.Contains("only sent over an encrypted", await (await admin.SubmitAsync("/alerts", new(fields) { ["Input.MailSecurity"] = "None" })).TextAsync());
        Assert.Contains("Enter the password again", await (await admin.SubmitAsync("/alerts", new(fields) { ["Input.MailServer"] = "evil.example.net" })).TextAsync());
        Assert.Equal("mail.example.com", await QueryAsync(db => db.AlertSettings.Select(s => s.MailServer).SingleAsync(Ct)));
    }

    [Fact]
    public async Task Mistakes_are_explained()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        Assert.Contains("Enter the address that the receiver gave you", await (await admin.SubmitAsync("/alerts", Webhook("nonsense"))).TextAsync());
        var mail = new Dictionary<string, string>(Webhook("", "Off")) { ["Input.MailServer"] = "mail.example.com", ["Input.MailFrom"] = "", ["Input.MailTo"] = "nobody" };
        var html = await (await admin.SubmitAsync("/alerts", mail)).TextAsync();
        Assert.Contains("that messages come from", html);
        Assert.Contains("one or more email addresses", html);
        Assert.Contains("Save a webhook or a mail server first", await (await admin.SubmitAsync("/alerts", [], "?handler=Test")).TextAsync());
        Assert.Empty(await QueryAsync(db => db.AlertSettings.ToListAsync(Ct)));
    }

    [Fact]
    public async Task Email_is_sent_to_everyone_on_the_list()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var received = ReceiveMailAsync(listener);

        var admin = await _app.SignedInAsync(Role.Admin);
        var fields = new Dictionary<string, string>(Webhook("", "Off"))
        {
            ["Input.MailServer"] = "127.0.0.1", ["Input.MailPort"] = ((IPEndPoint)listener.LocalEndpoint).Port.ToString(), ["Input.MailSecurity"] = "None",
            ["Input.MailFrom"] = "gate@example.com", ["Input.MailTo"] = "a@example.com, b@example.com",
        };
        Assert.Equal("/alerts", (await admin.SubmitAsync("/alerts", fields)).Headers.Location?.ToString());
        var sent = await admin.SubmitAsync("/alerts", [], "?handler=Test");
        Assert.True(sent.StatusCode == HttpStatusCode.Redirect, await sent.TextAsync());

        var mail = await received.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        Assert.Contains("RCPT TO:<a@example.com>", mail);
        Assert.Contains("RCPT TO:<b@example.com>", mail);
        Assert.Contains("Subject: Sockless Gate: test message", mail);
        Assert.Contains("arrive here", mail);
    }

    /// <summary>The least a mail server has to say.</summary>
    private static async Task<string> ReceiveMailAsync(TcpListener listener)
    {
        using var client = await listener.AcceptTcpClientAsync(Ct);
        await using var stream = client.GetStream();
        using var reader = new StreamReader(stream);
        await using var writer = new StreamWriter(stream) { NewLine = "\r\n", AutoFlush = true };
        var all = new System.Text.StringBuilder();
        await writer.WriteLineAsync("220 mail.example.com");
        for (var inMessage = false; await reader.ReadLineAsync(Ct) is { } line;)
        {
            all.AppendLine(line);
            if (inMessage && line != ".")
                continue;
            var starts = line == "DATA";
            await writer.WriteLineAsync(starts ? "354 go ahead" : line == "QUIT" ? "221 bye" : "250 ok");
            inMessage = starts;
            if (line == "QUIT")
                break;
        }

        return all.ToString();
    }

    [Fact]
    public async Task Only_admins_see_alerts()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        Assert.Equal("/access-denied", (await @operator.GetAsync("/alerts", Ct)).Headers.Location?.AbsolutePath);
        foreach (var handler in (string[])["", "?handler=Test"])
            Assert.Equal("/access-denied", (await @operator.PostAsync($"/alerts{handler}", null, Ct)).Headers.Location?.AbsolutePath);
        Assert.DoesNotContain("href=\"/alerts\"", await @operator.GetStringAsync("/hosts", Ct));
        Assert.Equal("/sign-in", (await _app.Browser().GetAsync("/alerts", Ct)).Headers.Location?.AbsolutePath);
    }
}
