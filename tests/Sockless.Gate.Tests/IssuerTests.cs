using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Issuers;

namespace Sockless.Gate.Tests;

public sealed class IssuerTests(PostgresFixture postgres) : IAsyncDisposable
{
    private const string Token = "very-secret-token-0001";
    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private Task<Guid> IdOfAsync(string name) => QueryAsync(db => db.Issuers.Where(i => i.Name == name).Select(i => i.Id).SingleAsync(Ct));

    private static Dictionary<string, string> Fields(string label, string storage, string challenge = "Http", string dns = "") => new()
    {
        ["Input.Label"] = label, ["Input.Authority"] = "production", ["Input.Email"] = "admin@example.com",
        ["Input.Challenge"] = challenge, ["Input.DnsProvider"] = dns, ["Input.Storage"] = storage,
    };

    private static async Task SavedAsync(HttpResponseMessage response) =>
        Assert.True(response.Headers.Location?.ToString() == "/issuers", await response.TextAsync());

    private static Task<HttpResponseMessage> SaveLoopiaAsync(HttpClient admin, string password = Token) =>
        admin.SubmitAsync("/issuers/dns/loopia", new() { ["Values[LOOPIA_API_USER]"] = "gate@loopiaapi", ["Values[LOOPIA_API_PASSWORD]"] = password });

    private async Task TakeOverAsync(HttpClient admin)
    {
        await SavedAsync(await SaveLoopiaAsync(admin));
        await SavedAsync(await admin.SubmitAsync($"/issuers/{await IdOfAsync("le")}", Fields("Let's Encrypt", "acme.json", "Dns", "loopia")));
        await SavedAsync(await admin.SubmitAsync($"/issuers/{await IdOfAsync("corp")}", Fields("Company CA", "corp.json")));
    }

    /// <summary>The files Traefik would get now, or null while its own file stays in use.</summary>
    private async Task<Dictionary<string, string>?> PublishedAsync()
    {
        await _app.Services.GetRequiredService<PublishIssuers>().PublishAsync(Ct);
        var version = (await File.ReadAllTextAsync(Path.Combine(_app.TraefikSettingsPath, "wanted"), Ct)).Split(' ')[0];
        return version == ServiceSettings.None ? null
            : Directory.GetFiles(Path.Combine(_app.TraefikSettingsPath, version)).ToDictionary(f => Path.GetFileName(f), File.ReadAllText);
    }

    [Fact]
    public async Task Resolvers_from_traefik_yml_are_taken_over_once_all_are_complete()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await admin.AddHostAsync("wiki.example.com"); // uses "le" while it is still in traefik.yml
        Assert.Contains("2 issuers aren't complete", await (await admin.GetAsync("/issuers", Ct)).TextAsync());

        await SavedAsync(await SaveLoopiaAsync(admin));
        await SavedAsync(await admin.SubmitAsync($"/issuers/{await IdOfAsync("le")}", Fields("Let's Encrypt", "acme.json", "Dns", "loopia")));
        await _app.Services.GetRequiredService<PublishIssuers>().PublishAsync(Ct);
        Assert.False(File.Exists(Path.Combine(_app.TraefikSettingsPath, "wanted"))); // nothing is half handed over

        await SavedAsync(await admin.SubmitAsync($"/issuers/{await IdOfAsync("corp")}", Fields("Company CA", "corp.json")));
        var files = await PublishedAsync();
        Assert.NotNull(files);
        Assert.Equal("gate@loopiaapi", files["env-LOOPIA_API_USER"]);
        Assert.Equal(Token, files["env-LOOPIA_API_PASSWORD"]);

        var text = files["resolvers.yml"];
        Assert.DoesNotContain(Token, text);
        Assert.Single(text.TrimEnd('\n').Split('\n'));
        var resolvers = JsonDocument.Parse(text["certificatesResolvers:".Length..]).RootElement;
        var le = resolvers.GetProperty("le").GetProperty("acme");
        Assert.Equal("/acme/acme.json", le.GetProperty("storage").GetString());
        Assert.Equal("loopia", le.GetProperty("dnsChallenge").GetProperty("provider").GetString());
        Assert.Equal("web", resolvers.GetProperty("corp").GetProperty("acme").GetProperty("httpChallenge").GetProperty("entryPoint").GetString());
        Assert.Equal(HttpStatusCode.OK, (await _app.GetConfigAsync()).StatusCode);
    }

    [Fact]
    public async Task Tokens_are_never_shown_logged_in_the_audit_or_stored_readable()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await admin.AddHostAsync("wiki.example.com");
        await TakeOverAsync(admin);
        await File.WriteAllTextAsync(Path.Combine(_app.TraefikStatusPath, "errors.log"),
            $"2026-12-19T13:58:27Z \e[31mERR\e[0m Unable to obtain ACME certificate for domains \e[36merror=\e[0m\"loopia: login \\\"{Token}\\\" refused\" domains=[\"wiki.example.com\"] providerName=le.acme\n", Ct);

        var page = await (await admin.GetAsync("/issuers", Ct)).TextAsync();
        Assert.Contains("loopia: login \"[hidden]\" refused", page);
        foreach (var text in (string[])[page, await admin.GetStringAsync("/issuers/dns/loopia", Ct), await admin.GetStringAsync("/audit", Ct),
            await (await _app.GetConfigAsync()).Content.ReadAsStringAsync(Ct), await QueryAsync(db => db.DnsAccounts.Select(a => a.ProtectedFields).SingleAsync(Ct))])
            Assert.DoesNotContain(Token, text);

        // An empty password keeps the saved one.
        await SavedAsync(await SaveLoopiaAsync(admin, ""));
        Assert.Equal(Token, (await PublishedAsync())!["env-LOOPIA_API_PASSWORD"]);
    }

    [Fact]
    public async Task Issuers_and_logins_in_use_cannot_be_deleted()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await TakeOverAsync(admin);
        Assert.Contains("still used by the issuer", await (await admin.SubmitAsync("/issuers/dns/loopia", [], "?handler=Delete")).TextAsync());
        Assert.Contains("Sockless Gate's own address", await (await admin.SubmitAsync($"/issuers/{await IdOfAsync("le")}", [], "?handler=Delete")).TextAsync());

        var fields = BrowserExtensions.HostFields("wiki.example.com");
        fields["Input.Certificate"] = "acme:corp";
        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync("/hosts/new", fields)).StatusCode);
        var corp = $"/issuers/{await IdOfAsync("corp")}";
        Assert.Contains("still used by wiki", await (await admin.SubmitAsync(corp, [], "?handler=Delete")).TextAsync());

        await admin.SubmitAsync($"/hosts/{await QueryAsync(db => db.Hosts.Select(h => h.Id).SingleAsync(Ct))}/delete", []);
        await SavedAsync(await admin.SubmitAsync(corp, [], "?handler=Delete"));
        Assert.DoesNotContain("corp", (await PublishedAsync())!["resolvers.yml"]);
    }

    [Theory]
    [InlineData("Input.Email", "nobody", "Enter an email address.")]
    [InlineData("Input.Name", "Not Valid", "Use lower-case letters")]
    [InlineData("Input.Name", "le", "already exists")]
    [InlineData("Input.Challenge", "Dns", "Choose a DNS provider with a saved login.")]
    [InlineData("Input.CaCertificates", "-----BEGIN PRIVATE KEY-----", "without a private key")]
    [InlineData("Input.EabKeyId", "key-1", "needs both a key ID and a key")]
    public async Task Wrong_input_is_refused(string field, string value, string message)
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var fields = Fields("Extra", "");
        fields["Input.Name"] = "extra";
        fields[field] = value;
        Assert.Contains(message, await (await admin.SubmitAsync("/issuers/new", fields)).TextAsync());
        Assert.Equal(2, await QueryAsync(db => db.Issuers.CountAsync(Ct)));
    }

    [Fact]
    public async Task Another_issuer_address_must_be_https()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var fields = Fields("Extra", "");
        (fields["Input.Name"], fields["Input.Authority"], fields["Input.CaServer"]) = ("extra", "other", "http://ca.example.com/directory");
        Assert.Contains("It starts with https://", await (await admin.SubmitAsync("/issuers/new", fields)).TextAsync());
    }

    [Fact]
    public void Test_and_real_certificates_never_share_a_file()
    {
        var issuer = new CertIssuer { Name = "le", Label = "", CaServer = "" };
        issuer.MoveTo(CertIssuer.LetsEncryptStaging);
        var staging = issuer.Storage;
        issuer.MoveTo(CertIssuer.LetsEncrypt);
        Assert.NotEqual(staging, issuer.Storage);
        Assert.True(CertIssuer.IsValidStorage(issuer.Storage));
        var real = issuer.Storage;
        issuer.MoveTo(CertIssuer.LetsEncrypt);
        Assert.Equal(real, issuer.Storage);
    }

    [Fact]
    public async Task Restarting_is_audited_and_keeps_the_version()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await TakeOverAsync(admin);
        await PublishedAsync();
        var wanted = Path.Combine(_app.TraefikSettingsPath, "wanted");
        var before = (await File.ReadAllTextAsync(wanted, Ct)).Trim().Split(' ');

        Assert.Equal("/services", (await admin.SubmitAsync("/services", new() { ["service"] = "traefik" }, "?handler=Restart")).Headers.Location?.ToString());
        var after = (await File.ReadAllTextAsync(wanted, Ct)).Trim().Split(' ');
        Assert.Equal(before[0], after[0]);
        Assert.NotEqual(before[1], after[1]);
        Assert.Equal(1, await QueryAsync(db => db.Audit.CountAsync(a => a.Action == "service.restarted", Ct)));
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.SubmitAsync("/services", new() { ["service"] = "db" }, "?handler=Restart")).StatusCode);
    }

    [Fact]
    public async Task A_refused_change_is_shown_and_the_running_version_is_kept()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await TakeOverAsync(admin);
        await PublishedAsync();
        string Wanted() => File.ReadAllText(Path.Combine(_app.TraefikSettingsPath, "wanted")).Split(' ')[0];
        var good = Wanted();

        await SavedAsync(await SaveLoopiaAsync(admin, "another-password-1"));
        await PublishedAsync();
        var refused = Wanted();
        Assert.NotEqual(good, refused);
        await File.WriteAllTextAsync(Path.Combine(_app.TraefikStatusPath, "status"), $"state=running\nversion={good}\nfailed={refused}\nrequest=0\nsince=1766150000\nmessage=It stopped.\n", Ct);

        Assert.Contains("went back to the ones before", await (await admin.GetAsync("/issuers", Ct)).TextAsync());
        Assert.Contains("It stopped.", await (await admin.GetAsync("/services", Ct)).TextAsync());
        await PublishedAsync();
        Assert.True(Directory.Exists(Path.Combine(_app.TraefikSettingsPath, good)));
    }

    [Fact]
    public async Task Only_admins_manage_issuers_and_services()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        foreach (var url in (string[])["/issuers", "/issuers/new", $"/issuers/{await IdOfAsync("le")}", "/issuers/dns/loopia", "/services"])
        {
            Assert.Equal((url, "/access-denied"), (url, (await @operator.GetAsync(url, Ct)).Headers.Location?.AbsolutePath));
            Assert.Equal((url, "/access-denied"), (url, (await @operator.PostAsync(url, null, Ct)).Headers.Location?.AbsolutePath));
        }
    }
}
