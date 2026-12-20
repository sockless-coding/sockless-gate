using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Testcontainers.PostgreSql;

[assembly: AssemblyFixture(typeof(Sockless.Gate.Tests.PostgresFixture))]

namespace Sockless.Gate.Tests;

/// <summary>One PostgreSQL container for the whole run. Each app gets its own database in it.</summary>
public sealed class PostgresFixture : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = new PostgreSqlBuilder("postgres:18").WithCommand("-c", "max_connections=500").Build();

    public async ValueTask InitializeAsync() => await _container.StartAsync();
    public ValueTask DisposeAsync() => _container.DisposeAsync();

    /// <summary>Connections are reused, or a run takes every port Windows has, and closed soon, because each database has a pool of its own.</summary>
    public string NewDatabase() =>
        new NpgsqlConnectionStringBuilder(_container.GetConnectionString()) { Database = $"gate_{Guid.NewGuid():N}", ConnectionIdleLifetime = 5, ConnectionPruningInterval = 1 }.ToString();
}

public sealed class GateApp(string connectionString, Dictionary<string, string>? settings = null, Action<IServiceCollection>? services = null) : WebApplicationFactory<Program>
{
    public const string ConfigKey = "test-key-that-is-long-enough";
    public const string SetupCode = "test-setup-code-0001";
    public const string Password = "correct horse battery";

    private readonly string _files = Path.Combine(Path.GetTempPath(), $"gate-tests-{Guid.NewGuid():N}");

    public string AccessLogPath => Path.Combine(_files, "access.log");
    public string TraefikSettingsPath => Directory.CreateDirectory(Path.Combine(_files, "traefik-settings")).FullName;
    public string TraefikStatusPath => Directory.CreateDirectory(Path.Combine(_files, "traefik-status")).FullName;
    public string CrowdSecSettingsPath => Directory.CreateDirectory(Path.Combine(_files, "crowdsec-settings")).FullName;
    public string CrowdSecStatusPath => Directory.CreateDirectory(Path.Combine(_files, "crowdsec-status")).FullName;
    public string CertificatesPath => Path.Combine(_files, "certificates");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        foreach (var (key, value) in new Dictionary<string, string>
        {
            ["ConnectionStrings:Gate"] = connectionString,
            ["Gate:TraefikConfigKey"] = ConfigKey,
            ["Gate:SetupCode"] = SetupCode,
            ["Gate:KeysPath"] = Path.Combine(_files, "keys"),
            ["Gate:CertificatesPath"] = CertificatesPath,
            ["Gate:TraefikSettingsPath"] = TraefikSettingsPath,
            ["Gate:TraefikStatusPath"] = TraefikStatusPath,
            ["Gate:CrowdSecSettingsPath"] = CrowdSecSettingsPath,
            ["Gate:CrowdSecStatusPath"] = CrowdSecStatusPath,
            ["Gate:AccessLogPath"] = AccessLogPath,
            ["Gate:TraefikApiUrl"] = "http://127.0.0.1:9", // nothing listens: Traefik being down must not matter
            ["Gate:TraefikTlsEndpoint"] = "127.0.0.1:9",
            ["Gate:ReservedHostnames:0"] = "gate.example.com",
            ["Gate:CertResolvers:0:Name"] = "le",
            ["Gate:CertResolvers:0:Label"] = "Let's Encrypt",
            ["Gate:CertResolvers:0:Wildcard"] = "true",
            ["Gate:CertResolvers:1:Name"] = "corp",
            ["Gate:CertResolvers:1:Label"] = "Company CA",
        })
            builder.UseSetting(key, value);
        foreach (var (key, value) in settings ?? [])
            builder.UseSetting(key, value);
        if (services is not null)
            builder.ConfigureTestServices(services);
    }

    public HttpClient Browser() => CreateClient(new() { BaseAddress = new("https://localhost"), AllowAutoRedirect = false });

    public Task ReadyAsync() => Services.GetRequiredService<DatabaseStartup>().Ready.WaitAsync(TimeSpan.FromSeconds(60));

    /// <summary>A browser signed in as a new user with this role.</summary>
    public async Task<HttpClient> SignedInAsync(Role role, string? name = null)
    {
        await ReadyAsync();
        name ??= $"{role}-{Guid.NewGuid():N}".ToLowerInvariant();
        await using (var scope = Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<GateUser>>();
            Assert.True((await users.CreateAsync(new GateUser { UserName = name, Role = role }, Password)).Succeeded);
        }

        var browser = Browser();
        var response = await browser.SubmitAsync("/sign-in", new() { ["Input.UserName"] = name, ["Input.Password"] = Password });
        Assert.Equal("/overview", response.Headers.Location?.ToString());
        return browser;
    }

    public async Task<HttpResponseMessage> GetConfigAsync(string key = ConfigKey)
    {
        await ReadyAsync();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/traefik/config");
        request.Headers.Add("X-Gate-Key", key);
        return await Browser().SendAsync(request, TestContext.Current.CancellationToken);
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing && Directory.Exists(_files))
            Directory.Delete(_files, recursive: true);
    }
}

public static partial class BrowserExtensions
{
    /// <summary>Loads a page and submits a form to it, with the antiforgery token a browser would send.</summary>
    public static async Task<HttpResponseMessage> SubmitAsync(
        this HttpClient browser, string url, Dictionary<string, string> fields, string query = "", (string Name, byte[] Content)[]? files = null, string fileField = "Input.Files")
    {
        var ct = TestContext.Current.CancellationToken;
        var html = await browser.GetStringAsync(url, ct);
        fields = new(fields) { ["__RequestVerificationToken"] = TokenPattern().Match(html).Groups[1].Value };
        if (files is null)
            return await browser.PostAsync(url + query, new FormUrlEncodedContent(fields), ct);

        var form = new MultipartFormDataContent();
        foreach (var (name, value) in fields)
            form.Add(new StringContent(value), name);
        foreach (var (name, content) in files)
            form.Add(new ByteArrayContent(content), fileField, name);
        return await browser.PostAsync(url + query, form, ct);
    }

    public static Dictionary<string, string> HostFields(string hostname) => new()
    {
        ["Input.Hostnames"] = hostname,
        ["Input.BackendUrl"] = "192.0.2.40:8080",
        ["Input.AccessPolicyId"] = AccessPolicy.PublicId.ToString(),
        ["Input.WafEnabled"] = "true",
        ["Input.SecureHeaders"] = "true",
        ["Input.Enabled"] = "true",
        ["Input.Certificate"] = "acme:le",
    };

    /// <summary>The same for a host that only sends visitors elsewhere.</summary>
    public static Dictionary<string, string> RedirectFields(string hostname, string target) =>
        new(HostFields(hostname)) { ["Input.BackendUrl"] = "", ["Input.RedirectTo"] = target, ["Input.RedirectKeepsPath"] = "true" };

    /// <summary>Adds a host and returns its page address.</summary>
    public static async Task<string> AddHostAsync(this HttpClient browser, string hostname)
    {
        var response = await browser.SubmitAsync("/hosts/new", HostFields(hostname));
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, await response.TextAsync());
        return response.Headers.Location!.ToString();
    }

    public static async Task<string> TextAsync(this HttpResponseMessage response) =>
        WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

    [GeneratedRegex("""name="__RequestVerificationToken" type="hidden" value="([^"]+)""")]
    private static partial Regex TokenPattern();
}
