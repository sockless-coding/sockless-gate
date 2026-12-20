using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

[assembly: AssemblyFixture(typeof(Sockless.Gate.StackTests.Stack))]

namespace Sockless.Gate.StackTests;

/// <summary>
/// The complete installation from deploy/, started once for all checks in a copy under .local/stack-checks. Only what
/// can't work on a test machine is changed: the certificate authority, and which addresses count as LAN.
/// </summary>
public sealed class Stack : IAsyncLifetime
{
    public const string GateHost = "gate.example.com", LoginHost = "login.example.com";
    public const string ConfigKey = "check-config-key-0123456789", Password = "correct horse battery";
    /// <summary>The admin page has a port of its own. Browser leads it to the one that is free on this machine.</summary>
    public const string GateUrl = $"https://{GateHost}:8444";
    public const string AdminAuthority = "Check admin CA";
    private const string SetupCode = "check-setup-code-01";

    private static readonly string Root = Path.GetFullPath(Path.Combine(SourceDirectory(), "..", ".."));
    public static string PebbleRoot => File.ReadAllText(Path.Combine(Root, "dev", "pebble-root.pem"));
    private static readonly string Folder = Path.Combine(Root, ".local", "stack-checks");
    private readonly int _http = FreePort(), _https = FreePort(), _admin = FreePort(), _keycloak = FreePort();

    public async ValueTask InitializeAsync()
    {
        await RemoveAsync(); // left over when an earlier run was interrupted
        await PrepareAsync();
        try
        {
            // CrowdSec and Keycloak need the longest to start, so they do that while the image is built.
            var build = RunAsync("docker", ["build", "-q", "-t", "sockless-gate:check", "-f", Path.Combine(Root, "deploy", "Dockerfile"), Root], TimeSpan.FromMinutes(10));
            var domain = RunAsync("docker", ["build", "-q", "-t", "sockless-gate-domain:check", "-f", Path.Combine(SourceDirectory(), "domain.Dockerfile"), SourceDirectory()], TimeSpan.FromMinutes(5));
            await Task.WhenAll(build, domain, ComposeAsync("up", "-d", "--quiet-pull", "crowdsec", "keycloak", "db", "pebble", "whoami", "swede", "american", "attacker"));
            await ComposeAsync("up", "-d", "--quiet-pull");
            await EventuallyAsync("Gate answers", async () => await Browser().StatusAsync($"{GateUrl}/setup") == 200, TimeSpan.FromMinutes(3));

            var admin = Browser();
            await admin.SubmitAsync($"{GateUrl}/setup", "Create administrator",
                new() { ["Input.Code"] = SetupCode, ["Input.UserName"] = "admin", ["Input.Password"] = Password });

            // For the admin page itself, see CertificateChecks. Choosing it right away keeps the issuer from being asked first.
            using (var key = RSA.Create(2048))
            using (var authority = TestCertificates.Authority(AdminAuthority, key))
            {
                var (certificate, privateKey) = TestCertificates.Issue(authority, GateHost);
                await admin.SubmitAsync($"{GateUrl}/certificates/new", "Save certificate", new() { ["Input.Name"] = "Admin page", ["Input.AssignToCoveredHosts"] = "true" },
                    [("Input.Files", "gate.crt", certificate), ("Input.Files", "gate.key", privateKey)]);
            }

            // Traefik asks less and less often until there is a first host, and the firewall has to download its rules.
            await admin.AddHostAsync("ready.example.com");
            await EventuallyAsync("the first site is served", async () => await Browser().StatusAsync("https://ready.example.com/") == 200, TimeSpan.FromMinutes(4));
            await EventuallyAsync("the firewall works", async () => await Browser().StatusAsync("https://ready.example.com/.env") == 403, TimeSpan.FromMinutes(2));
        }
        catch
        {
            await DisposeAsync();
            throw;
        }
    }

    /// <summary>Saves the logs, then removes everything. Set KEEP_STACK=1 to look around afterwards.</summary>
    public async ValueTask DisposeAsync()
    {
        await File.WriteAllTextAsync(Path.Combine(Folder, "..", "stack-checks.log"), await ComposeAsync("logs", "--no-color", "--timestamps"));
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("KEEP_STACK")))
            await RemoveAsync();
    }

    public Browser Browser() => new(_http, _https, _admin, _keycloak);

    public static Task<Page> SignInAsync(Browser browser, string name, string password = Password) =>
        browser.SubmitAsync($"{GateUrl}/sign-in", "Sign in", new() { ["Input.UserName"] = name, ["Input.Password"] = password });

    public async Task<Browser> AdminAsync()
    {
        var browser = Browser();
        var page = await SignInAsync(browser, "admin");
        Assert.Equal("/overview", page.Url.AbsolutePath);
        return browser;
    }

    /// <summary>A request from one of the visitor containers in check.yaml. Returns the status, or 0 without an answer.</summary>
    public async Task<int> VisitAsync(string visitor, string url, params string[] headers) => int.Parse(await ComposeAsync(
    [
        "exec", "-T", visitor, "sh", "-c", "curl -sk -o /dev/null -w '%{http_code}' --max-time 20 --connect-to ::traefik: \"$@\" || true", "curl",
        .. headers.SelectMany(h => (string[])["-H", h]), url,
    ]));

    public Task<string> ComposeAsync(params string[] arguments) => RunAsync("docker", ["compose", .. arguments], TimeSpan.FromMinutes(10));

    /// <summary>Runs one of the scripts in deploy/, as an administrator would.</summary>
    public async Task<string> ScriptAsync(string script, params string[] arguments) =>
        await RunAsync(OperatingSystem.IsWindows() ? await GitBashAsync() : "bash", [script, .. arguments], TimeSpan.FromMinutes(5));

    public static async Task EventuallyAsync(string what, Func<Task<bool>> check, TimeSpan? within = null)
    {
        var limit = within ?? TimeSpan.FromSeconds(60);
        var watch = Stopwatch.StartNew();
        Exception? last = null;
        while (watch.Elapsed < limit)
        {
            try
            {
                if (await check())
                    return;
                last = null;
            }
            catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !TestContext.Current.CancellationToken.IsCancellationRequested))
            {
                last = e;
            }

            await Task.Delay(500, TestContext.Current.CancellationToken);
        }

        Assert.Fail($"Waited {limit.TotalSeconds:0} seconds in vain until {what}. {last?.Message}");
    }

    private static async Task RemoveAsync()
    {
        if (File.Exists(Path.Combine(Folder, ".env")))
            await RunAsync("docker", ["compose", "down", "-v", "--remove-orphans", "-t", "5"], TimeSpan.FromMinutes(3));
        if (Directory.Exists(Folder))
            Directory.Delete(Folder, recursive: true);
    }

    private async Task PrepareAsync()
    {
        // Only files Git knows: the deploy folder of a real installation also has passwords, keys and backups.
        var files = await RunAsync("git", ["-C", Root, "ls-files", "--cached", "--others", "--exclude-standard", "deploy"], TimeSpan.FromMinutes(1));
        foreach (var file in files.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var target = Path.Combine(Folder, file["deploy/".Length..]);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(Path.Combine(Root, file), target);
        }

        File.Copy(Path.Combine(SourceDirectory(), "check.yaml"), Path.Combine(Folder, "check.yaml"));
        File.Copy(Path.Combine(Root, "dev", "pebble-root.pem"), Path.Combine(Folder, "pebble-root.pem"));

        // As in an installation from before Gate managed certificate issuers. ServiceChecks takes them over.
        const string Resolvers = """
            certificatesResolvers:
              le:
                acme: { email: you@example.com, storage: /acme/acme.json, caServer: "https://pebble:14000/dir", caCertificates: [/pebble-root.pem], tlsChallenge: {} }
              le-http:
                acme: { email: you@example.com, storage: /acme/acme-http.json, caServer: "https://pebble:14000/dir", caCertificates: [/pebble-root.pem], httpChallenge: { entryPoint: web } }


            """;
        var traefik = await ReadAsync("traefik/traefik.example.yml");
        traefik = Change(traefik, "<TRAEFIK_CONFIG_KEY from .env>", ConfigKey);
        traefik = Change(traefik, "experimental:\n", $"{Resolvers.ReplaceLineEndings("\n")}experimental:\n");
        Write("traefik/traefik.yml", traefik);

        // This machine reaches Traefik through a Docker network, which has to count as LAN.
        var middlewares = await ReadAsync("traefik/dynamic/middlewares.yml");
        Write("traefik/dynamic/middlewares.yml", Change(middlewares, "\"10.0.0.0/8\"]", "\"10.0.0.0/8\", \"172.16.0.0/12\"]"));

        PrepareSignIn();
        Write("secrets/bouncer_key", "check-bouncer-key");
        Write(".env", $"""
            COMPOSE_PROJECT_NAME=sockless-gate-check
            COMPOSE_FILE=compose.yaml:compose.oidc.yaml:compose.ad.yaml:check.yaml
            GATE_HOSTNAME={GateHost}
            HTTP_PORT=127.0.0.1:{_http}
            HTTPS_PORT=127.0.0.1:{_https}
            GATE_ADDRESS=127.0.0.1
            GATE_PORT={_admin}
            KEYCLOAK_PORT={_keycloak}
            DB_PASSWORD=check-db-password
            TRAEFIK_CONFIG_KEY={ConfigKey}
            CROWDSEC_BOUNCER_KEY=check-bouncer-key
            CROWDSEC_PASSWORD=check-crowdsec-password
            GATE_SETUP_CODE={SetupCode}
            OIDC_AUTHORITY=https://{LoginHost}:8443/realms/main
            OIDC_CLIENT_ID=sockless-gate
            OIDC_CLIENT_SECRET=check-client-secret
            OIDC_LABEL=Example login
            OIDC_ADMIN_GROUP=gate-admins
            OIDC_OPERATOR_GROUP=gate-operators
            AD_DOMAIN=corp.example.com
            AD_SERVERS=dc0.corp.example.com dc1.corp.example.com
            AD_LABEL=Example domain
            AD_ADMIN_GROUP=gate-admins
            AD_OPERATOR_GROUP=gate-operators

            """);
    }

    private static void PrepareSignIn()
    {
        using var caKey = RSA.Create(2048);
        using var ca = TestCertificates.Authority("Check company CA", caKey);
        var (certificate, key) = TestCertificates.Issue(ca, LoginHost);
        Write("secrets/ca/company-ca.crt", ca.ExportCertificatePem());
        Write("keycloak/server.crt", certificate);
        Write("keycloak/server.key", key);

        (certificate, key) = TestCertificates.Issue(ca, "dc1.corp.example.com");
        Write("domain/ca.crt", ca.ExportCertificatePem());
        Write("domain/server.crt", certificate);
        Write("domain/server.key", key);

        object User(string name, params string[] groups) => new
        {
            username = name, enabled = true, email = $"{name}@example.com", emailVerified = true, firstName = name, lastName = "Check", groups,
            credentials = new[] { new { type = "password", value = Password, temporary = false } },
        };
        var groupsMapper = new
        {
            name = "groups", protocol = "openid-connect", protocolMapper = "oidc-group-membership-mapper",
            config = new Dictionary<string, string> { ["full.path"] = "false", ["claim.name"] = "groups", ["id.token.claim"] = "true" },
        };
        var client = new
        {
            clientId = "sockless-gate", secret = "check-client-secret", publicClient = false, standardFlowEnabled = true,
            redirectUris = new[] { $"{GateUrl}/signin-oidc" }, protocolMappers = new[] { groupsMapper },
        };
        Write("keycloak/realm.json", JsonSerializer.Serialize(new
        {
            realm = "main", enabled = true,
            groups = new[] { new { name = "gate-admins" }, new { name = "gate-operators" } },
            users = new[] { User("anna", "/gate-admins"), User("olof", "/gate-operators"), User("nobody") },
            clients = new[] { client },
        }));
    }

    private static async Task<string> ReadAsync(string path) => (await File.ReadAllTextAsync(Path.Combine(Folder, path))).ReplaceLineEndings("\n");

    private static void Write(string path, string text)
    {
        var target = Path.Combine(Folder, path);
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        File.WriteAllText(target, text.ReplaceLineEndings("\n"));
    }

    private static string Change(string text, string old, string replacement) => text.Contains(old, StringComparison.Ordinal)
        ? text.Replace(old, replacement) : throw new InvalidOperationException($"Stack.cs no longer matches the files in deploy: '{old}' was not found.");

    private static async Task<string> RunAsync(string program, string[] arguments, TimeSpan limit)
    {
        var start = new ProcessStartInfo(program, arguments)
        {
            RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, UseShellExecute = false,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = Directory.Exists(Folder) ? Folder : Root,
        };
        start.Environment["COMPOSE_PATH_SEPARATOR"] = ":"; // Windows would expect ; in COMPOSE_FILE
        start.Environment["MSYS_NO_PATHCONV"] = "1";       // Git Bash would change paths meant for containers

        using var process = Process.Start(start)!;
        process.StandardInput.Close();
        var (output, errors) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
        using var timeout = new CancellationTokenSource(limit);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw new InvalidOperationException($"{program} {string.Join(' ', arguments)} took longer than {limit}.");
        }

        return process.ExitCode == 0 ? await output
            : throw new InvalidOperationException($"{program} {string.Join(' ', arguments)} failed with {process.ExitCode}: {await errors}{await output}");
    }

    /// <summary>The bash on the path can be the one of WSL, which sees neither these paths nor this Docker.</summary>
    private static async Task<string> GitBashAsync()
    {
        var directory = new DirectoryInfo((await RunAsync("git", ["--exec-path"], TimeSpan.FromMinutes(1))).Trim());
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "bin", "bash.exe")))
            directory = directory.Parent;
        return Path.Combine((directory ?? throw new InvalidOperationException("Git Bash was not found.")).FullName, "bin", "bash.exe");
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static string SourceDirectory([CallerFilePath] string path = "") => Path.GetDirectoryName(path)!;
}

public static class TestCertificates
{
    public static X509Certificate2 Authority(string name, RSA key)
    {
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    public static (string Certificate, string Key) Issue(X509Certificate2 authority, string hostname)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={hostname}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(hostname);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var certificate = request.Create(authority, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(20), RandomNumberGenerator.GetBytes(12));
        return (certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }
}
