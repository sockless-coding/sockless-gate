namespace Sockless.Gate.StackTests;

/// <summary>Settings that Gate hands to the other containers. These restart Traefik, so they don't run next to other checks.</summary>
[Collection(nameof(Disruptions))]
public sealed class ServiceChecks(Stack stack)
{
    private const string Token = "check-dns-token-0123456789";

    private static async Task RunningAsync(Browser admin) => await Stack.EventuallyAsync("Traefik runs with the latest settings", async () =>
        (await admin.GateAsync("/services")).All("section").Find(s => s.QuerySelector("h2")?.TextContent == "Traefik")?.QuerySelector(".badge")?.TextContent == "Running", TimeSpan.FromMinutes(2));

    private const string Bad = "00000000000000000000000000000bad";

    /// <summary>
    /// Gate checks what people enter, so settings that don't work have to be put in their place. It is stopped meanwhile,
    /// because it would correct them, perhaps before the other container has looked.
    /// </summary>
    private async Task WithBadVersionAsync(string service, string file, string content, Func<Task> check)
    {
        await stack.ComposeAsync("stop", "gate");
        try
        {
            await stack.ComposeAsync("run", "--rm", "--no-deps", "-T", "--entrypoint", "sh", "prepare", "-c",
                $"cd /{service}-settings && mkdir {Bad} && echo '{content}' > {Bad}/{file} && echo '{Bad} 0' > wanted.check && mv wanted.check wanted && chown -R 1654:1654 .");
            await check();
        }
        finally
        {
            await stack.ComposeAsync("start", "gate");
        }
    }

    private static Dictionary<string, string> Pebble(string challenge) => new()
    {
        ["Input.Authority"] = "other", ["Input.CaServer"] = "https://pebble:14000/dir", ["Input.CaCertificates"] = Stack.PebbleRoot,
        ["Input.Email"] = "you@example.com", ["Input.Challenge"] = challenge,
    };

    [Fact]
    public async Task Certificate_issuers_move_from_traefik_yml_to_Gate_and_keep_their_certificates()
    {
        var admin = await stack.AdminAsync();
        await Stack.EventuallyAsync("there is a certificate", async () => (await admin.OpenAsync("https://ready.example.com/")).Issuer.Contains("Pebble"));
        var before = (await admin.OpenAsync("https://ready.example.com/")).Thumbprint;

        foreach (var (name, challenge) in ((string, string)[])[("le", "Tls"), ("le-http", "Http")])
        {
            var row = (await admin.GateAsync("/issuers")).All("tbody tr").Find(r => r.QuerySelector("td .mono")?.TextContent == name)!;
            var page = await admin.SubmitAsync($"{Stack.GateUrl}{row.QuerySelector("a")!.GetAttribute("href")}", "Save issuer", Pebble(challenge));
            Assert.True(page.Url.AbsolutePath == "/issuers", page.Text);
        }

        await Stack.EventuallyAsync("Traefik restarted with them", async () =>
            (await stack.ComposeAsync("exec", "-T", "traefik", "cat", "/run/gate-settings/traefik.yml")).Contains("ca-le.pem"));
        await RunningAsync(admin);
        Assert.Contains("In use", (await admin.GateAsync("/services")).Text);
        await Stack.EventuallyAsync("sites are back", async () => await admin.StatusAsync("https://ready.example.com/") == 200);
        Assert.Equal(before, (await admin.OpenAsync("https://ready.example.com/")).Thumbprint);

        await admin.AddHostAsync("issued.example.com", new() { ["Input.Certificate"] = "acme:le-http" });
        await Stack.EventuallyAsync("a new certificate is issued", async () => (await admin.OpenAsync("https://issued.example.com/")).Issuer.Contains("Pebble"), TimeSpan.FromMinutes(2));

        // A DNS login reaches the provider's code in Traefik, but not its environment. The provider can't be reached here.
        await admin.SubmitAsync($"{Stack.GateUrl}/issuers/dns/loopia", "Save login",
            new() { ["Values[LOOPIA_API_USER]"] = "check@loopiaapi", ["Values[LOOPIA_API_PASSWORD]"] = Token });
        var added = await admin.SubmitAsync($"{Stack.GateUrl}/issuers/new", "Save issuer",
            new(Pebble("Dns")) { ["Input.Label"] = "DNS check", ["Input.Name"] = "dns-check", ["Input.DnsProvider"] = "loopia" });
        Assert.True(added.Url.AbsolutePath == "/issuers", added.Text);
        await Stack.EventuallyAsync("Traefik has the login", async () =>
            (await stack.ComposeAsync("exec", "-T", "traefik", "ls", "/run/gate-settings")).Contains("env-LOOPIA_API_PASSWORD"));
        await RunningAsync(admin);
        await admin.AddHostAsync("dns.example.com", new() { ["Input.Certificate"] = "acme:dns-check" });
        await Stack.EventuallyAsync("Gate shows why there is no certificate", async () =>
            (await admin.GateAsync("/issuers")).All("tbody tr").Exists(r => r.TextContent.Contains("DNS check") && r.TextContent.Contains("loopia:")), TimeSpan.FromMinutes(3));
        Assert.DoesNotContain("credentials information are missing", (await admin.GateAsync("/issuers")).Text);
        Assert.DoesNotContain(Token, await stack.ComposeAsync("exec", "-T", "traefik", "sh", "-c", "cat /proc/[0-9]*/environ 2>/dev/null; true"));
        Assert.DoesNotContain(Token, await stack.ComposeAsync("logs", "--no-log-prefix", "gate", "traefik"));
    }

    [Fact]
    public async Task A_firewall_rule_made_in_Gate_refuses_requests_on_its_host_only()
    {
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync("guarded.example.com");
        await admin.AddHostAsync("open.example.com");
        foreach (var name in (string[])["guarded", "open"])
            await Stack.EventuallyAsync($"{name} is served", async () => await admin.StatusAsync($"https://{name}.example.com/old-admin") == 200);

        var saved = await admin.SubmitAsync($"{Stack.GateUrl}/firewall-rules/new", "Save rule", new()
        {
            ["Input.Name"] = "Old admin page", ["Input.Conditions[0].Match"] = "StartsWith", ["Input.Conditions[0].Value"] = "/old-admin", ["Input.HostIds"] = host["/hosts/".Length..],
        });
        Assert.True(saved.Url.AbsolutePath == "/firewall-rules", saved.Text);
        await Stack.EventuallyAsync("the rule works", async () => await admin.StatusAsync("https://guarded.example.com/Old-Admin/x") == 403, TimeSpan.FromMinutes(2));
        await Stack.EventuallyAsync("the rest is served", async () => await admin.StatusAsync("https://guarded.example.com/") == 200);
        Assert.Equal(200, await admin.StatusAsync("https://open.example.com/old-admin"));
        Assert.Equal(403, await admin.StatusAsync("https://open.example.com/.env")); // the normal rules are still there
        await Stack.EventuallyAsync("the blocked request names the rule", async () =>
            (await admin.GateAsync("/blocked")).All("tbody tr").Exists(r => r.TextContent.Contains("/Old-Admin/x") && r.TextContent.Contains("Old admin page (your own rule)")));

        await WithBadVersionAsync("crowdsec", "custom-bad.yaml", "name: [", () => Stack.EventuallyAsync("CrowdSec refused it", async () =>
            (await stack.ComposeAsync("logs", "--no-log-prefix", "crowdsec")).Contains($"refused rules {Bad}"), TimeSpan.FromMinutes(1)));
        Assert.Equal(403, await admin.StatusAsync("https://guarded.example.com/old-admin"));

        // The rules survive a restart of CrowdSec.
        await stack.ComposeAsync("restart", "crowdsec");
        await Stack.EventuallyAsync("the rule works after a restart", async () => await admin.StatusAsync("https://guarded.example.com/old-admin") == 403 &&
            await admin.StatusAsync("https://guarded.example.com/") == 200, TimeSpan.FromMinutes(3));
    }

    [Fact]
    public async Task Settings_that_stop_Traefik_are_undone()
    {
        var admin = await stack.AdminAsync();
        await WithBadVersionAsync("traefik", "resolvers.yml", "certificatesResolvers: [", () => Stack.EventuallyAsync("Traefik went back", async () =>
            (await stack.ComposeAsync("logs", "--no-log-prefix", "traefik")).Contains($"version {Bad} doesn't work, going back"), TimeSpan.FromMinutes(2)));
        await Stack.EventuallyAsync("sites are back", async () => await admin.StatusAsync("https://ready.example.com/") == 200);
        await RunningAsync(admin);

        // A restart by hand works too, and through it the container itself stays.
        var container = await stack.ComposeAsync("ps", "-q", "traefik");
        Task<string> LastRestartAsync() => stack.ComposeAsync("exec", "-T", "traefik", "grep", "^request=", "/gate/status/status");
        var before = await LastRestartAsync();
        await admin.SubmitAsync($"{Stack.GateUrl}/services", "Restart Traefik");
        // Until the script sees the request, everything still looks fine, and the restart would hit the next check.
        await Stack.EventuallyAsync("Traefik was restarted", async () => await LastRestartAsync() != before);
        await Stack.EventuallyAsync("sites are back", async () => await admin.StatusAsync("https://ready.example.com/") == 200);
        await RunningAsync(admin);
        Assert.Equal(container, await stack.ComposeAsync("ps", "-q", "traefik"));
    }
}
