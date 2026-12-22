namespace Sockless.Gate.StackTests;

[CollectionDefinition(nameof(Disruptions), DisableParallelization = true)]
public sealed class Disruptions;

/// <summary>These stop parts of the installation, so they run one at a time and not next to the others.</summary>
[Collection(nameof(Disruptions))]
public sealed class DisruptionChecks(Stack stack)
{
    [Fact]
    public async Task While_CrowdSec_is_down_each_host_does_what_it_was_told()
    {
        var admin = await stack.AdminAsync();
        await admin.AddHostAsync("blocks.example.com");
        await admin.AddHostAsync("serves.example.com", new() { ["Input.CrowdSecOutage"] = "Serve" });
        foreach (var name in (string[])["blocks", "serves"])
            await Stack.EventuallyAsync($"{name} is served", async () => await admin.StatusAsync($"https://{name}.example.com/") == 200);

        await stack.ComposeAsync("stop", "crowdsec");
        try
        {
            await Stack.EventuallyAsync("the first host blocks", async () => await admin.StatusAsync("https://blocks.example.com/") == 429);
            Assert.Equal(200, await admin.StatusAsync("https://serves.example.com/"));
            Assert.Contains("can't be reached", (await admin.GateAsync("/bans")).Text);
            await Stack.EventuallyAsync("Gate notices", async () => (await admin.GateAsync("/alerts")).Text.Contains("CrowdSec is down"), TimeSpan.FromMinutes(2));
        }
        finally
        {
            await stack.ComposeAsync("start", "crowdsec");
        }

        await Stack.EventuallyAsync("the firewall is back", async () => await admin.StatusAsync("https://serves.example.com/.env") == 403 &&
            await admin.StatusAsync("https://blocks.example.com/") == 200, TimeSpan.FromMinutes(3));
    }

    [Fact]
    public async Task Gate_notices_a_backend_that_is_down_and_nobody_gets_past_the_firewall_through_the_check()
    {
        var admin = await stack.AdminAsync();
        await admin.AddHostAsync("fragile.example.com", new() { ["Input.BackendUrl"] = "http://fragile" });
        await Stack.EventuallyAsync("the site is served", async () => await admin.StatusAsync("https://fragile.example.com/") == 200);

        var config = await stack.ComposeAsync("exec", "-T", "traefik", "wget", "-qO-", "--header", "Host: traefik", "http://127.0.0.1:8081/api/tcp/routers");
        var name = System.Text.RegularExpressions.Regex.Match(config, "check-[0-9a-f]{16}\\.invalid").Value;
        Assert.NotEqual("", name);
        Task<string> AskAsync(string port) => stack.ComposeAsync("exec", "-T", "swede", "sh", "-c",
            $"curl -sSk -o /dev/null -w '%{{http_code}}' --max-time 10 --connect-to ::traefik:{port} https://{name}/ 2>&1 || true");
        // The backend speaks plain HTTP, so reaching it would give "wrong version number" instead.
        Assert.Contains("unexpected eof", await AskAsync("8081"));
        Assert.Contains("404", await AskAsync("443"));

        await stack.ComposeAsync("stop", "-t", "1", "fragile");
        try
        {
            await Stack.EventuallyAsync("Gate notices", async () => (await admin.GateAsync("/alerts")).Text.Contains("The backend of fragile doesn't answer"), TimeSpan.FromMinutes(4));
            Assert.Equal(200, await admin.StatusAsync("https://ready.example.com/"));
        }
        finally
        {
            await stack.ComposeAsync("start", "fragile");
        }

        // Its own service has no check, so it is back at once and doesn't wait for one.
        await Stack.EventuallyAsync("the site is back", async () => await admin.StatusAsync("https://fragile.example.com/") == 200, TimeSpan.FromSeconds(15));
    }

    [Fact]
    public async Task Sites_stay_up_while_Gate_or_its_database_is_down()
    {
        // Traefik asks every 5 seconds, so this covers at least two answers it can't use.
        async Task StaysUpAsync()
        {
            var until = DateTime.UtcNow.AddSeconds(12);
            while (DateTime.UtcNow < until)
            {
                Assert.Equal(200, await stack.Browser().StatusAsync("https://ready.example.com/"));
                await Task.Delay(500, TestContext.Current.CancellationToken);
            }
        }

        try
        {
            await stack.ComposeAsync("stop", "gate", "db");
            await StaysUpAsync();

            // Without its database, Gate has to answer with an error and not with an empty config.
            var since = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
            await stack.ComposeAsync("up", "-d", "--no-deps", "gate"); // "start" would start the database too
            await Stack.EventuallyAsync("Gate runs without its database", async () =>
                (await stack.ComposeAsync("logs", "--no-log-prefix", "--since", since, "gate")).Contains("Database is not ready"));
            await StaysUpAsync();
        }
        finally
        {
            await stack.ComposeAsync("start", "db", "gate");
        }

        await Stack.EventuallyAsync("Gate is back", async () => await stack.Browser().StatusAsync($"{Stack.GateUrl}/sign-in") == 200);
    }

    [Fact]
    public async Task Local_accounts_work_while_the_domain_and_the_provider_are_down()
    {
        await stack.ComposeAsync("stop", "-t", "5", "domain", "keycloak");
        try
        {
            Assert.Contains("can't be reached", (await Stack.SignInAsync(stack.Browser(), "adam")).Alert);
            await stack.AdminAsync();
        }
        finally
        {
            await stack.ComposeAsync("start", "domain", "keycloak");
        }
    }

    [Fact]
    public async Task Blocked_requests_are_counted_across_a_rotation_of_the_log()
    {
        var admin = await stack.AdminAsync();
        Assert.Equal(403, await admin.StatusAsync("https://ready.example.com/before-rotation/.env"));
        await stack.ComposeAsync("exec", "-T", "traefik", "touch", "-d", "2020-01-01 00:00:00", "/var/log/traefik/.rotated");
        await Stack.EventuallyAsync("the log is rotated", async () =>
            (await stack.ComposeAsync("logs", "--no-log-prefix", "traefik")).Contains("rotated /var/log/traefik/access.log"));
        Assert.Equal(403, await admin.StatusAsync("https://ready.example.com/after-rotation/.env"));

        await Stack.EventuallyAsync("both are listed", async () =>
            (await admin.GateAsync("/blocked")).Text is var text && text.Contains("/before-rotation/.env") && text.Contains("/after-rotation/.env"));
    }

    [Fact]
    public async Task A_backup_brings_back_hosts_settings_and_sign_in()
    {
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync("kept.example.com");
        await Stack.EventuallyAsync("the site is served", async () => await admin.StatusAsync("https://kept.example.com/") == 200);

        var file = (await stack.ScriptAsync("backup.sh")).Split(' ', '\n').First(word => word.EndsWith(".tar.gz", StringComparison.Ordinal));
        Assert.Contains("Last backup:", (await admin.GateAsync("/alerts")).Text);
        await admin.SubmitAsync($"{Stack.GateUrl}{host}/delete", "Delete kept");
        await admin.AddHostAsync("later.example.com");
        await Stack.EventuallyAsync("the new site replaced the old one", async () =>
            await admin.StatusAsync("https://kept.example.com/") == 404 && await admin.StatusAsync("https://later.example.com/") == 200);

        await stack.ScriptAsync("restore.sh", "--yes", file);
        await Stack.EventuallyAsync("the old site is back", async () => await admin.StatusAsync("https://kept.example.com/") == 200, TimeSpan.FromMinutes(3));
        Assert.Equal(404, await admin.StatusAsync("https://later.example.com/"));

        // The extra compose file is still in use, and the old password works.
        Assert.Contains("Example login", (await stack.Browser().GateAsync("/sign-in")).Text);
        admin = await stack.AdminAsync();
        Assert.Contains("kept.example.com", (await admin.GateAsync("/hosts")).Text);

        // The database in the backup is from before the script recorded it. Without this, a restore would cause an alert.
        Assert.Contains("Last backup:", (await admin.GateAsync("/alerts")).Text);
    }
}
