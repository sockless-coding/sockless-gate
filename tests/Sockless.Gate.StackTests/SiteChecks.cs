using System.Security.Cryptography;

namespace Sockless.Gate.StackTests;

// The classes in this file run at the same time, so every check uses hosts of its own.

public sealed class SiteChecks(Stack stack)
{
    [Fact]
    public async Task A_host_is_served_with_a_certificate_and_headers_until_it_is_deleted()
    {
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync("wiki.example.com");
        await Stack.EventuallyAsync("the site is served", async () => await admin.StatusAsync("https://wiki.example.com/") == 200);

        var plain = await admin.GetAsync("http://wiki.example.com/page");
        Assert.Equal("https://wiki.example.com/page", plain.Headers.Location?.ToString());

        await Stack.EventuallyAsync("the test authority issued a certificate", async () => (await admin.OpenAsync("https://wiki.example.com/")).Issuer.Contains("Pebble"));
        var page = await admin.OpenAsync("https://wiki.example.com/");
        Assert.Contains("max-age", page.Response.Headers.GetValues("Strict-Transport-Security").Single());
        Assert.Contains("X-Forwarded-Proto: https", page.Text);
        await Stack.EventuallyAsync("Gate shows the host as working", async () =>
            (await admin.GateAsync("/hosts")).All("tbody tr").Exists(r => r.TextContent.Contains("wiki.example.com") && r.QuerySelector("td:nth-child(6) .badge.success") is not null));

        await admin.SubmitAsync($"{Stack.GateUrl}{host}/delete", "Delete wiki");
        await Stack.EventuallyAsync("the site is gone", async () => await admin.StatusAsync("https://wiki.example.com/") == 404);
    }

    [Fact]
    public async Task A_redirect_sends_visitors_on_and_is_still_protected()
    {
        var admin = await stack.AdminAsync();
        await admin.AddHostAsync("old.example.com", new() { ["Input.BackendUrl"] = "", ["Input.RedirectTo"] = "https://ready.example.com/base" });
        await Stack.EventuallyAsync("the host redirects", async () => await admin.StatusAsync("https://old.example.com/") == 302);
        var moved = await admin.GetAsync("https://old.example.com/page?x=1&y=$1");
        Assert.Equal("https://ready.example.com/base/page?x=1&y=$1", moved.Headers.Location?.ToString());
        Assert.Equal(403, await admin.StatusAsync("https://old.example.com/.env"));
        await Stack.EventuallyAsync("Gate shows the host as working", async () =>
            (await admin.GateAsync("/hosts")).All("tbody tr").Exists(r => r.TextContent.Contains("old.example.com") && r.QuerySelector("td:nth-child(6) .badge.success") is not null));
    }

    [Fact]
    public async Task A_sign_in_path_takes_only_a_few_requests_per_minute()
    {
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync("limited.example.com");
        await admin.SubmitAsync($"{Stack.GateUrl}{host}/routes/new", "Save route", new() { ["Input.PathPrefix"] = "/login", ["Input.RateLimit"] = "SignIn" });
        await Stack.EventuallyAsync("the path has its limit", async () =>
        {
            for (var i = 0; i < 12; i++)
                if (await admin.StatusAsync("https://limited.example.com/login") == 429)
                    return true;
            return false;
        });
        Assert.Equal(200, await admin.StatusAsync("https://limited.example.com/")); // the rest of the site is not affected
        Assert.Equal(200, await stack.VisitAsync("swede", "https://limited.example.com/login")); // nor is another visitor
        await Stack.EventuallyAsync("the statistics know why", async () =>
            (await admin.GateAsync("/blocked")).All("tbody tr").Exists(r => r.TextContent.Contains("/login") && r.TextContent.Contains("Too many requests")));
    }

    [Fact]
    public async Task In_maintenance_only_the_LAN_gets_through()
    {
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync("works.example.com", new() { ["Input.Maintenance"] = "true" });
        await Stack.EventuallyAsync("the LAN gets through", async () => await admin.StatusAsync("https://works.example.com/") == 200);
        Assert.Equal(503, await stack.VisitAsync("swede", "https://works.example.com/"));
        Assert.Equal(503, await stack.VisitAsync("swede", "https://works.example.com/", "X-Real-Ip: 192.168.1.10", "X-Forwarded-For: 192.168.1.10"));
        Assert.Contains("Back soon", await stack.ComposeAsync("exec", "-T", "swede", "curl", "-sk", "--connect-to", "::traefik:", "https://works.example.com/any/page"));

        await admin.SubmitAsync($"{Stack.GateUrl}{host}/edit", "Save changes", new() { ["Input.Maintenance"] = "false" });
        await Stack.EventuallyAsync("everyone gets through", async () => await stack.VisitAsync("swede", "https://works.example.com/") == 200);
        await Stack.EventuallyAsync("it doesn't count as an error", async () =>
            (await admin.GateAsync(host.Replace("/hosts/", "/overview/"))).All(".stat") is [var requests, _, var errors, ..] &&
            requests.QuerySelector("strong")!.TextContent != "0" && errors.QuerySelector("strong")!.TextContent == "0");
    }

    [Fact]
    public async Task A_site_opens_for_a_while_and_closes_by_itself()
    {
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync("briefly.example.com", new() { ["Input.AccessPolicyId"] = "00000000-0000-0000-0000-000000000002" });
        await Stack.EventuallyAsync("the LAN gets in", async () => await admin.StatusAsync("https://briefly.example.com/") == 200);
        Assert.Equal(403, await stack.VisitAsync("swede", "https://briefly.example.com/"));

        await admin.SubmitAsync($"{Stack.GateUrl}{host}/temporary", "Change access", new() { ["Input.TemporaryPolicyId"] = "00000000-0000-0000-0000-000000000001", ["Input.Hours"] = "1" });
        await Stack.EventuallyAsync("everyone gets in", async () => await stack.VisitAsync("swede", "https://briefly.example.com/") == 200);
        Assert.Equal(403, await stack.VisitAsync("swede", "https://briefly.example.com/.env")); // the firewall stays on

        // Instead of waiting for an hour.
        await stack.ComposeAsync("exec", "-T", "db", "psql", "-U", "gate", "-c", "UPDATE \"Hosts\" SET \"TemporaryPolicyUntil\" = now() WHERE \"TemporaryPolicyId\" IS NOT NULL");
        await Stack.EventuallyAsync("it is closed again", async () => await stack.VisitAsync("swede", "https://briefly.example.com/") == 403);
        Assert.Equal(200, await admin.StatusAsync("https://briefly.example.com/"));
    }

    [Fact]
    public async Task A_sign_in_service_decides_who_gets_in()
    {
        var admin = await stack.AdminAsync();
        async Task<string> ServiceAsync(string name, string address)
        {
            await admin.SubmitAsync($"{Stack.GateUrl}/sign-in-services/new", "Save service", new() { ["Input.Name"] = name, ["Input.Address"] = address, ["Input.ResponseHeaders"] = "Remote-User" });
            return (await admin.GateAsync("/hosts/new")).All("option").Single(o => o.TextContent == name).GetAttribute("value")!;
        }

        // The test site stands in for the service. It agrees to everything, except at /health, which answers with the status it is given.
        await stack.ComposeAsync("exec", "-T", "traefik", "wget", "-q", "-O-", "--post-data", "401", "http://whoami/health");
        var refuses = await ServiceAsync("Refuses", "http://whoami/health");
        var agrees = await ServiceAsync("Agrees", "http://whoami/");
        var host = await admin.AddHostAsync("closed.example.com", new() { ["Input.SignInServiceId"] = refuses });
        await admin.SubmitAsync($"{Stack.GateUrl}{host}/routes/new", "Save route", new() { ["Input.PathPrefix"] = "/open", ["Input.SkipSignIn"] = "true" });
        await admin.AddHostAsync("agreed.example.com", new() { ["Input.SignInServiceId"] = agrees });
        await Stack.EventuallyAsync("the sites are served", async () =>
            await admin.StatusAsync("https://closed.example.com/open") == 200 && await admin.StatusAsync("https://agreed.example.com/") == 200);
        Assert.Equal(401, await admin.StatusAsync("https://closed.example.com/"));

        // Nobody can claim to be signed in, whichever way the header is spelled.
        foreach (var url in (string[])["https://agreed.example.com/", "https://closed.example.com/open"])
        {
            var seen = await stack.ComposeAsync("exec", "-T", "swede", "curl", "-sk", "--connect-to", "::traefik:",
                "-H", "Remote-User: impostor", "-H", "Remote_User: impostor", "-H", "remote.user: impostor", "-H", "Other: visible", url);
            Assert.Contains("visible", seen);
            Assert.DoesNotContain("impostor", seen);
        }
    }

    [Fact]
    public async Task Gate_itself_is_only_reachable_where_it_should_be()
    {
        var browser = stack.Browser();
        (string, string) key = ("X-Gate-Key", Stack.ConfigKey);
        Assert.Equal(404, await browser.StatusAsync($"{Stack.GateUrl}/traefik/config", key));
        Assert.Equal(404, await browser.StatusAsync("https://unknown.example.com/", key));
        Assert.Equal(404, await browser.StatusAsync("https://traefik/api/http/routers"));

        // ASP.NET Core ignores case in addresses, and Traefik doesn't.
        foreach (var path in (string[])["/Traefik/Config", "/TRAEFIK/config", "/%74raefik/config", "//traefik/config", "/traefik%2Fconfig", "/traefik/config/"])
            Assert.Equal(404, await browser.StatusAsync($"{Stack.GateUrl}{path}", key));

        Assert.Equal(200, await browser.StatusAsync($"{Stack.GateUrl}/sign-in"));
        Assert.Equal(403, await stack.VisitAsync("swede", $"{Stack.GateUrl}/sign-in"));
        Assert.Equal(403, await stack.VisitAsync("swede", $"{Stack.GateUrl}/sign-in", "X-Forwarded-For: 192.168.1.10", "X-Real-Ip: 192.168.1.10"));

        // The port for public sites knows nothing about Gate, not even for the LAN. The other way round, Gate's own port
        // serves no sites.
        Assert.Equal(404, await browser.StatusAsync($"https://{Stack.GateHost}/sign-in"));
        Assert.Equal(404, await stack.VisitAsync("swede", $"https://{Stack.GateHost}/sign-in"));
        Assert.Equal(200, await browser.StatusAsync("https://ready.example.com/"));
        Assert.Equal(404, await browser.StatusAsync("https://ready.example.com:8444/"));
    }

    [Fact]
    public async Task Policies_look_at_the_real_address()
    {
        var admin = await stack.AdminAsync();
        await admin.SubmitAsync($"{Stack.GateUrl}/policies/new", "Save policy", new() { ["Input.Name"] = "Only Sweden", ["Input.Countries"] = "SE" });
        var sweden = (await admin.GateAsync("/hosts/new")).All("option").Single(o => o.TextContent.StartsWith("Only Sweden")).GetAttribute("value")!;
        await admin.AddHostAsync("geo.example.com", new() { ["Input.AccessPolicyId"] = sweden });
        await admin.AddHostAsync("lan.example.com", new() { ["Input.AccessPolicyId"] = "00000000-0000-0000-0000-000000000002" });

        await Stack.EventuallyAsync("Sweden gets in", async () => await stack.VisitAsync("swede", "https://geo.example.com/") == 200);
        await Stack.EventuallyAsync("the LAN gets in", async () => await admin.StatusAsync("https://lan.example.com/") == 200);
        Assert.Equal(200, await admin.StatusAsync("https://geo.example.com/"));
        Assert.Equal(403, await stack.VisitAsync("american", "https://geo.example.com/"));
        Assert.Equal(403, await stack.VisitAsync("swede", "https://lan.example.com/"));

        // Claiming another address doesn't help.
        Assert.Equal(403, await stack.VisitAsync("american", "https://geo.example.com/", "X-Real-Ip: 130.237.28.5", "X-Forwarded-For: 130.237.28.5", "X-IPCountry: SE"));
        Assert.Equal(403, await stack.VisitAsync("swede", "https://lan.example.com/", "X-Real-Ip: 192.168.1.10", "X-Forwarded-For: 192.168.1.10"));

        await Stack.EventuallyAsync("the statistics know why", async () =>
        {
            var blocked = (await admin.GateAsync("/blocked")).All("tbody tr").ConvertAll(r => r.TextContent);
            return blocked.Exists(r => r.Contains("geo") && r.Contains("United States") && r.Contains("12.0.0.")) &&
                blocked.Exists(r => r.Contains("lan") && r.Contains("130.237.28."));
        });

        // An allowed range gets in whatever its country, and only where the policy says so.
        await admin.SubmitAsync($"{Stack.GateUrl}/policies/{sweden}", "Save policy", new() { ["Input.AllowedRanges"] = "12.0.0.0/28" });
        await Stack.EventuallyAsync("the allowed range gets in", async () => await stack.VisitAsync("american", "https://geo.example.com/") == 200);
        Assert.Equal(200, await stack.VisitAsync("swede", "https://geo.example.com/"));
        Assert.Equal(403, await stack.VisitAsync("american", "https://lan.example.com/"));
        await admin.SubmitAsync($"{Stack.GateUrl}/policies/{sweden}", "Save policy", new() { ["Input.AllowedRanges"] = "12.0.1.0/28" });
        await Stack.EventuallyAsync("another range doesn't", async () => await stack.VisitAsync("american", "https://geo.example.com/") == 403);
    }
}

public sealed class StatisticsChecks(Stack stack)
{
    [Fact]
    public async Task Page_views_are_counted_with_where_they_came_from()
    {
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync("visits.example.com");
        await Stack.EventuallyAsync("the site is served", async () => await admin.StatusAsync("https://visits.example.com/") == 200);
        Assert.Equal(200, await admin.StatusAsync("https://visits.example.com/handbook?key=s3cret",
            ("Sec-Fetch-Dest", "document"), ("Referer", "https://search.example.net/?q=s3cret"),
            ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0")));
        Assert.Equal(200, await admin.StatusAsync("https://visits.example.com/picture", ("Sec-Fetch-Dest", "image")));

        await Stack.EventuallyAsync("the overview shows the page view", async () =>
        {
            var overview = await admin.GateAsync(host.Replace("/hosts/", "/overview/"));
            var (page, cells) = (overview.Text, overview.All("td").Select(cell => cell.TextContent.Trim()).ToList());
            Assert.DoesNotContain("/picture", page);
            Assert.DoesNotContain("s3cret", page);
            return page.Contains("/handbook") && page.Contains("search.example.net") && cells.Contains("Firefox") && cells.Contains("Linux");
        });
    }
}

public sealed class FirewallChecks(Stack stack)
{
    [Fact]
    public async Task An_exception_made_from_a_blocked_request_covers_that_path_only()
    {
        (string, string) skip = ("X-Gate-Rules-Off", "crowdsecurity/vpatch-env-access|");
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync("app.example.com");
        await Stack.EventuallyAsync("the site is served", async () => await admin.StatusAsync("https://app.example.com/") == 200);
        Assert.Equal(403, await admin.StatusAsync("https://app.example.com/docs/.env"));
        Assert.Equal(403, await admin.StatusAsync("https://app.example.com/docs/.env", skip)); // visitors can't make exceptions

        string? link = null;
        await Stack.EventuallyAsync("the blocked request is listed with its rule", async () =>
        {
            var row = (await admin.GateAsync("/blocked")).All("tbody tr").Find(r => r.TextContent.Contains("/docs/.env") && r.TextContent.Contains("vpatch-env-access"));
            link = row?.QuerySelector("a[href*='/exceptions']")?.GetAttribute("href");
            return link is not null;
        });

        var page = await admin.SubmitAsync($"{Stack.GateUrl}{link}", "Add exception");
        Assert.StartsWith(host, page.Url.AbsolutePath);
        await Stack.EventuallyAsync("the exception works", async () => await admin.StatusAsync("https://app.example.com/docs/.env") == 200);
        Assert.DoesNotContain("vpatch", (await admin.OpenAsync("https://app.example.com/docs/.env")).Text); // the site doesn't see it
        Assert.Equal(403, await admin.StatusAsync("https://app.example.com/other/.env"));
        Assert.Equal(403, await admin.StatusAsync("https://app.example.com/other/.env", skip));
    }

    [Fact]
    public async Task Strict_also_stops_generic_attacks()
    {
        var admin = await stack.AdminAsync();
        await admin.AddHostAsync("standard.example.com");
        await admin.AddHostAsync("strict.example.com", new() { ["Input.FirewallLevel"] = "Strict" });
        await admin.AddHostAsync("cloud.example.com", new() { ["Input.FirewallLevel"] = "StrictNextcloud" });
        foreach (var name in (string[])["standard", "strict", "cloud"])
        {
            await Stack.EventuallyAsync($"{name} is served", async () => await admin.StatusAsync($"https://{name}.example.com/?q=hello") == 200);
            Assert.Equal(name == "standard" ? 200 : 403, await admin.StatusAsync($"https://{name}.example.com/?q=%3Cscript%3Ealert(1)%3C/script%3E"));
            Assert.Equal(403, await admin.StatusAsync($"https://{name}.example.com/.env"));
        }
    }
}

public sealed class StrictTrialChecks(Stack stack)
{
    private const string Script = "q=%3Cscript%3Ealert(1)%3C/script%3E";

    [Theory]
    [InlineData("trying.example.com", "StandardTryStrict")]
    [InlineData("trying-cloud.example.com", "StandardTryStrictNextcloud")]
    public async Task What_Strict_would_refuse_is_only_reported_until_it_is_turned_on(string name, string level)
    {
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync(name, new() { ["Input.FirewallLevel"] = level });
        await Stack.EventuallyAsync("the site is served", async () => await admin.StatusAsync($"https://{name}/") == 200);
        Assert.Equal(200, await admin.StatusAsync($"https://{name}/notes?{Script}"));
        Assert.Equal(200, await admin.StatusAsync($"https://{name}/other?{Script}"));
        Assert.Equal(403, await admin.StatusAsync($"https://{name}/.env?{Script}"));

        // This browser sends no User-Agent, which must not keep a request out of the reports. Visitors can't hide from them.
        Assert.Equal(200, await admin.StatusAsync($"https://{name}/hidden?{Script}", ("X-Gate-Rules-Off", "941100|,941110|,941160|,941390|")));

        var trial = $"{Stack.GateUrl}{host}/strict-trial";
        List<string> rows = [];
        await Stack.EventuallyAsync("the reports are listed", async () =>
        {
            rows = (await admin.GateAsync($"{host}/strict-trial")).All("tbody tr").ConvertAll(r => r.TextContent);
            return ((string[])["/notes", "/other", "/hidden"]).All(path => rows.Exists(r => r.Contains(path)));
        });
        Assert.All(rows, row => Assert.Contains("941", row));
        Assert.DoesNotContain(rows, r => r.Contains("/.env")); // Standard refused that one
        Assert.DoesNotContain("doesn't say", (await admin.GateAsync($"{host}/strict-trial")).Text); // the counters can be read

        // An exception works for the reports too, and after the switch.
        await admin.SubmitAsync($"{Stack.GateUrl}{host}/exceptions?trial=%2Fnotes", "Add exception");
        Assert.DoesNotContain((await admin.GateAsync($"{host}/strict-trial")).All("tbody tr"), r => r.TextContent.Contains("/notes"));
        Assert.Contains("firewall level is now Strict", (await admin.SubmitAsync(trial, name.Contains("cloud") ? "Switch to Strict for Nextcloud" : "Switch to Strict")).Text);
        await Stack.EventuallyAsync("Strict refuses", async () => await admin.StatusAsync($"https://{name}/other?{Script}") == 403);
        Assert.Equal(200, await admin.StatusAsync($"https://{name}/notes?{Script}"));
    }

    [Fact]
    public async Task Reports_never_ban()
    {
        const string name = "calm.example.com";
        var admin = await stack.AdminAsync();
        var host = await admin.AddHostAsync(name, new() { ["Input.FirewallLevel"] = "StandardTryStrict" });
        await Stack.EventuallyAsync("the site is served", async () => await stack.VisitAsync("american", $"https://{name}/") == 200);
        // Nothing that CrowdSec bans for because of the access log, on every level: not ../, /etc/passwd or jndi, for example.
        string[] attacks = [Script, "q=1%27%20UNION%20SELECT%20password%20FROM%20users--%20", "q=;cat%20/etc/issue", "q=%3Bwget%20http%3A%2F%2F192.0.2.1%2Fx"];
        for (var i = 0; i < 12; i++)
            Assert.Equal(200, await stack.VisitAsync("american", $"https://{name}/page{i}?{attacks[i % attacks.Length]}"));
        await Stack.EventuallyAsync("all are reported", async () => (await admin.GateAsync($"{host}/strict-trial")).All("tbody tr").Count == 12);
        var bans = await stack.ComposeAsync("exec", "-T", "crowdsec", "cscli", "decisions", "list", "-o", "json");
        var address = (await stack.ComposeAsync("exec", "-T", "american", "hostname", "-i")).Split(' ', '\n').First(a => a.StartsWith("12.0.0."));
        Assert.DoesNotContain($"\"{address}\"", bans);
    }
}

public sealed class BanChecks(Stack stack)
{
    [Fact]
    public async Task An_attacker_is_banned_everywhere_until_the_ban_is_lifted()
    {
        var admin = await stack.AdminAsync();
        await admin.AddHostAsync("target.example.com");
        await Stack.EventuallyAsync("the site is served", async () => await stack.VisitAsync("attacker", "https://target.example.com/") == 200);
        foreach (var path in (string[])[".env", ".git/config"])
            Assert.Equal(403, await stack.VisitAsync("attacker", $"https://target.example.com/{path}"));

        var limit = TimeSpan.FromMinutes(3); // Traefik fetches the list of bans once a minute
        await Stack.EventuallyAsync("the attacker is banned", async () => await stack.VisitAsync("attacker", "https://target.example.com/") == 429, limit);
        Assert.Equal(429, await stack.VisitAsync("attacker", "https://ready.example.com/"));
        Assert.Equal(200, await stack.VisitAsync("american", "https://target.example.com/"));

        // The visitor asks why. The address is the one it really has.
        var address = (await stack.ComposeAsync("exec", "-T", "attacker", "hostname", "-i")).Split(' ', '\n').First(a => a.StartsWith("12.0.0."));
        await Stack.EventuallyAsync("the lookup knows why", async () =>
        {
            var lookup = (await admin.GateAsync($"/blocked/address?address={address}")).Text;
            return lookup.Contains("is banned from every site") && lookup.Contains("vpatch-env-access") && lookup.Contains("United States");
        });

        var bans = await admin.GateAsync("/bans");
        Assert.Contains("12.0.0.", Assert.Single(bans.All("tbody tr")).TextContent);
        Assert.Contains("was lifted", (await admin.SubmitAsync(bans, "Lift ban")).Text);
        await Stack.EventuallyAsync("the attacker gets in again", async () => await stack.VisitAsync("attacker", "https://target.example.com/") == 200, limit);

        Assert.Contains("is not banned", (await admin.GateAsync($"/blocked/address?address={address}")).Text);

        // The same by hand.
        var added = await admin.SubmitAsync($"{Stack.GateUrl}/bans/new", "Ban address", new() { ["Input.Address"] = address, ["Input.Reason"] = "Check by hand" });
        Assert.Contains("Check by hand", Assert.Single(added.All("tbody tr")).TextContent);
        await Stack.EventuallyAsync("the address is banned", async () => await stack.VisitAsync("attacker", "https://target.example.com/") == 429, limit);
        Assert.Equal(200, await stack.VisitAsync("american", "https://target.example.com/"));
        await admin.SubmitAsync(await admin.GateAsync("/bans"), "Lift ban");
        await Stack.EventuallyAsync("the address gets in again", async () => await stack.VisitAsync("attacker", "https://target.example.com/") == 200, limit);
    }
}

public sealed class CertificateChecks(Stack stack)
{
    [Fact]
    public async Task An_uploaded_certificate_and_its_replacement_are_served_without_a_restart()
    {
        const string name = "upload.example.com", issuer = "Check upload CA";
        using var key = RSA.Create(2048);
        using var authority = TestCertificates.Authority(issuer, key);
        var admin = await stack.AdminAsync();

        async Task UploadAsync(string path)
        {
            var (certificate, privateKey) = TestCertificates.Issue(authority, name);
            var page = await admin.SubmitAsync($"{Stack.GateUrl}{path}", "Save certificate",
                files: [("Input.Files", "site.crt", certificate), ("Input.Files", "site.key", privateKey)]);
            Assert.True(page.Url.AbsolutePath == "/certificates", $"The certificate was not saved. {page.Text}");
        }

        await UploadAsync("/certificates/new");
        var choice = (await admin.GateAsync("/hosts/new")).All("option").Single(o => o.TextContent.Contains(name)).GetAttribute("value")!;
        await admin.AddHostAsync(name, new() { ["Input.Certificate"] = choice });
        await Stack.EventuallyAsync("the uploaded certificate is served", async () =>
            await admin.OpenAsync($"https://{name}/") is { Status: 200 } page && page.Issuer.Contains(issuer));

        var first = (await admin.OpenAsync($"https://{name}/")).Thumbprint;
        await UploadAsync($"/certificates/{choice["uploaded:".Length..]}/replace");
        await Stack.EventuallyAsync("the new certificate is served", async () =>
            await admin.OpenAsync($"https://{name}/") is { Status: 200 } page && page.Issuer.Contains(issuer) && page.Thumbprint != first);
    }

    [Fact]
    public async Task The_admin_page_gets_the_certificate_chosen_for_it()
    {
        // Stack uploaded one for it before there was a host. Nobody asked the test authority for this name yet.
        var admin = await stack.AdminAsync();
        await Stack.EventuallyAsync("the admin page has the uploaded certificate", async () =>
            await admin.GateAsync("/settings") is { Status: 200 } page && page.Issuer.Contains(Stack.AdminAuthority));
        Assert.Contains(Stack.AdminAuthority, (await admin.GateAsync("/settings")).Text); // under "Served now"

        Assert.Contains("Settings saved", (await admin.SubmitAsync($"{Stack.GateUrl}/settings", "Save settings", new() { ["Input.Certificate"] = "acme:le" })).Text);
        await Stack.EventuallyAsync("the admin page has one from the issuer", async () =>
            await admin.GateAsync("/settings") is { Status: 200 } page && page.Issuer.Contains("Pebble"), TimeSpan.FromMinutes(2));

        // The route that asks for it serves nothing, and only on the port of the admin page.
        const string path = "/.well-known/sockless-gate-certificate";
        Assert.Equal(418, await admin.StatusAsync($"{Stack.GateUrl}{path}"));
        Assert.Equal(404, await admin.StatusAsync($"https://{Stack.GateHost}{path}"));
        Assert.Equal(403, await stack.VisitAsync("swede", $"{Stack.GateUrl}{path}"));
    }
}

public sealed class SignInChecks(Stack stack)
{
    [Fact]
    public async Task The_sign_out_button_signs_out()
    {
        var admin = await stack.AdminAsync();
        Assert.Equal("/sign-in", (await admin.SubmitAsync($"{Stack.GateUrl}/hosts", "Sign out")).Url.AbsolutePath);
        Assert.Equal("/sign-in", (await admin.GateAsync("/hosts")).Url.AbsolutePath);
    }

    [Theory]
    [InlineData("anna", "/users", true)]
    [InlineData("olof", "/hosts/new", true)]
    [InlineData("olof", "/users", false)]
    [InlineData("nobody", "/hosts", false)]
    public async Task Groups_at_the_provider_decide_what_is_allowed(string user, string path, bool allowed)
    {
        var browser = stack.Browser();
        await Stack.EventuallyAsync("Keycloak answers", async () =>
            await browser.StatusAsync($"https://{Stack.LoginHost}:8443/realms/main/.well-known/openid-configuration") == 200, TimeSpan.FromMinutes(3));

        var start = (await browser.GateAsync("/sign-in")).All("a").Single(a => a.TextContent == "Sign in with Example login");
        var login = await browser.GateAsync(start.GetAttribute("href")!);
        Assert.Equal(Stack.LoginHost, login.Url.Host);
        var back = await browser.SubmitAsync(login, "Sign In", new() { ["username"] = user, ["password"] = Stack.Password });
        Assert.Equal(Stack.GateHost, back.Url.Host);
        Assert.Equal(user == "nobody" ? "/sign-in" : "/overview", back.Url.AbsolutePath);
        Assert.Equal(allowed, (await browser.GateAsync(path)).Url.AbsolutePath == path);
    }

    /// <summary>The controller can take a minute to start, and is asked again until it answers.</summary>
    private async Task<(Browser Browser, Page Page)> DomainSignInAsync(string name, string password = Stack.Password)
    {
        var browser = stack.Browser();
        Page? page = null;
        await Stack.EventuallyAsync("the domain answers", async () => !(page = await Stack.SignInAsync(browser, name, password)).Text.Contains("can't be reached"), TimeSpan.FromMinutes(3));
        return (browser, page!);
    }

    [Theory]
    [InlineData("adam", "/users", true)] // in the group through another group
    [InlineData("CORP\\olga", "/hosts/new", true)]
    [InlineData("olga@corp.example.com", "/users", false)]
    public async Task Groups_in_the_domain_decide_what_is_allowed(string user, string path, bool allowed)
    {
        var (browser, page) = await DomainSignInAsync(user);
        Assert.True(page.Url.AbsolutePath == "/overview", page.Alert);
        Assert.Equal(allowed, (await browser.GateAsync(path)).Url.AbsolutePath == path);
    }

    [Theory]
    [InlineData("nora", Stack.Password, "don't have access")]
    [InlineData("dora", Stack.Password, "is wrong")] // turned off in the domain
    [InlineData("olga", "not her password", "is wrong")]
    [InlineData("nobody", Stack.Password, "is wrong")]
    public async Task The_domain_refuses_everyone_else(string user, string password, string message)
    {
        var (browser, page) = await DomainSignInAsync(user, password);
        Assert.Contains(message, page.Alert);
        Assert.Equal("/sign-in", (await browser.GateAsync("/hosts")).Url.AbsolutePath);
    }

    [Fact]
    public async Task A_domain_controller_with_the_wrong_certificate_is_not_used()
    {
        await DomainSignInAsync("adam");
        var log = await stack.ComposeAsync("logs", "--no-log-prefix", "gate");
        Assert.Matches("The domain controller dc0.corp.example.com could not be used: .*(certificate|RemoteCertificate)", log);
        Assert.DoesNotContain("The domain controller dc1.corp.example.com could not be used: The remote certificate", log);
        Assert.DoesNotContain(Stack.Password, log);
    }
}
