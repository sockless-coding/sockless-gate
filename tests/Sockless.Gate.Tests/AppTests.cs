using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.RazorPages.Infrastructure;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.StaticAssets;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.Certificates;

namespace Sockless.Gate.Tests;

/// <summary>Runs the real app against PostgreSQL. Every test has its own app and database.</summary>
public sealed class AppTests(PostgresFixture postgres) : IAsyncDisposable
{
    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private static string[] Rules(JsonElement config) =>
        config.GetProperty("http").TryGetProperty("routers", out var routers)
            ? [.. routers.EnumerateObject().Select(r => r.Value.GetProperty("rule").GetString()!)] : [];

    private async Task<JsonElement> ConfigAsync()
    {
        var response = await _app.GetConfigAsync();
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct)).RootElement;
    }

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    // ---- Authorization ----

    [Theory]
    [InlineData("/traefik/config")]
    [InlineData("/Traefik/Config")]
    public async Task The_config_is_never_served_under_the_hostname_of_the_admin_page(string path)
    {
        await _app.ReadyAsync();
        using var request = new HttpRequestMessage(HttpMethod.Get, path) { Headers = { Host = "Gate.example.com" } };
        request.Headers.Add("X-Gate-Key", GateApp.ConfigKey);
        Assert.Equal(HttpStatusCode.NotFound, (await _app.Browser().SendAsync(request, Ct)).StatusCode);
    }

    [Theory]
    [InlineData("/css/site.css")]
    [InlineData("/icons.svg")]
    [InlineData("/fonts/raleway-variable.woff2")]
    public async Task Browsers_may_keep_static_files_while_signed_in(string path)
    {
        var browser = await _app.SignedInAsync(Role.Viewer);
        var response = await browser.GetAsync(path, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.CacheControl?.NoStore);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.True(response.Headers.Contains("Content-Security-Policy"));
    }

    [Fact]
    public async Task Htmx_keeps_no_page_content_in_the_browser()
    {
        var html = await (await _app.SignedInAsync(Role.Viewer)).GetStringAsync("/hosts", Ct);
        var config = html.Split("<meta name=\"htmx-config\" content='")[1].Split('\'')[0];
        Assert.Equal(0, JsonDocument.Parse(config).RootElement.GetProperty("historyCacheSize").GetInt32());
        Assert.False(JsonDocument.Parse(config).RootElement.GetProperty("allowEval").GetBoolean());
    }

    [Fact]
    public async Task Only_the_listed_endpoints_are_anonymous()
    {
        await _app.ReadyAsync();
        var loader = _app.Services.GetRequiredService<PageLoader>();
        var open = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var endpoint in _app.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>())
        {
            // Static files are public: the sign-in page needs its styles, fonts and icons.
            if (endpoint.Metadata.GetMetadata<StaticAssetDescriptor>() is not null)
                continue;

            // Pages are compiled on first use, and only then carry the attributes of their page model.
            var anonymous = endpoint.Metadata.GetMetadata<PageActionDescriptor>() is { } page
                ? (await loader.LoadAsync(page, endpoint.Metadata)).EndpointMetadata!.OfType<IAllowAnonymous>().Any()
                : endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null;
            if (anonymous)
                open.Add(endpoint.RoutePattern.RawText!.TrimStart('/'));
        }

        Assert.Equal(["api/v1/hosts", "health", "setup", "sign-in", "sign-in/code", "sign-in/external", "traefik/config"], open);
    }

    [Fact]
    public async Task Signed_out_visitors_are_sent_to_sign_in()
    {
        await _app.ReadyAsync();
        var browser = _app.Browser();
        foreach (var url in (string[])["/", "/overview", "/blocked", "/blocked/address", "/bans", "/bans/new", "/firewall-rules", "/firewall-rules/new", "/issuers", "/issuers/new", "/issuers/dns/loopia", "/services", "/services/port", "/hosts", "/hosts/new", "/hosts/import", "/policies", "/certificates", "/certificates/new", "/users", "/users/programs", "/settings", "/audit", "/alerts", "/sign-in-services", "/sign-in-services/new", "/account/password", "/account/two-factor"])
        {
            var response = await browser.GetAsync(url, Ct);
            Assert.Equal((url, "/sign-in"), (url, response.Headers.Location?.AbsolutePath));
        }
    }

    [Fact]
    public async Task Roles_limit_pages_and_posts()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var @operator = await _app.SignedInAsync(Role.Operator);
        var viewer = await _app.SignedInAsync(Role.Viewer);
        var host = await admin.AddHostAsync("wiki.example.com");
        await admin.SubmitAsync("/certificates/new", [], files: [("c.pfx", TestCertificate.Issue(["spare.example.com"]).Pfx(""))]);
        var certificate = await QueryAsync(db => db.Certificates.Select(c => c.Id).SingleAsync(Ct));

        string[] everyone = ["/overview", "/overview?period=7d", "/overview?period=30d", host.Replace("/hosts/", "/overview/"), "/blocked", "/hosts", host, "/policies", "/certificates", "/account/password", "/account/two-factor"];
        string[] operators = ["/blocked/address", "/blocked/address?address=198.51.100.7", "/bans", "/bans/new", "/hosts/new", $"{host}/edit", $"{host}/delete", $"{host}/routes/new"];
        string[] admins = [$"{host}/exceptions", "/policies/new", "/certificates/new", $"/certificates/{certificate}/replace", $"/certificates/{certificate}/delete", "/users", "/users/new", "/users/programs", "/firewall-rules", "/firewall-rules/new", "/issuers", "/issuers/new", "/issuers/dns/loopia", "/services", "/services/port", "/settings", "/audit", "/alerts", "/sign-in-services", "/sign-in-services/new"];

        await ExpectAsync(viewer, everyone, [.. operators, .. admins]);
        await ExpectAsync(@operator, [.. everyone, .. operators], admins);
        await ExpectAsync(admin, [.. everyone, .. operators, .. admins], []);

        // Buttons a role can't use are not shown either.
        Assert.DoesNotContain("/hosts/new", await viewer.GetStringAsync("/hosts", Ct));

        static async Task ExpectAsync(HttpClient browser, string[] allowed, string[] denied)
        {
            foreach (var url in allowed)
                Assert.Equal((url, HttpStatusCode.OK), (url, (await browser.GetAsync(url, Ct)).StatusCode));
            foreach (var url in denied)
            {
                Assert.Equal((url, "/access-denied"), (url, (await browser.GetAsync(url, Ct)).Headers.Location?.AbsolutePath));
                Assert.Equal((url, "/access-denied"), (url, (await browser.PostAsync(url, null, Ct)).Headers.Location?.AbsolutePath));
            }
        }
    }

    [Fact]
    public async Task Posts_without_an_antiforgery_token_are_refused()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var response = await @operator.PostAsync("/hosts/new", new FormUrlEncodedContent(BrowserExtensions.HostFields("wiki.example.com")), Ct);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Until_the_database_is_up_pages_say_so_and_config_is_an_error()
    {
        await using var app = new GateApp("Host=127.0.0.1;Port=9;Database=gate;Username=gate;Password=none;Timeout=1");
        var page = await app.Browser().GetAsync("/sign-in", Ct);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, page.StatusCode);
        Assert.Contains("waiting for its database", await page.TextAsync());

        using var poll = new HttpRequestMessage(HttpMethod.Get, "/traefik/config") { Headers = { { "X-Gate-Key", GateApp.ConfigKey } } };
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await app.Browser().SendAsync(poll, Ct)).StatusCode);
    }

    // ---- Accounts ----

    [Fact]
    public async Task Setup_creates_one_admin_and_then_disappears()
    {
        await _app.ReadyAsync();
        var browser = _app.Browser();
        Assert.Equal("/setup", (await browser.GetAsync("/sign-in", Ct)).Headers.Location?.ToString());

        Dictionary<string, string> fields = new() { ["Input.Code"] = "wrong", ["Input.UserName"] = "first", ["Input.Password"] = GateApp.Password };
        Assert.Contains("does not match", await (await browser.SubmitAsync("/setup", fields)).TextAsync());

        fields["Input.Code"] = GateApp.SetupCode;
        Assert.Equal("/hosts", (await browser.SubmitAsync("/setup", fields)).Headers.Location?.ToString());
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/users", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _app.Browser().GetAsync("/setup", Ct)).StatusCode);
    }

    [Fact]
    public async Task The_sign_out_button_works()
    {
        var viewer = await _app.SignedInAsync(Role.Viewer);
        var html = await viewer.GetStringAsync("/hosts", Ct);
        var form = html[html.IndexOf("action=\"/sign-out\"", StringComparison.Ordinal)..];
        var token = System.Text.RegularExpressions.Regex.Match(form[..form.IndexOf("</form>", StringComparison.Ordinal)], "__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)").Groups[1].Value;

        var response = await viewer.PostAsync("/sign-out", new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = token }), Ct);
        Assert.Equal("/sign-in", response.Headers.Location?.ToString());
        Assert.Equal("/sign-in", (await viewer.GetAsync("/hosts", Ct)).Headers.Location?.AbsolutePath);
    }

    [Fact]
    public async Task Accounts_lock_after_repeated_failures()
    {
        await _app.SignedInAsync(Role.Admin, "target");
        var browser = _app.Browser();
        for (var i = 0; i < 5; i++)
            await browser.SubmitAsync("/sign-in", new() { ["Input.UserName"] = "target", ["Input.Password"] = "wrong" });

        var response = await browser.SubmitAsync("/sign-in", new() { ["Input.UserName"] = "target", ["Input.Password"] = GateApp.Password });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("locked", await response.TextAsync());
    }

    [Fact]
    public async Task The_last_admin_stays_and_disabling_ends_sessions()
    {
        var admin = await _app.SignedInAsync(Role.Admin, "boss");
        var @operator = await _app.SignedInAsync(Role.Operator, "helper");
        var ids = await QueryAsync(db => db.Users.ToDictionaryAsync(u => u.UserName!, u => u.Id, Ct));

        var demote = await admin.SubmitAsync($"/users/{ids["boss"]}", new() { ["Input.UserName"] = "boss", ["Input.Role"] = "Viewer", ["Input.Enabled"] = "true" });
        Assert.Contains("last active Admin", await demote.TextAsync());

        var disable = await admin.SubmitAsync($"/users/{ids["helper"]}", new() { ["Input.UserName"] = "helper", ["Input.Role"] = "Operator", ["Input.Enabled"] = "false" });
        Assert.Equal(HttpStatusCode.Redirect, disable.StatusCode);
        Assert.Equal("/sign-in", (await @operator.GetAsync("/hosts", Ct)).Headers.Location?.AbsolutePath);

        var again = await _app.Browser().SubmitAsync("/sign-in", new() { ["Input.UserName"] = "helper", ["Input.Password"] = GateApp.Password });
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }

    // ---- Config endpoint ----

    [Fact]
    public async Task Config_needs_the_key_and_is_an_error_until_there_is_something_to_serve()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await _app.GetConfigAsync("wrong")).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await _app.GetConfigAsync()).StatusCode);
    }

    [Fact]
    public async Task Config_follows_hosts_until_the_last_one_is_deleted()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var wiki = await @operator.AddHostAsync("wiki.example.com");
        Assert.Equal(["Host(`wiki.example.com`)"], Rules(await ConfigAsync()));

        await @operator.SubmitAsync($"{wiki}/delete", []);
        Assert.Empty(Rules(await ConfigAsync())); // removed on purpose, so this is a valid answer

        var actions = await QueryAsync(db => db.Audit.Where(a => a.Action.StartsWith("host.")).OrderBy(a => a.Id).Select(a => a.Action).ToListAsync(Ct));
        Assert.Equal(["host.created", "host.deleted"], actions);
    }

    [Fact]
    public async Task Config_is_an_error_when_stored_data_breaks_a_rule()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        await QueryAsync(db => db.Hosts.ExecuteUpdateAsync(s => s.SetProperty(h => h.WafEnabled, false), Ct));

        var response = await _app.GetConfigAsync();
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Empty(await response.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task Config_is_an_error_when_the_database_is_gone()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        await @operator.AddHostAsync("wiki.example.com");
        await QueryAsync(db => db.Database.EnsureDeletedAsync(Ct));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await _app.GetConfigAsync()).StatusCode);
    }

    // ---- Hosts, routes, policies ----

    [Fact]
    public async Task Invalid_hosts_are_not_saved_and_the_form_explains_why()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var fields = BrowserExtensions.HostFields("wiki.example.com");
        fields["Input.WafEnabled"] = "false";
        Assert.Contains("The WAF can only be turned off", await (await @operator.SubmitAsync("/hosts/new", fields)).TextAsync());
        Assert.Equal(0, await QueryAsync(db => db.Hosts.CountAsync(Ct)));

        await @operator.AddHostAsync("wiki.example.com");
        Assert.Contains("used more than once", await (await @operator.SubmitAsync("/hosts/new", BrowserExtensions.HostFields("WIKI.example.com"))).TextAsync());
        Assert.Equal(1, await QueryAsync(db => db.Hosts.CountAsync(Ct)));
    }

    [Fact]
    public async Task A_host_can_redirect_instead_of_serving_a_backend()
    {
        var @operator = await _app.SignedInAsync(Role.Operator);
        var fields = BrowserExtensions.RedirectFields("old.example.com", "new.example.com");
        var created = await @operator.SubmitAsync("/hosts/new", fields);
        Assert.True(created.StatusCode == HttpStatusCode.Redirect, await created.TextAsync());
        var host = created.Headers.Location!.ToString();
        Assert.Contains("https://new.example.com${1}", (await ConfigAsync()).ToString());
        Assert.Contains("Redirects to", await @operator.GetStringAsync(host, Ct));
        Assert.Contains("→ https://new.example.com", await (await @operator.GetAsync("/hosts", Ct)).TextAsync());

        fields["Input.BackendUrl"] = "192.0.2.40";
        Assert.Contains("not both", await (await @operator.SubmitAsync($"{host}/edit", fields)).TextAsync());
        (fields["Input.BackendUrl"], fields["Input.RedirectTo"]) = ("", "");
        Assert.Contains("Enter the address of the backend, or one to redirect to", await (await @operator.SubmitAsync($"{host}/edit", fields)).TextAsync());
        Assert.Equal(HttpStatusCode.Redirect, (await @operator.SubmitAsync($"{host}/edit", BrowserExtensions.HostFields("old.example.com"))).StatusCode);
        Assert.DoesNotContain("redirect", (await ConfigAsync()).ToString());
    }

    [Fact]
    public async Task Hosts_can_be_changed_and_get_path_routes_and_geo_policies()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var host = await admin.AddHostAsync("wiki.example.com");

        await admin.SubmitAsync("/policies/new", new() { ["Input.Name"] = "Nordic", ["Input.Kind"] = "AllowCountries", ["Input.Countries"] = "se, dk" });
        var policy = await QueryAsync(db => db.AccessPolicies.SingleAsync(p => p.Name == "Nordic", Ct));
        Assert.Equal(["DK", "SE"], policy.Countries);

        var fields = BrowserExtensions.HostFields("wiki.example.com\ndocs.example.com");
        fields["Input.AccessPolicyId"] = policy.Id.ToString();
        fields["Input.FirewallLevel"] = "StrictNextcloud";
        fields["Input.Maintenance"] = "true";
        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync($"{host}/edit", fields)).StatusCode);

        var route = await admin.SubmitAsync($"{host}/routes/new", new()
        {
            ["Input.PathPrefix"] = "admin/", ["Input.BackendUrl"] = "http://192.0.2.41", ["Input.AccessPolicyId"] = AccessPolicy.LanOnlyId.ToString(), ["Input.RateLimit"] = "SignIn",
        });
        Assert.Equal(HttpStatusCode.Redirect, route.StatusCode);
        Assert.Contains("Visitors from outside see the maintenance page", await admin.GetStringAsync(host, Ct));
        Assert.Contains("Limit: Sign-in page", await admin.GetStringAsync(host, Ct));

        var config = await ConfigAsync();
        Assert.Equal(2, Rules(config).Length);
        Assert.Contains("lan-only@file", config.ToString());
        Assert.Contains("gate-limit-signin", config.ToString());
        Assert.Contains("geo-allow-dk-se", config.ToString());
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Count(config.ToString(), "waf-strict-nextcloud@file")); // the path route follows its host
        Assert.Contains("Strict for Nextcloud", await admin.GetStringAsync(host, Ct));

        // A policy in use can't be removed. A route can.
        Assert.Contains("still used by", await (await admin.SubmitAsync($"/policies/{policy.Id}", [], "?handler=Delete")).TextAsync());
        var routeId = await QueryAsync(db => db.Set<HostRoute>().Select(r => r.Id).SingleAsync(Ct));
        await admin.SubmitAsync($"{host}/routes/{routeId}", [], "?handler=Delete");
        Assert.Single(Rules(await ConfigAsync()));
    }

    [Fact]
    public async Task A_geo_policy_can_also_allow_addresses()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        Dictionary<string, string> Fields(string ranges) => new() { ["Input.Name"] = "Office", ["Input.Kind"] = "AllowCountries", ["Input.Countries"] = "SE", ["Input.AllowedRanges"] = ranges };

        Assert.Contains("is not an IP address or range", await (await admin.SubmitAsync("/policies/new", Fields("office"))).TextAsync());
        Assert.Equal(0, await QueryAsync(db => db.AccessPolicies.CountAsync(p => p.Name == "Office", Ct)));

        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync("/policies/new", Fields("203.0.113.0/24\n198.51.100.7"))).StatusCode);
        var policy = await QueryAsync(db => db.AccessPolicies.SingleAsync(p => p.Name == "Office", Ct));
        Assert.Equal(["198.51.100.7/32", "203.0.113.0/24"], policy.AllowedRanges);
        Assert.Contains("plus 2 address ranges", await admin.GetStringAsync("/policies", Ct));
        Assert.Contains("203.0.113.0/24", await admin.GetStringAsync($"/policies/{policy.Id}", Ct));

        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync($"/policies/{policy.Id}", Fields(""))).StatusCode);
        Assert.Empty((await QueryAsync(db => db.AccessPolicies.SingleAsync(p => p.Name == "Office", Ct))).AllowedRanges);
    }

    [Fact]
    public async Task The_crowdsec_outage_setting_applies_to_hosts_without_their_own_choice()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        await admin.AddHostAsync("wiki.example.com");
        var fields = BrowserExtensions.HostFields("shop.example.com");
        fields["Input.CrowdSecOutage"] = "Block";
        await admin.SubmitAsync("/hosts/new", fields);
        Assert.DoesNotContain("waf-serve-on-outage@file", (await ConfigAsync()).ToString());

        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync("/settings", new() { ["Input.CrowdSecOutage"] = "Serve", ["Input.Certificate"] = "acme:le" })).StatusCode);

        var routers = (await ConfigAsync()).GetProperty("http").GetProperty("routers").EnumerateObject().ToDictionary(r => r.Name[..4], r => r.Value.GetProperty("middlewares").ToString());
        Assert.Contains("waf-serve-on-outage@file", routers["wiki"]);
        Assert.Contains("waf@file", routers["shop"]);
        Assert.Contains("shop (block)", await admin.GetStringAsync("/settings", Ct));
        Assert.Equal(1, await QueryAsync(db => db.Audit.CountAsync(a => a.Action == "settings.updated", Ct)));
    }

    [Fact]
    public async Task Built_in_policies_cannot_be_changed()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/policies/{AccessPolicy.LanOnlyId}", Ct)).StatusCode);
    }

    // ---- Certificates ----

    [Fact]
    public async Task An_uploaded_certificate_reaches_traefik_through_files_and_never_through_the_config()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var host = await admin.AddHostAsync("wiki.example.com");
        await admin.AddHostAsync("shop.example.net");
        var publisher = _app.Services.GetServices<IHostedService>().OfType<PublishCertificates>().Single();

        var first = TestCertificate.Issue(["*.example.com"]);
        var upload = await admin.SubmitAsync("/certificates/new",
            new() { ["Input.Password"] = "secret", ["Input.Name"] = "Company", ["Input.AssignToCoveredHosts"] = "true" },
            files: [("company.pfx", first.Pfx("secret"))]);
        Assert.Equal(HttpStatusCode.Redirect, upload.StatusCode);

        var stored = await QueryAsync(db => db.Certificates.SingleAsync(Ct));
        Assert.Equal(["wiki"], await QueryAsync(db => db.Hosts.Where(h => h.CertificateId == stored.Id).Select(h => h.Name).ToListAsync(Ct)));

        await publisher.PublishAsync(Ct);
        var published = await PublishedAsync();
        Assert.StartsWith("/etc/traefik/dynamic/", published.KeyFile);
        var (certPem, keyPem) = (await ReadAsync(published.CertFile), await ReadAsync(published.KeyFile));
        using var pair = X509Certificate2.CreateFromPem(certPem, keyPem);
        Assert.Equal(first.Leaf.Thumbprint, pair.Thumbprint);

        var config = (await ConfigAsync()).ToString();
        Assert.DoesNotContain("-----BEGIN", config);
        Assert.DoesNotContain("keyFile", config);

        // Replacing keeps the assignment, switches the files and cleans up the old ones.
        var second = TestCertificate.Issue(["*.example.com"], ecdsa: true);
        await admin.SubmitAsync($"/certificates/{stored.Id}/replace", [], files: [("new.crt", second.CertPem), ("new.key", second.KeyPem)]);
        await publisher.PublishAsync(Ct);
        Assert.NotEqual(published, await PublishedAsync());
        await publisher.PublishAsync(Ct);
        Assert.Equal(3, Directory.GetFiles(_app.CertificatesPath).Length);

        // A replacement that no longer covers its hosts, and deleting one that is used, are refused.
        var wrong = TestCertificate.Issue(["*.example.org"]);
        Assert.Contains("does not cover wiki.example.com",
            await (await admin.SubmitAsync($"/certificates/{stored.Id}/replace", [], files: [("wrong.pfx", wrong.Pfx(""))])).TextAsync());
        Assert.Contains("still used by", await (await admin.SubmitAsync($"/certificates/{stored.Id}/delete", [])).TextAsync());

        // The audit log records both changes without key material.
        var audit = await QueryAsync(db => db.Audit.Where(a => a.Action.StartsWith("certificate.")).Select(a => a.After!).ToListAsync(Ct));
        Assert.Equal(2, audit.Count);
        Assert.All(audit, a => Assert.DoesNotContain("Key", a));
        Assert.Contains("Company", await admin.GetStringAsync(host, Ct));
    }

    [Fact]
    public async Task Gates_own_address_gets_the_certificate_chosen_in_the_settings()
    {
        static Dictionary<string, string> Choose(string certificate) => new() { ["Input.CrowdSecOutage"] = "Block", ["Input.Certificate"] = certificate };
        async Task<JsonElement> FileAsync()
        {
            await _app.Services.GetServices<IHostedService>().OfType<PublishCertificates>().Single().PublishAsync(Ct);
            return JsonDocument.Parse(await ReadAsync(PublishCertificates.ConfigFile)).RootElement;
        }

        // There is no host in this test: the admin page comes first. To begin with, it uses the issuer "le".
        var admin = await _app.SignedInAsync(Role.Admin);
        Assert.Equal("le", await QueryAsync(db => db.Settings.Select(s => s.OwnIssuer).SingleAsync(Ct)));
        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync("/settings", Choose("acme:corp"))).StatusCode);
        var router = (await FileAsync()).GetProperty("http").GetProperty("routers").GetProperty("gate-certificate");
        Assert.Equal("corp", router.GetProperty("tls").GetProperty("certResolver").GetString());
        Assert.StartsWith("Host(`gate.example.com`) && Path(", router.GetProperty("rule").GetString());

        // An uploaded certificate has to cover the address, and then replaces the issuer.
        await admin.SubmitAsync("/certificates/new", new() { ["Input.Name"] = "Other" }, files: [("other.pfx", TestCertificate.Issue(["*.example.org"]).Pfx(""))]);
        await admin.SubmitAsync("/certificates/new", new() { ["Input.Name"] = "Company" }, files: [("company.pfx", TestCertificate.Issue(["*.example.com"]).Pfx(""))]);
        var ids = await QueryAsync(db => db.Certificates.ToDictionaryAsync(c => c.Name, c => c.Id, Ct));
        Assert.DoesNotContain($"uploaded:{ids["Other"]}", await admin.GetStringAsync("/settings", Ct));
        Assert.Contains("does not cover gate.example.com", await (await admin.SubmitAsync("/settings", Choose($"uploaded:{ids["Other"]}"))).TextAsync());
        foreach (var wrong in (string[])["", "acme:unknown", $"uploaded:{Guid.NewGuid()}"])
            Assert.Contains("Choose a certificate.", await (await admin.SubmitAsync("/settings", Choose(wrong))).TextAsync());

        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync("/settings", Choose($"uploaded:{ids["Company"]}"))).StatusCode);
        var file = await FileAsync();
        Assert.False(file.TryGetProperty("http", out _));
        Assert.Contains(ids["Company"].ToString("N"), (await PublishedAsync()).CertFile);

        // While it is in use it can't be deleted, or replaced by one for other names.
        Assert.Contains("used by Sockless Gate itself", await (await admin.SubmitAsync($"/certificates/{ids["Company"]}/delete", [])).TextAsync());
        Assert.Contains("does not cover gate.example.com", await (await admin.SubmitAsync($"/certificates/{ids["Company"]}/replace", [],
            files: [("wrong.pfx", TestCertificate.Issue(["*.example.org"]).Pfx(""))])).TextAsync());

        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync("/settings", Choose("none"))).StatusCode);
        await _app.Services.GetServices<IHostedService>().OfType<PublishCertificates>().Single().PublishAsync(Ct);
        Assert.StartsWith("#", await ReadAsync(PublishCertificates.ConfigFile));

        // "Use it on every host it covers" includes Gate.
        await admin.SubmitAsync($"/certificates/{ids["Company"]}/replace", new() { ["Input.AssignToCoveredHosts"] = "true" },
            files: [("new.pfx", TestCertificate.Issue(["*.example.com"]).Pfx(""))]);
        Assert.Equal(ids["Company"], await QueryAsync(db => db.Settings.Select(s => s.OwnCertificateId).SingleAsync(Ct)));
    }

    private Task<string> ReadAsync(string pathInTraefik) => File.ReadAllTextAsync(Path.Combine(_app.CertificatesPath, Path.GetFileName(pathInTraefik)), Ct);

    private async Task<(string CertFile, string KeyFile)> PublishedAsync()
    {
        var json = JsonDocument.Parse(await ReadAsync(PublishCertificates.ConfigFile)).RootElement;
        var certificate = json.GetProperty("tls").GetProperty("certificates").EnumerateArray().Single();
        return (certificate.GetProperty("certFile").GetString()!, certificate.GetProperty("keyFile").GetString()!);
    }
}
