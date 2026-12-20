using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Tests;

public sealed partial class ImportHostsTests(PostgresFixture postgres) : IAsyncLifetime
{
    private GateApp _app = null!;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // In the form Nginx Proxy Manager 2.17.1 returns, which sorts hosts and hostnames.
    private const string Export = """
        {"proxy_hosts":[
          {"id":6,"domain_names":["*.apps.example.com"],"forward_scheme":"http","forward_host":"192.0.2.45","forward_port":80,"access_list_id":0,"certificate_id":0,"advanced_config":"","meta":{},"enabled":true,"locations":null,"access_list":null},
          {"id":1,"domain_names":["docs.example.com","wiki.example.com"],"forward_scheme":"http","forward_host":"192.0.2.40","forward_port":8080,"access_list_id":0,"certificate_id":1,"advanced_config":"","meta":{},"enabled":true,"locations":null,"access_list":null},
          {"id":3,"domain_names":["nas.example.com"],"forward_scheme":"https","forward_host":"nas","forward_port":5001,"access_list_id":1,"certificate_id":3,"advanced_config":"","meta":{},"enabled":false,"locations":[],"access_list":{"id":1,"name":"Family"}},
          {"id":4,"domain_names":["root.example.com"],"forward_scheme":"http","forward_host":"192.0.2.43","forward_port":80,"access_list_id":0,"certificate_id":2,"advanced_config":"","meta":{},"enabled":1,"locations":[{"path":"/","forward_scheme":"http","forward_host":"192.0.2.44","forward_port":"9000"}],"access_list":null},
          {"id":2,"domain_names":["shop.example.org"],"forward_scheme":"http","forward_host":"192.0.2.41","forward_port":80,"access_list_id":0,"certificate_id":2,"advanced_config":"proxy_set_header X-Key s3cret;","meta":{},"enabled":true,"access_list":null,"locations":[
            {"path":"/api/","forward_scheme":"http","forward_host":"192.0.2.42","forward_port":3000,"forward_path":"/"},
            {"path":"/same","forward_scheme":"http","forward_host":"192.0.2.42","forward_port":3001},
            {"path":"~ ^/(a|b)$","forward_scheme":"http","forward_host":"192.0.2.42","forward_port":3002},
            {"path":"/old","forward_scheme":"http","forward_host":"192.0.2.42","forward_port":3003,"forward_path":"/new/"},
            {"path":"/private","forward_scheme":"http","forward_host":"192.0.2.42","forward_port":3004,"access_list_id":1}]}],
         "certificates":[
          {"id":1,"provider":"letsencrypt","nice_name":"*.example.com","domain_names":["*.example.com"],"meta":{"dns_challenge":true,"dns_provider":"loopia"}},
          {"id":2,"provider":"letsencrypt","nice_name":"shop.example.org","domain_names":["shop.example.org"],"meta":{"dns_challenge":false}},
          {"id":3,"provider":"other","nice_name":"Company CA","domain_names":[],"meta":{}}],
         "redirection_hosts":[{"id":1,"domain_names":["old.example.com"]}],
         "dead_hosts":[],
         "streams":[{"id":1,"incoming_port":2222}]}
        """;

    public ValueTask InitializeAsync()
    {
        _app = new(postgres.NewDatabase());
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private static async Task<string> ReadAsync(HttpClient browser, string file) =>
        await (await browser.SubmitAsync("/hosts/import", [], "?handler=Read", [("npm-export.json", Encoding.UTF8.GetBytes(file))], "Export")).TextAsync();

    private static string Payload(string html) => PayloadPattern().Match(html).Groups[1].Value;

    /// <summary>Rows are in the order of the file: apps, docs, nas, root, shop.</summary>
    private static Task<HttpResponseMessage> ImportAsync(HttpClient browser, string payload, params (int Row, Guid Policy, string Certificate)[] chosen)
    {
        var fields = new Dictionary<string, string> { ["Payload"] = payload };
        for (var i = 0; i < 5; i++)
        {
            var picked = Array.FindIndex(chosen, c => c.Row == i);
            fields[$"Rows[{i}].Import"] = picked >= 0 ? "true" : "false";
            fields[$"Rows[{i}].AccessPolicyId"] = (picked >= 0 ? chosen[picked].Policy : AccessPolicy.PublicId).ToString();
            fields[$"Rows[{i}].Certificate"] = picked >= 0 ? chosen[picked].Certificate : "";
        }

        return browser.SubmitAsync("/hosts/import", fields, "?handler=Import");
    }

    private async Task<List<ProxyHost>> HostsAsync()
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<GateDbContext>().Hosts.AsNoTracking().Include(h => h.Routes).ToListAsync(Ct);
    }

    [Fact]
    public async Task Viewers_cannot_import()
    {
        var viewer = await _app.SignedInAsync(Role.Viewer);
        Assert.Equal("/access-denied", (await viewer.GetAsync("/hosts/import", Ct)).Headers.Location?.AbsolutePath);
        Assert.DoesNotContain("/hosts/import", await viewer.GetStringAsync("/hosts", Ct));

        var token = TokenPattern().Match(await viewer.GetStringAsync("/account/password", Ct)).Groups[1].Value;
        foreach (var handler in (string[])["Read", "Import"])
        {
            var response = await viewer.PostAsync($"/hosts/import?handler={handler}", new FormUrlEncodedContent([new("__RequestVerificationToken", token)]), Ct);
            Assert.Equal("/access-denied", response.Headers.Location?.AbsolutePath);
        }
    }

    [Fact]
    public async Task The_list_explains_what_is_different_and_stores_nothing()
    {
        var html = await ReadAsync(await _app.SignedInAsync(Role.Operator), Export);

        Assert.Contains("'*.apps.example.com' is not a valid hostname", html);
        Assert.Contains("access list 'Family'", html);
        Assert.Contains("'nas' looks like a container name", html);
        Assert.Contains("uploaded certificate 'Company CA'", html);
        Assert.Contains("Has custom Nginx configuration", html);
        Assert.Contains("The path ~ ^/(a|b)$ can't be taken over", html);
        Assert.Contains("The path /old can't be taken over", html);
        Assert.Contains("Redirection: old.example.com", html);
        Assert.Contains("Stream: port 2222", html);
        Assert.DoesNotContain("s3cret", html);

        // The same challenge as today: a DNS wildcard for docs, HTTP for shop.
        Assert.Matches("""(?s)Rows\[1\]\.Certificate.*?<option selected="selected" value="acme-wildcard:le">.*?</select>""", html);
        Assert.Matches("""(?s)Rows\[4\]\.Certificate.*?<option selected="selected" value="acme:corp">.*?</select>""", html);
        // LAN only needs the DNS challenge, because Let's Encrypt can't reach the site.
        Assert.Matches("""(?s)Rows\[2\]\.Certificate.*?<option selected="selected" value="acme:le">.*?</select>""", html);
        // An access list never turns into a public site by default.
        Assert.Matches($"""(?s)name="Rows\[2\]\.AccessPolicyId">\s*<option value="{AccessPolicy.LanOnlyId}" selected""", html);
        Assert.Empty(await HostsAsync());
    }

    [Fact]
    public async Task Imported_hosts_are_complete_but_not_served()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var payload = Payload(await ReadAsync(admin, Export));
        var response = await ImportAsync(admin, payload,
            (1, AccessPolicy.PublicId, "acme-wildcard:le"), (2, AccessPolicy.LanOnlyId, "acme:le"), (3, AccessPolicy.PublicId, "acme:corp"), (4, AccessPolicy.PublicId, "acme:corp"));
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, await response.TextAsync());

        var hosts = (await HostsAsync()).ToDictionary(h => h.PrimaryHostname);
        Assert.Equal(4, hosts.Count);
        Assert.All(hosts.Values, h => Assert.True(h is { Enabled: false, WafEnabled: true }));
        Assert.Equal(["docs.example.com", "wiki.example.com"], hosts["docs.example.com"].Hostnames);
        Assert.True(hosts["docs.example.com"].AcmeWildcard);
        Assert.True(hosts["nas.example.com"] is { BackendUrl: "https://nas:5001", SkipBackendTlsVerify: true });
        Assert.Equal(AccessPolicy.LanOnlyId, hosts["nas.example.com"].AccessPolicyId);
        Assert.Equal("http://192.0.2.44:9000", hosts["root.example.com"].BackendUrl);
        Assert.Empty(hosts["root.example.com"].Routes);

        var routes = hosts["shop.example.org"].Routes.ToDictionary(r => r.PathPrefix);
        Assert.Equal(["/api", "/private", "/same"], routes.Keys.Order());
        Assert.True(routes["/api"] is { StripPrefix: true, AccessPolicyId: null, BackendUrl: "http://192.0.2.42:3000" });
        Assert.False(routes["/same"].StripPrefix);
        Assert.Equal(AccessPolicy.LanOnlyId, routes["/private"].AccessPolicyId);

        var config = await _app.GetConfigAsync();
        Assert.Equal(HttpStatusCode.OK, config.StatusCode);
        Assert.DoesNotContain("routers", await config.TextAsync());
        Assert.Contains("hosts.imported", await admin.GetStringAsync("/audit", Ct));

        // A second time: the same hosts are recognised, and nothing is added when one is sent anyway.
        Assert.Contains("'docs.example.com' is used more than once", await ReadAsync(admin, Export));
        Assert.Contains("used more than once", await (await ImportAsync(admin, payload, (1, AccessPolicy.PublicId, "acme:le"))).TextAsync());
        Assert.Equal(4, (await HostsAsync()).Count);
    }

    [Fact]
    public async Task Redirections_are_imported_like_hosts()
    {
        const string export = """
            {"proxy_hosts":[],"certificates":[],"redirection_hosts":[
              {"id":1,"domain_names":["old.example.com"],"forward_scheme":"auto","forward_domain_name":"new.example.com","forward_http_code":301,"preserve_path":1,"certificate_id":0,"advanced_config":"","enabled":1}]}
            """;
        var browser = await _app.SignedInAsync(Role.Operator);
        var html = await ReadAsync(browser, export);
        Assert.Contains("https://new.example.com", html);
        Assert.DoesNotContain("Redirection:", html);

        var response = await browser.SubmitAsync("/hosts/import", new()
        {
            ["Payload"] = Payload(html), ["Rows[0].Import"] = "true", ["Rows[0].AccessPolicyId"] = AccessPolicy.PublicId.ToString(), ["Rows[0].Certificate"] = "acme:le",
        }, "?handler=Import");
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, await response.TextAsync());
        Assert.True(Assert.Single(await HostsAsync()) is { RedirectTo: "https://new.example.com", RedirectKeepsPath: true, RedirectPermanent: true, Enabled: false, BackendUrl: "" });
    }

    [Fact]
    public async Task One_bad_choice_imports_nothing_and_keeps_the_list()
    {
        var browser = await _app.SignedInAsync(Role.Operator);
        var payload = Payload(await ReadAsync(browser, Export));

        var html = await (await ImportAsync(browser, payload, (1, AccessPolicy.PublicId, "acme:le"), (4, AccessPolicy.PublicId, ""))).TextAsync();
        Assert.Contains("id=\"Rows[4]_Certificate-error\"", html);
        Assert.Equal(payload, Payload(html));
        Assert.Contains("Choose at least one host", await (await ImportAsync(browser, payload)).TextAsync());
        Assert.Contains("no longer valid", await (await ImportAsync(browser, "tampered", (1, AccessPolicy.PublicId, "acme:le"))).TextAsync());
        Assert.Empty(await HostsAsync());
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("""{"proxy_hosts":[null]}""")]
    [InlineData("""{"proxy_hosts":[{"domain_names":["a.example.com"]}]}""")]
    [InlineData("""{"proxy_hosts":[{"domain_names":[null],"forward_host":"192.0.2.1"}]}""")]
    [InlineData("""{"proxy_hosts":[{"domain_names":["a.example.com"],"forward_host":"192.0.2.1"}],"certificates":[null],"streams":[null]}""")]
    public async Task Other_files_are_refused(string file) =>
        Assert.Contains("not a file made by export-npm.sh", await ReadAsync(await _app.SignedInAsync(Role.Operator), file));

    [GeneratedRegex("""name="Payload" value="([^"]+)""")]
    private static partial Regex PayloadPattern();

    [GeneratedRegex("""name="__RequestVerificationToken" type="hidden" value="([^"]+)""")]
    private static partial Regex TokenPattern();
}
