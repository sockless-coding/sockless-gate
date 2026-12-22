using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Features.TraefikConfig;

namespace Sockless.Gate.Tests;

public sealed class RuleExceptionTests(PostgresFixture postgres) : IAsyncDisposable
{
    private const string RuleText = "XSS Filter - Category 1: Script Tag Vector [941110] in ARGS.text; Detect access to .env files [vpatch-env-access] in REQUEST_FILENAME";

    private readonly GateApp _app = new(postgres.NewDatabase());
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<T> QueryAsync<T>(Func<GateDbContext, Task<T>> query)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<GateDbContext>());
    }

    private static RoutingState State(params RuleException[] exceptions)
    {
        var host = new ProxyHost { Name = "Wiki", Hostnames = ["wiki.example.com"], BackendUrl = "http://192.0.2.40", AcmeResolver = "le", FirewallLevel = FirewallLevel.Strict, Exceptions = [.. exceptions] };
        host.Routes.Add(new() { HostId = host.Id, PathPrefix = "/api", BackendUrl = "http://192.0.2.41" });
        return new() { Hosts = [host], Policies = [new() { Id = AccessPolicy.PublicId, Name = "Public", Kind = AccessKind.Public }] };
    }

    [Fact]
    public void Exceptions_are_set_right_before_the_inspection_and_removed_right_after()
    {
        var document = TraefikConfigGenerator.Generate(State(
            new() { Rule = "941110", PathPrefix = "/save" }, new() { Rule = "crowdsecurity/vpatch-env-access" }));

        Assert.Empty(TraefikConfigGenerator.Check(document));
        Assert.Equal(2, document.Http.Routers!.Count); // a path route follows its host
        Assert.All(document.Http.Routers.Values, router =>
        {
            var at = Array.IndexOf(router.Middlewares, "waf-strict-with-exceptions@file");
            Assert.Equal("clear-rules-off@file", router.Middlewares[at + 1]);
            Assert.Equal("941110|/save,crowdsecurity/vpatch-env-access|",
                document.Http.Middlewares[router.Middlewares[at - 1]].Headers!.CustomRequestHeaders["X-Gate-Rules-Off"]);
        });
    }

    [Fact]
    public void Without_exceptions_the_middleware_that_strips_the_header_is_used()
    {
        var document = TraefikConfigGenerator.Generate(State());
        Assert.All(document.Http.Routers!.Values, router =>
        {
            Assert.Contains("waf-strict@file", router.Middlewares);
            Assert.DoesNotContain(router.Middlewares, m => m.Contains("with-exceptions") || m.Contains("rules-off"));
        });
    }

    [Theory]
    [InlineData("waf-strict-with-exceptions@file")]
    [InlineData("geo-enrich@file", "waf-strict-with-exceptions@file")]
    public void The_final_check_refuses_a_router_where_visitors_could_send_the_header(params string[] middlewares)
    {
        var document = TraefikConfigGenerator.Generate(State());
        foreach (var name in document.Http.Routers!.Keys.ToList())
            document.Http.Routers[name] = document.Http.Routers[name] with { Middlewares = middlewares };
        Assert.Contains(TraefikConfigGenerator.Check(document), p => p.Contains("would let visitors switch off"));
    }

    [Theory]
    [InlineData("941110", true)]
    [InlineData("911100", true)]
    [InlineData("948999", true)]
    [InlineData("crowdsecurity/vpatch-CVE-2021-44228", true)]
    [InlineData("crowdsecurity/generic-wordpress-uploads-php", true)]
    [InlineData("949110", false)] // adds up the score: without it nothing is refused
    [InlineData("901340", false)]
    [InlineData("980170", false)]
    [InlineData("7300200", false)]
    [InlineData("crowdsecurity/base-config", false)]
    [InlineData("crowdsecurity/crs-4.31", false)]
    [InlineData("941110,941120", false)]
    [InlineData("941110|", false)]
    [InlineData("941110\n", false)]
    public void Only_rules_for_one_kind_of_attack_can_be_switched_off(string rule, bool allowed) => Assert.Equal(allowed, RuleException.IsAllowed(rule));

    [Theory]
    [InlineData("", "/any", true)]
    [InlineData("/save", "/save", true)]
    [InlineData("/save", "/save/x", true)]
    [InlineData("/save", "/saved", false)]
    public void An_exception_covers_its_path_and_what_is_below(string prefix, string path, bool covered)
    {
        var exception = new RuleException { Rule = "941110", PathPrefix = prefix };
        Assert.Equal(covered, exception.Covers("941110", path));
        Assert.False(exception.Covers("941100", path));
    }

    [Fact]
    public void Rules_are_read_from_a_blocked_request()
    {
        Assert.Equal([("941110", "XSS Filter - Category 1: Script Tag Vector"), ("crowdsecurity/vpatch-env-access", "Detect access to .env files")], RuleException.FromText(RuleText));
        Assert.Empty(RuleException.FromText("Refused before inspection: too many args"));
        Assert.Empty(RuleException.FromText(null));
        Assert.Equal(["941100", "crowdsecurity/vpatch-env-access"], RuleException.Parse("941100, vpatch-env-access [941100]"));
    }

    [Fact]
    public async Task An_admin_turns_a_blocked_request_into_an_exception_and_back()
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var @operator = await _app.SignedInAsync(Role.Operator);
        var host = await admin.AddHostAsync("wiki.example.com");
        var hostId = Guid.Parse(host.Split('/')[^1]);
        var blocked = new BlockedRequest { HostId = hostId, At = DateTimeOffset.UtcNow, Outcome = Outcome.Firewall, Method = "POST", Path = "/save", Rule = RuleText };
        await QueryAsync(db => { db.Add(blocked); return db.SaveChangesAsync(Ct); });

        var link = $"{host}/exceptions?request={blocked.Id}";
        Assert.Contains(link, await admin.GetStringAsync("/blocked", Ct));
        Assert.DoesNotContain("/exceptions", await @operator.GetStringAsync("/blocked", Ct));

        var form = await admin.GetStringAsync(link, Ct);
        Assert.Contains("value=\"941110, vpatch-env-access\"", form);
        Assert.Contains("value=\"/save\"", form);

        Dictionary<string, string> fields = new() { ["Input.Rules"] = "941110, vpatch-env-access", ["Input.PathPrefix"] = "/save" };
        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync(link, fields)).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await admin.SubmitAsync(link, fields)).StatusCode); // twice changes nothing
        Assert.Contains("941110|/save,crowdsecurity/vpatch-env-access|/save", await ConfigAsync());
        Assert.Contains("Script Tag Vector", await admin.GetStringAsync($"{host}/exceptions", Ct));
        Assert.Contains("941110", await @operator.GetStringAsync(host, Ct));

        foreach (var id in await QueryAsync(db => db.Set<RuleException>().Select(e => e.Id).ToListAsync(Ct)))
            await admin.SubmitAsync($"{host}/exceptions", new() { ["exceptionId"] = id.ToString() }, "?handler=Remove");
        Assert.DoesNotContain("rules-off", await ConfigAsync());
        Assert.Contains("941110", await QueryAsync(db => db.Audit.Where(a => a.Action == "host.updated").OrderBy(a => a.Id).Select(a => a.After!).FirstAsync(Ct)));
    }

    [Theory]
    [InlineData("949110", "", "is not a rule that can be switched off")]
    [InlineData("941110", "/a|b,941100", "is not a valid path")]
    public async Task Unsafe_exceptions_are_refused(string rules, string path, string message)
    {
        var admin = await _app.SignedInAsync(Role.Admin);
        var host = await admin.AddHostAsync("wiki.example.com");
        var response = await admin.SubmitAsync($"{host}/exceptions", new() { ["Input.Rules"] = rules, ["Input.PathPrefix"] = path });
        Assert.Contains(message, await response.TextAsync());
        Assert.Equal(0, await QueryAsync(db => db.Set<RuleException>().CountAsync(Ct)));
    }

    private async Task<string> ConfigAsync()
    {
        var response = await _app.GetConfigAsync();
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct)).RootElement.ToString();
    }
}
