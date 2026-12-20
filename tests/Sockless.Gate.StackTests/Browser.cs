using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using AngleSharp.Dom;
using AngleSharp.Html.Dom;
using AngleSharp.Html.Parser;

namespace Sockless.Gate.StackTests;

/// <summary>A page as it arrived, after any redirects, with the certificate it was served with.</summary>
public sealed record Page(Uri Url, HttpResponseMessage Response, IHtmlDocument Document, string Issuer, string Thumbprint)
{
    public int Status => (int)Response.StatusCode;
    public string Text => Document.Body?.TextContent ?? "";
    public string? Alert => Document.QuerySelector("[role=alert]")?.TextContent.Trim();
    public List<IElement> All(string selector) => [.. Document.QuerySelectorAll(selector)];
}

/// <summary>
/// Sends what a browser would: the real forms with everything they contain, through their own buttons. That is how a
/// button that doesn't work gets noticed. Every hostname leads to this stack.
/// </summary>
public sealed class Browser
{
    private readonly HttpClient _http;
    private X509Certificate2? _served;

    public Browser(int httpPort, int httpsPort, int adminPort, int loginPort)
    {
        _http = new(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            CookieContainer = new(),
            PooledConnectionLifetime = TimeSpan.Zero, // a new connection each time, to see the certificate served now
            ConnectCallback = async (context, ct) =>
            {
                var target = context.DnsEndPoint;
                var port = target.Host == Stack.LoginHost ? loginPort : target.Port switch { 80 => httpPort, 8444 => adminPort, _ => httpsPort };
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(IPAddress.Loopback, port, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    _served = certificate is null ? null : X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                    return true;
                },
            },
        }) { Timeout = TimeSpan.FromSeconds(40) };
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public Task<HttpResponseMessage> GetAsync(string url) => _http.GetAsync(url, Ct);

    public async Task<int> StatusAsync(string url, params (string Name, string Value)[] headers)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        foreach (var (name, value) in headers)
            request.Headers.Add(name, value);
        using var response = await _http.SendAsync(request, Ct);
        return (int)response.StatusCode;
    }

    public async Task<Page> OpenAsync(string url) => await FollowAsync(new(url), await _http.GetAsync(url, Ct));

    /// <summary>Opens a page in Gate.</summary>
    public Task<Page> GateAsync(string path) => OpenAsync($"{Stack.GateUrl}{path}");

    public async Task<Page> SubmitAsync(string url, string button, Dictionary<string, string>? values = null, (string Field, string Name, string Content)[]? files = null) =>
        await SubmitAsync(await OpenAsync(url), button, values, files);

    public async Task<Page> SubmitAsync(Page page, string button, Dictionary<string, string>? values = null, (string Field, string Name, string Content)[]? files = null)
    {
        var pressed = page.All("button, input[type=submit]").Find(b => Label(b) == button)
            ?? throw new InvalidOperationException($"{page.Url} ({page.Status}) has no button '{button}'. {page.Alert}");
        var form = (pressed as IHtmlButtonElement)?.Form ?? (pressed as IHtmlInputElement)?.Form
            ?? throw new InvalidOperationException($"The button '{button}' is not in a form.");

        var left = new Dictionary<string, string>(values ?? []);
        List<(string Name, string Value)> fields = [];
        foreach (var element in form.QuerySelectorAll("input[name], textarea[name], select[name]").Where(e => !e.HasAttribute("disabled")))
        {
            var name = element.GetAttribute("name")!;
            var given = left.TryGetValue(name, out var text);
            switch (element)
            {
                case IHtmlInputElement { Type: "file" or "submit" }:
                    continue;
                case IHtmlInputElement { Type: "checkbox" or "radio" } box:
                    if (given ? text == box.Value : box.IsChecked)
                        fields.Add((name, box.Value));
                    break;
                // The framework adds a hidden "false" for each checkbox, with the same name. It is always sent.
                case IHtmlInputElement { Type: "hidden" } hidden:
                    fields.Add((name, hidden.Value));
                    continue;
                case IHtmlInputElement input:
                    fields.Add((name, given ? text! : input.Value));
                    break;
                case IHtmlTextAreaElement area:
                    fields.Add((name, given ? text! : area.Value));
                    break;
                case IHtmlSelectElement select:
                    if (given && !select.Options.Any(o => o.Value == text))
                        throw new InvalidOperationException($"'{name}' has no choice '{text}', only: {string.Join(", ", select.Options.Select(o => o.Value))}.");
                    fields.Add((name, given ? text! : select.Value ?? ""));
                    break;
            }

            if (element is not IHtmlInputElement { Type: "checkbox" or "radio" })
                left.Remove(name);
        }

        foreach (var name in fields.Select(f => f.Name))
            left.Remove(name);
        if (left.Count > 0)
            throw new InvalidOperationException($"The form on {page.Url} has no field {string.Join(", ", left.Keys)}.");

        var action = pressed.GetAttribute("formaction") ?? form.GetAttribute("action");
        var target = string.IsNullOrEmpty(action) ? page.Url : new Uri(page.Url, action);
        HttpContent content;
        if (form.GetAttribute("enctype") == "multipart/form-data")
        {
            var parts = new MultipartFormDataContent();
            foreach (var (name, value) in fields)
                parts.Add(new StringContent(value), name);
            foreach (var (field, name, text) in files ?? [])
                parts.Add(new StringContent(text), field, name);
            content = parts;
        }
        else
        {
            content = new FormUrlEncodedContent(fields.Select(f => KeyValuePair.Create(f.Name, f.Value)));
        }

        return await FollowAsync(target, await _http.PostAsync(target, content, Ct));
    }

    /// <summary>Adds a host that leads to the test site, and returns its path in Gate.</summary>
    public async Task<string> AddHostAsync(string hostname, Dictionary<string, string>? values = null)
    {
        var page = await SubmitAsync($"{Stack.GateUrl}/hosts/new", "Add host",
            new(new Dictionary<string, string> { ["Input.BackendUrl"] = "whoami" }.Concat(values ?? []).GroupBy(v => v.Key).ToDictionary(g => g.Key, g => g.Last().Value)) { ["Input.Hostnames"] = hostname });
        Assert.True(page.Url.AbsolutePath is not "/hosts/new", $"{hostname} was not added. {page.Alert} {string.Join(" ", page.All(".field-error").Select(e => e.TextContent))}");
        return page.Url.AbsolutePath;
    }

    private async Task<Page> FollowAsync(Uri url, HttpResponseMessage response)
    {
        for (var hops = 0; response.Headers.Location is { } location; hops++)
        {
            Assert.True(hops < 10, $"{url} keeps redirecting.");
            url = new(url, location);
            response = await _http.GetAsync(url, Ct);
        }

        var document = await new HtmlParser().ParseDocumentAsync(await response.Content.ReadAsStringAsync(Ct), Ct);
        return new(url, response, document, _served?.Issuer ?? "", _served?.Thumbprint ?? "");
    }

    private static string Label(IElement button) => ((button as IHtmlInputElement)?.Value ?? button.TextContent).Trim();
}
