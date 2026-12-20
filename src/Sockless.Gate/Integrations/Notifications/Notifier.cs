using System.Net.Mime;
using System.Net.Sockets;
using System.Text;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Integrations.Notifications;

/// <param name="Arrived">At least one receiver took it.</param>
public sealed record Delivery(bool Arrived, List<string> Problems);

/// <summary>Sends a message to the webhook and by email, whichever are set up. Problems are returned and never contain the webhook's address.</summary>
public sealed class Notifier(HttpClient http, SecretVault vault, ILogger<Notifier> logger)
{
    private const int MaxDiscord = 2000;
    private static readonly TimeSpan MailTimeout = TimeSpan.FromSeconds(20);

    public async Task<Delivery> SendAsync(AlertSettings settings, string title, string text, CancellationToken ct)
    {
        var arrived = false;
        List<string> problems = [];
        if (settings.WebhookFormat != WebhookFormat.Off)
            await TryAsync($"The webhook at {settings.WebhookHost}", () => PostAsync(settings, title, text, ct));
        if (settings.MailServer != "")
            await TryAsync($"The mail server {settings.MailServer}", () => MailAsync(settings, title, text, ct));
        return new(arrived, problems);

        async Task TryAsync(string receiver, Func<Task<string?>> send)
        {
            string? problem;
            try
            {
                problem = await send();
            }
            catch (Exception e) when (e is HttpRequestException or IOException or SocketException or AuthenticationException or CommandException or ProtocolException or SslHandshakeException ||
                (e is OperationCanceledException && !ct.IsCancellationRequested))
            {
                problem = e switch
                {
                    AuthenticationException => "refused the username or password.",
                    SslHandshakeException => "has no certificate that Gate trusts, or doesn't encrypt on this port.",
                    CommandException => $"refused the message: {e.Message}",
                    _ => "can't be reached. Check the address, and that compose.alerts.yaml is in use, which lets Gate reach other networks.",
                };
                logger.LogWarning("{Receiver} {Problem} ({Type})", receiver, problem, e.GetType().Name);
            }

            if (problem is null)
                arrived = true;
            else
                problems.Add($"{receiver} {problem}");
        }
    }

    private async Task<string?> PostAsync(AlertSettings settings, string title, string text, CancellationToken ct)
    {
        var plain = $"{title}\n{text}";
        using HttpContent content = settings.WebhookFormat switch
        {
            // Slack gives <...> a meaning, such as calling everyone.
            WebhookFormat.Slack => JsonContent.Create(new { text = plain.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;") }),
            WebhookFormat.Discord => JsonContent.Create(new { content = plain.Length > MaxDiscord ? plain[..(MaxDiscord - 1)] + "…" : plain, allowed_mentions = new { parse = Array.Empty<string>() } }),
            WebhookFormat.Ntfy => new StringContent(plain, Encoding.UTF8, MediaTypeNames.Text.Plain),
            _ => JsonContent.Create(new { title, message = text, at = DateTimeOffset.UtcNow }),
        };
        using var response = await http.PostAsync(vault.Reveal(settings.ProtectedWebhookUrl), content, ct);
        return response.IsSuccessStatusCode ? null : $"answered with status {(int)response.StatusCode}.";
    }

    private async Task<string?> MailAsync(AlertSettings settings, string title, string text, CancellationToken ct)
    {
        using var message = new MimeMessage { Subject = title, Body = new TextPart("plain") { Text = text } };
        message.From.Add(new MailboxAddress("Sockless Gate", settings.MailFrom));
        message.To.AddRange(InternetAddressList.Parse(settings.MailTo));

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(MailTimeout);
        using var smtp = new SmtpClient { CheckCertificateRevocation = false }; // a company CA often has no list that can be reached
        await smtp.ConnectAsync(settings.MailServer, settings.MailPort, settings.MailSecurity switch
        {
            MailSecurity.Tls => SecureSocketOptions.SslOnConnect,
            MailSecurity.StartTls => SecureSocketOptions.StartTls,
            _ => SecureSocketOptions.None,
        }, timeout.Token);
        if (settings.MailUser != "")
            await smtp.AuthenticateAsync(settings.MailUser, vault.Reveal(settings.ProtectedMailPassword), timeout.Token);
        await smtp.SendAsync(new SendRequest(message), timeout.Token);
        await smtp.DisconnectAsync(true, timeout.Token);
        return null;
    }
}
