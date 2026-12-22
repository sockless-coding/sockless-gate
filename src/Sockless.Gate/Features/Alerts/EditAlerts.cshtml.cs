using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using MimeKit;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Notifications;

namespace Sockless.Gate.Features.Alerts;

/// <summary>What is wrong now, and who is told about it. Saved secrets are never shown.</summary>
[Authorize(Capabilities.ManageAlerts)]
public sealed class EditAlertsModel(GateDbContext db, SecretVault vault, Notifier notifier, WatchForProblems watcher, SendWeeklySummary summary) : PageModel
{
    public sealed class AlertInput
    {
        [EnumDataType(typeof(WebhookFormat))] public WebhookFormat WebhookFormat { get; set; }
        [StringLength(1000)] public string? WebhookUrl { get; set; }

        [StringLength(253)] public string? MailServer { get; set; }
        [Range(1, 65535, ErrorMessage = "Enter a port from 1 to 65535.")] public int MailPort { get; set; } = 587;
        [EnumDataType(typeof(MailSecurity))] public MailSecurity MailSecurity { get; set; }
        [StringLength(200)] public string? MailUser { get; set; }
        [StringLength(500)] public string? MailPassword { get; set; }
        [StringLength(200)] public string? MailFrom { get; set; }
        [StringLength(1000)] public string? MailTo { get; set; }
        [Range(1, 90, ErrorMessage = "Enter a number of days from 1 to 90.")] public int BackupDays { get; set; } = AlertSettings.DefaultBackupDays;
        public bool WeeklySummary { get; set; }
        public List<AlertKind> Kinds { get; set; } = [];
    }

    [BindProperty] public AlertInput Input { get; set; } = new();
    public List<Alert> Current { get; private set; } = [];
    public string WebhookHost { get; private set; } = "";
    public bool HasPassword { get; private set; }
    public bool HasReceiver { get; private set; }
    public LastBackup? LastBackup { get; private set; }
    public string? DeliveryProblem => watcher.DeliveryProblem ?? summary.DeliveryProblem;

    public async Task OnGetAsync(CancellationToken ct)
    {
        var settings = await LoadAsync(ct) ?? new();
        Input = new()
        {
            WebhookFormat = settings.WebhookFormat, MailServer = settings.MailServer, MailPort = settings.MailPort, MailSecurity = settings.MailSecurity,
            MailUser = settings.MailUser, MailFrom = settings.MailFrom, MailTo = settings.MailTo, BackupDays = settings.BackupDays, WeeklySummary = settings.WeeklySummary, Kinds = [.. Enum.GetValues<AlertKind>().Except(settings.Muted)],
        };
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var existing = await LoadAsync(ct);
        var settings = existing ?? new();
        var before = settings.Snapshot();
        ReadWebhook(settings);
        ReadMail(settings);
        settings.BackupDays = Input.BackupDays;
        settings.Muted = [.. Enum.GetValues<AlertKind>().Except(Input.Kinds)];
        if (Input.WeeklySummary && !settings.WeeklySummary)
            settings.SummarySentFor = SendWeeklySummary.MondayOf(DateTimeOffset.UtcNow); // the first one comes next Monday
        settings.WeeklySummary = Input.WeeklySummary;
        if (settings is { WeeklySummary: true, HasReceiver: false } && ModelState.IsValid)
            ModelState.AddModelError("Input.WeeklySummary", "Fill in a webhook or a mail server too, or the summary has nowhere to go.");
        if (!ModelState.IsValid)
            return Page(); // nothing was saved

        if (existing is null)
            db.AlertSettings.Add(settings);
        db.Audit.Add(AuditEntry.For(User.Identity!.Name!, "alerts.updated", "Alerts", before, settings.Snapshot()));
        await db.SaveChangesAsync(ct);
        this.Notify(settings.HasReceiver ? "Alerts saved. Send a test message to see whether it arrives." : "Alerts saved. They are only shown here, because there is nowhere to send them.");
        return Redirect("/alerts");
    }

    public Task<IActionResult> OnPostTestAsync(CancellationToken ct) =>
        SendAsync("Sockless Gate: test message", "Alerts from Sockless Gate arrive here.", "The test message was sent. Check that it arrived.", ct);

    /// <summary>To see what it looks like. The one on Monday comes all the same.</summary>
    public async Task<IActionResult> OnPostSummaryAsync(CancellationToken ct)
    {
        var (title, text) = await SendWeeklySummary.WriteAsync(db, DateTimeOffset.UtcNow, ct);
        return await SendAsync(title, text, "Last week's summary was sent. Check that it arrived.", ct);
    }

    private async Task<IActionResult> SendAsync(string title, string text, string notice, CancellationToken ct)
    {
        ModelState.Clear();
        if (await db.AlertSettings.AsNoTracking().SingleOrDefaultAsync(ct) is { HasReceiver: true } settings)
        {
            var delivery = await notifier.SendAsync(settings, title, text, ct);
            if (delivery.Problems.Count == 0)
            {
                this.Notify(notice);
                return Redirect("/alerts");
            }

            delivery.Problems.ForEach(p => ModelState.AddModelError("", p));
        }
        else
        {
            ModelState.AddModelError("", "Save a webhook or a mail server first.");
        }

        await OnGetAsync(ct);
        return Page();
    }

    private void ReadWebhook(AlertSettings settings)
    {
        if (Input.WebhookFormat == WebhookFormat.Off)
        {
            (settings.WebhookFormat, settings.ProtectedWebhookUrl, settings.WebhookHost) = (WebhookFormat.Off, "", "");
            return;
        }

        settings.WebhookFormat = Input.WebhookFormat;
        var url = Input.WebhookUrl?.Trim() ?? "";
        if (url == "" && settings.ProtectedWebhookUrl != "")
            return; // keep the saved one
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || uri.Host == "" || uri.UserInfo != "")
            ModelState.AddModelError("Input.WebhookUrl", "Enter the address that the receiver gave you. It starts with https://.");
        else
            (settings.ProtectedWebhookUrl, settings.WebhookHost) = (vault.Protect(url), uri.Host);
    }

    private void ReadMail(AlertSettings settings)
    {
        var (server, user, typed) = (Input.MailServer?.Trim() ?? "", Input.MailUser?.Trim() ?? "", Input.MailPassword ?? "");
        if (server == "")
        {
            (settings.MailServer, settings.MailUser, settings.ProtectedMailPassword) = ("", "", "");
            return;
        }

        // A saved password only goes to the server it was entered for, or a changed address could collect it.
        var same = settings.MailServer == server && settings.MailPort == Input.MailPort && settings.MailUser == user;
        var password = typed != "" ? vault.Protect(typed) : same ? settings.ProtectedMailPassword : "";
        if (Uri.CheckHostName(server) == UriHostNameType.Unknown)
            ModelState.AddModelError("Input.MailServer", "Enter the name or address of the mail server, such as mail.example.com.");
        if (user != "" && password == "")
            ModelState.AddModelError("Input.MailPassword", settings.MailServer == "" ? "Enter the password for this username." : "Enter the password again, because the server or username changed.");
        if (user == "" && typed != "")
            ModelState.AddModelError("Input.MailUser", "Enter the username that this password is for.");
        if (user != "" && Input.MailSecurity == MailSecurity.None)
            ModelState.AddModelError("Input.MailSecurity", "A password is only sent over an encrypted connection.");
        if (!MailboxAddress.TryParse(Input.MailFrom, out var from))
            ModelState.AddModelError("Input.MailFrom", "Enter the address that messages come from.");
        if (!InternetAddressList.TryParse(Input.MailTo, out var to) || to.Count == 0 || to.Any(a => a is not MailboxAddress { Address: var address } || !address.Contains('@')))
            ModelState.AddModelError("Input.MailTo", "Enter one or more email addresses, separated by commas.");

        (settings.MailServer, settings.MailPort, settings.MailSecurity, settings.MailUser) = (server, Input.MailPort, Input.MailSecurity, user);
        settings.ProtectedMailPassword = user == "" ? "" : password;
        (settings.MailFrom, settings.MailTo) = (from?.Address ?? "", Input.MailTo?.Trim() ?? "");
    }

    private async Task<AlertSettings?> LoadAsync(CancellationToken ct)
    {
        Current = await db.Alerts.AsNoTracking().OrderByDescending(a => a.FirstSeen).ToListAsync(ct);
        LastBackup = await db.LastBackup.AsNoTracking().SingleOrDefaultAsync(ct);
        var settings = await db.AlertSettings.SingleOrDefaultAsync(ct);
        (WebhookHost, HasPassword, HasReceiver) = (settings?.WebhookHost ?? "", settings?.ProtectedMailPassword is { Length: > 0 }, settings?.HasReceiver == true);
        return settings;
    }
}
