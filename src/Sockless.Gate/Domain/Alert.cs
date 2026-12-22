namespace Sockless.Gate.Domain;

/// <summary>What alerts can be turned on and off by. Stored as a number, so values must not be renumbered.</summary>
public enum AlertKind { Certificates = 0, Services = 1, Errors = 2, Blocked = 3, Statistics = 4, Backups = 5, Backends = 6 }

public static class AlertKinds
{
    public static string Label(this AlertKind kind) => kind switch
    {
        AlertKind.Certificates => "Certificates that expire or don't arrive",
        AlertKind.Services => "Traefik, CrowdSec and routes that don't work",
        AlertKind.Errors => "Sites that answer many requests with an error",
        AlertKind.Blocked => "Many more blocked requests than usual",
        AlertKind.Statistics => "Statistics that stop",
        AlertKind.Backups => "Backups that stop",
        _ => "Backends that don't answer",
    };
}

/// <summary>A problem that is going on. Kept in the database, so a restart neither forgets nor repeats it.</summary>
public sealed class Alert
{
    /// <summary>Says what it is about, such as "crowdsec" or "errors:{host}".</summary>
    public required string Key { get; init; }
    public AlertKind Kind { get; init; }
    public required string Title { get; set; }
    public string Message { get; set; } = "";

    /// <summary>Rises when it gets worse, and is then announced again.</summary>
    public int Stage { get; set; }
    public DateTimeOffset FirstSeen { get; init; }
    public DateTimeOffset LastSeen { get; set; }
    public DateTimeOffset? AnnouncedAt { get; set; }
}

/// <summary>What the receiver of the webhook understands.</summary>
public enum WebhookFormat { Off, Slack, Discord, Ntfy, Json }

public enum MailSecurity
{
    /// <summary>Starts unencrypted and then has to switch, usually port 587.</summary>
    StartTls,

    /// <summary>Encrypted from the start, usually port 465.</summary>
    Tls,

    /// <summary>For a mail server on your own network that needs no login.</summary>
    None,
}

/// <summary>Where alerts go. There is at most one row.</summary>
public sealed class AlertSettings
{
    public const int OnlyId = 1;

    public int Id { get; init; } = OnlyId;
    public WebhookFormat WebhookFormat { get; set; }

    /// <summary>Encrypted with Data Protection, because whoever has the address can send messages.</summary>
    public string ProtectedWebhookUrl { get; set; } = "";
    public string WebhookHost { get; set; } = "";

    /// <summary>Empty means no email.</summary>
    public string MailServer { get; set; } = "";
    public int MailPort { get; set; } = 587;
    public MailSecurity MailSecurity { get; set; }
    public string MailUser { get; set; } = "";

    /// <summary>Encrypted with Data Protection.</summary>
    public string ProtectedMailPassword { get; set; } = "";
    public string MailFrom { get; set; } = "";
    public string MailTo { get; set; } = "";
    public List<AlertKind> Muted { get; set; } = [];

    /// <summary>How old the last backup may get, in days.</summary>
    public int BackupDays { get; set; } = DefaultBackupDays;
    public const int DefaultBackupDays = 2;

    /// <summary>Also sends what happened last week, every Monday.</summary>
    public bool WeeklySummary { get; set; }

    /// <summary>The Monday on which the last summary was due.</summary>
    public DateTimeOffset? SummarySentFor { get; set; }

    public bool HasReceiver => WebhookFormat != WebhookFormat.Off || MailServer != "";

    public object Snapshot() => new
    {
        WebhookFormat = WebhookFormat.ToString(), WebhookHost, MailServer, MailPort, MailSecurity = MailSecurity.ToString(), MailUser, MailFrom, MailTo,
        Muted = Muted.Select(k => k.ToString()).ToArray(), BackupDays, WeeklySummary,
    };
}

/// <summary>Written by deploy/backup.sh and restore.sh, straight into the database. There is at most one row.</summary>
public sealed class LastBackup
{
    public const int OnlyId = 1;

    public int Id { get; init; } = OnlyId;
    public DateTimeOffset At { get; init; }
    public long Bytes { get; init; }
}
