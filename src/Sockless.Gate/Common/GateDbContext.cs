using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Common;

public enum GateLock : long { Routing = 7301, Users = 7302 }

public sealed class GateDbContext(DbContextOptions<GateDbContext> options) : IdentityUserContext<GateUser, Guid>(options)
{
    public DbSet<ProxyHost> Hosts => Set<ProxyHost>();
    public DbSet<AccessPolicy> AccessPolicies => Set<AccessPolicy>();
    public DbSet<Certificate> Certificates => Set<Certificate>();
    public DbSet<CertIssuer> Issuers => Set<CertIssuer>();
    public DbSet<FirewallRule> FirewallRules => Set<FirewallRule>();
    public DbSet<SignInService> SignInServices => Set<SignInService>();
    public DbSet<PortConnection> PortConnections => Set<PortConnection>();
    public DbSet<DnsAccount> DnsAccounts => Set<DnsAccount>();
    public DbSet<RoutingSettings> Settings => Set<RoutingSettings>();
    public DbSet<TrafficBucket> Traffic => Set<TrafficBucket>();
    public DbSet<VisitBucket> Visits => Set<VisitBucket>();
    public DbSet<BlockedRequest> BlockedRequests => Set<BlockedRequest>();
    public DbSet<LogPosition> LogPosition => Set<LogPosition>();
    public DbSet<TrialMatch> TrialMatches => Set<TrialMatch>();
    public DbSet<TrialPosition> TrialPosition => Set<TrialPosition>();
    public DbSet<Alert> Alerts => Set<Alert>();
    public DbSet<AlertSettings> AlertSettings => Set<AlertSettings>();
    public DbSet<LastBackup> LastBackup => Set<LastBackup>();
    public DbSet<ApiToken> ApiTokens => Set<ApiToken>();
    public DbSet<AuditEntry> Audit => Set<AuditEntry>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<GateUser>().Property(u => u.Role).HasConversion<string>();
        // The Identity schema with passkeys also shortens these. They stay as long as they were: the key of an external account is the
        // address of its provider and its id there.
        builder.Entity<GateUser>().Property(u => u.PhoneNumber).Metadata.SetMaxLength(null);
        builder.Entity<IdentityUserLogin<Guid>>().Property(l => l.LoginProvider).Metadata.SetMaxLength(null);
        builder.Entity<IdentityUserLogin<Guid>>().Property(l => l.ProviderKey).Metadata.SetMaxLength(null);
        builder.Entity<IdentityUserToken<Guid>>().Property(t => t.LoginProvider).Metadata.SetMaxLength(null);
        builder.Entity<IdentityUserToken<Guid>>().Property(t => t.Name).Metadata.SetMaxLength(null);

        builder.Entity<ProxyHost>(e =>
        {
            e.Property(h => h.Id).ValueGeneratedNever();
            e.Property(h => h.CertificateSource).HasConversion<string>();
            e.Property(h => h.CrowdSecOutage).HasConversion<string>();
            e.Property(h => h.FirewallLevel).HasConversion<string>().HasDefaultValue(FirewallLevel.Standard);
            e.Property(h => h.RateLimit).HasConversion<string>().HasDefaultValue(RateLimit.Off);
            e.HasOne<AccessPolicy>().WithMany().HasForeignKey(h => h.AccessPolicyId).OnDelete(DeleteBehavior.Restrict);
            e.HasOne<AccessPolicy>().WithMany().HasForeignKey(h => h.TemporaryPolicyId).OnDelete(DeleteBehavior.Restrict);
            e.HasOne<SignInService>().WithMany().HasForeignKey(h => h.SignInServiceId).OnDelete(DeleteBehavior.Restrict);
            e.HasOne<Certificate>().WithMany().HasForeignKey(h => h.CertificateId).OnDelete(DeleteBehavior.Restrict);
            e.HasMany(h => h.Exceptions).WithOne().HasForeignKey(x => x.HostId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(h => h.Routes).WithOne().HasForeignKey(r => r.HostId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<RuleException>(e =>
        {
            e.ToTable("RuleExceptions");
            e.Property(x => x.Id).ValueGeneratedNever();
            e.HasIndex(x => new { x.HostId, x.Rule, x.PathPrefix }).IsUnique();
        });
        builder.Entity<HostRoute>(e =>
        {
            e.ToTable("HostRoutes");
            e.Property(r => r.Id).ValueGeneratedNever();
            e.Property(r => r.RateLimit).HasConversion<string>();
            e.HasIndex(r => new { r.HostId, r.PathPrefix }).IsUnique();
            e.HasOne<AccessPolicy>().WithMany().HasForeignKey(r => r.AccessPolicyId).OnDelete(DeleteBehavior.Restrict);
        });
        // Statistics have no foreign keys to hosts on purpose: they must never block or slow down a routing change.
        builder.Entity<TrafficBucket>(e =>
        {
            e.HasKey(t => new { t.Size, t.Start, t.HostId, t.Outcome, t.Country });
            e.HasIndex(t => t.HostId);
        });
        builder.Entity<VisitBucket>(e =>
        {
            e.HasKey(v => new { v.Size, v.Start, v.HostId, v.Kind, v.Name });
            e.HasIndex(v => v.HostId);
        });
        builder.Entity<BlockedRequest>().HasIndex(b => b.At);
        builder.Entity<TrialMatch>(e =>
        {
            e.HasKey(t => new { t.HostId, t.Day, t.Path, t.Rule });
            e.HasIndex(t => t.Day);
        });
        builder.Entity<TrialPosition>().Property(p => p.Id).ValueGeneratedNever();
        builder.Entity<LogPosition>().Property(p => p.Id).ValueGeneratedNever();
        builder.Entity<RoutingSettings>(e =>
        {
            e.ToTable("Settings");
            e.Property(s => s.Id).ValueGeneratedNever();
            e.Property(s => s.CrowdSecOutage).HasConversion<string>();
            e.HasOne<Certificate>().WithMany().HasForeignKey(s => s.OwnCertificateId).OnDelete(DeleteBehavior.Restrict);
            e.HasData(new RoutingSettings());
        });
        builder.Entity<AccessPolicy>(e =>
        {
            e.Property(p => p.Id).ValueGeneratedNever();
            e.Property(p => p.Kind).HasConversion<string>();
            AsJson(e.Property(p => p.TemporaryRanges)).HasDefaultValueSql("'[]'::jsonb");
            e.HasIndex(p => p.Name).IsUnique();
            e.HasData(
                new { Id = AccessPolicy.PublicId, Name = "Public", Kind = AccessKind.Public, Countries = new List<string>(), AllowedRanges = new List<string>(), TemporaryRanges = new List<TemporaryRange>() },
                new { Id = AccessPolicy.LanOnlyId, Name = "LAN only", Kind = AccessKind.LanOnly, Countries = new List<string>(), AllowedRanges = new List<string>(), TemporaryRanges = new List<TemporaryRange>() });
        });
        builder.Entity<Certificate>(e =>
        {
            e.Property(c => c.Id).ValueGeneratedNever();
            e.HasIndex(c => c.Name).IsUnique();
        });
        builder.Entity<SignInService>(e =>
        {
            e.Property(s => s.Id).ValueGeneratedNever();
            e.HasIndex(s => s.Name).IsUnique();
        });
        builder.Entity<CertIssuer>(e =>
        {
            e.Property(i => i.Id).ValueGeneratedNever();
            e.Property(i => i.Challenge).HasConversion<string>();
            e.HasIndex(i => i.Name).IsUnique();
            e.HasOne<DnsAccount>().WithMany().HasForeignKey(i => i.DnsProvider).OnDelete(DeleteBehavior.Restrict);
        });
        builder.Entity<DnsAccount>().HasKey(a => a.Provider);
        builder.Entity<Alert>().HasKey(a => a.Key);
        builder.Entity<AlertSettings>(e =>
        {
            e.Property(s => s.Id).ValueGeneratedNever();
            e.Property(s => s.BackupDays).HasDefaultValue(Domain.AlertSettings.DefaultBackupDays);
            e.Property(s => s.WebhookFormat).HasConversion<string>();
            e.Property(s => s.MailSecurity).HasConversion<string>();
        });
        builder.Entity<LastBackup>().Property(b => b.Id).ValueGeneratedNever();
        builder.Entity<ApiToken>(e =>
        {
            e.Property(t => t.Id).ValueGeneratedNever();
            e.HasIndex(t => t.Hash).IsUnique();
        });
        builder.Entity<PortConnection>().Property(c => c.Id).ValueGeneratedNever();
        builder.Entity<FirewallRule>(e =>
        {
            e.Property(r => r.Id).ValueGeneratedNever();
            AsJson(e.Property(r => r.Conditions));
        });
        builder.Entity<AuditEntry>(e =>
        {
            e.Property(a => a.Before).HasColumnType("jsonb");
            e.Property(a => a.After).HasColumnType("jsonb");
            e.HasIndex(a => a.At);
            e.HasIndex(a => a.Action);
        });
    }

    private static PropertyBuilder<List<T>> AsJson<T>(PropertyBuilder<List<T>> list) => list.HasColumnType("jsonb").HasConversion(
        items => JsonSerializer.Serialize(items, (JsonSerializerOptions?)null), json => JsonSerializer.Deserialize<List<T>>(json, (JsonSerializerOptions?)null)!,
        new ValueComparer<List<T>>((a, b) => a!.SequenceEqual(b!), items => items.Aggregate(0, (hash, item) => HashCode.Combine(hash, item)), items => items.ToList()));

    /// <summary>Serialises changes that must see each other. Released when the transaction ends.</summary>
    public Task LockAsync(GateLock which, CancellationToken ct) =>
        Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock({(long)which})", ct);

    public async Task<RoutingState> LoadRoutingAsync(CancellationToken ct) => new()
    {
        Settings = await Settings.SingleAsync(ct),
        Hosts = await Hosts.Include(h => h.Routes.OrderBy(r => r.PathPrefix)).Include(h => h.Exceptions.OrderBy(x => x.PathPrefix).ThenBy(x => x.Rule)).AsSplitQuery().OrderBy(h => h.Name).ThenBy(h => h.Id).ToListAsync(ct),
        Policies = await AccessPolicies.OrderBy(p => p.Name).ToListAsync(ct),
        Certificates = await Certificates.OrderBy(c => c.Name).ToListAsync(ct),
        Issuers = await Issuers.OrderBy(i => i.Label).ThenBy(i => i.Name).ToListAsync(ct),
        DnsAccounts = await DnsAccounts.OrderBy(a => a.Provider).ToListAsync(ct),
        FirewallRules = await FirewallRules.OrderBy(r => r.Name).ToListAsync(ct),
        SignInServices = await SignInServices.OrderBy(s => s.Name).ToListAsync(ct),
    };

    /// <summary>
    /// Tells "every host was removed on purpose" from "this database is new or was lost". In the second case
    /// nothing may be published, or Traefik would drop every route.
    /// </summary>
    public async Task<bool> IsInitialisedAsync(RoutingState state, CancellationToken ct) =>
        state.Hosts.Count > 0 || await Audit.AnyAsync(a => a.Action == AuditActions.HostDeleted, ct);

    /// <summary>The same for certificates. Gate's own address needs one before there is a first host.</summary>
    public async Task<bool> HasCertificateChoicesAsync(RoutingState state, CancellationToken ct) =>
        await IsInitialisedAsync(state, ct) || await Audit.AnyAsync(a => a.Action == "settings.updated" || a.Action == "certificate.uploaded" || a.Action == "issuer.updated", ct);
}
