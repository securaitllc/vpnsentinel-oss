using Microsoft.EntityFrameworkCore;
using VpnSentinel.Domain;

namespace VpnSentinel.Data;

public class SentinelDbContext : DbContext
{
    public SentinelDbContext(DbContextOptions<SentinelDbContext> options) : base(options) { }

    public DbSet<Offender> Offenders => Set<Offender>();
    public DbSet<LoginFailure> LoginFailures => Set<LoginFailure>();
    public DbSet<ProbeEvent> ProbeEvents => Set<ProbeEvent>();
    public DbSet<IpBlock> IpBlocks => Set<IpBlock>();
    public DbSet<ThreatIntel> ThreatIntel => Set<ThreatIntel>();
    public DbSet<AllowlistEntry> Allowlist => Set<AllowlistEntry>();
    public DbSet<FeedAudit> FeedAudit => Set<FeedAudit>();
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<AppSetting> Settings => Set<AppSetting>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<Offender>(e =>
        {
            e.HasIndex(x => x.IpAddress).IsUnique();
            e.HasIndex(x => x.Status);
            e.HasIndex(x => x.LastSeenUtc);
            e.HasIndex(x => x.FirstSeenUtc);   // "Latest offenders" / New-24h ordering by first seen
            e.HasIndex(x => x.AsnNumber);
            e.HasIndex(x => x.CountryCode);
        });

        b.Entity<LoginFailure>(e =>
        {
            e.HasIndex(x => x.IpAddress);
            e.HasIndex(x => x.TimestampUtc);
            // FirewallName/Username single-col indexes dropped — covered by the composite
            // IX_LF_Firewall_Ts_Ip / IX_LF_User_Ts_Ip (same leftmost col) built in IndexBuilderWorker.
            // Idempotent ingest: same source event never counted twice.
            e.HasIndex(x => x.SourceEventId).IsUnique()
                .HasFilter("\"SourceEventId\" IS NOT NULL");
            e.HasOne(x => x.Offender).WithMany(o => o.Failures)
                .HasForeignKey(x => x.OffenderId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<ProbeEvent>(e =>
        {
            // Lean on purpose: time + IP for the windowed scan rule and per-IP drilldown; unique SourceEventId
            // for idempotent ingest. No OffenderId index — the FK is covered by per-IP queries + short retention.
            e.HasIndex(x => x.TimestampUtc);
            e.HasIndex(x => x.IpAddress);
            e.HasIndex(x => x.SourceEventId).IsUnique()
                .HasFilter("\"SourceEventId\" IS NOT NULL");
            e.HasOne(x => x.Offender).WithMany()
                .HasForeignKey(x => x.OffenderId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<IpBlock>(e =>
        {
            e.HasIndex(x => x.IpAddress);
            e.HasIndex(x => x.Status);
            e.HasIndex(x => x.ExpiresAtUtc);
            e.HasOne(x => x.Offender).WithMany(o => o.Blocks)
                .HasForeignKey(x => x.OffenderId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<ThreatIntel>(e =>
        {
            e.HasIndex(x => x.IpAddress);
            e.HasIndex(x => x.CheckedAtUtc);
        });

        b.Entity<AllowlistEntry>(e => e.HasIndex(x => x.IpOrCidr).IsUnique());



        b.Entity<FeedAudit>(e => e.HasIndex(x => x.TimestampUtc));

        b.Entity<AppUser>(e => e.HasIndex(x => x.Username).IsUnique());

        b.Entity<AppSetting>(e => e.HasIndex(x => x.Key).IsUnique());
    }
}
