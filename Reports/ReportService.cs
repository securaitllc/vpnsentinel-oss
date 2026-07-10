using Microsoft.EntityFrameworkCore;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;
using VpnSentinel.Data;
using VpnSentinel.Domain;

namespace VpnSentinel.Reports;

/// <summary>Builds the management PDF summary of VPN offender activity.</summary>
public class ReportService
{
    private readonly SentinelDbContext _db;
    public ReportService(SentinelDbContext db) => _db = db;

    public async Task<byte[]> BuildAsync(string? range, DateTime nowUtc, CancellationToken ct)
    {
        var from = range?.ToLowerInvariant() switch
        {
            "24h" => nowUtc.AddDays(-1),
            "7d" => nowUtc.AddDays(-7),
            "30d" => nowUtc.AddDays(-30),
            "1y" => nowUtc.AddYears(-1),
            _ => (DateTime?)null
        };
        var q = _db.Offenders.AsNoTracking().Where(o => from == null || o.LastSeenUtc >= from);

        var total = await q.CountAsync(ct);
        var blocked = await q.CountAsync(o => o.Status == OffenderStatus.Blocked, ct);
        var pending = await q.CountAsync(o => o.Status == OffenderStatus.PendingReview, ct);
        var cleared = await q.CountAsync(o => o.Status == OffenderStatus.Cleared, ct);
        var activeBlocks = await _db.IpBlocks.CountAsync(b =>
            (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended) && b.ExpiresAtUtc > nowUtc, ct);

        var topOffenders = await q.OrderByDescending(o => o.RiskScore).ThenByDescending(o => o.TotalFailures)
            .Take(20)
            .Select(o => new { o.IpAddress, o.RiskScore, o.CountryCode, o.AsnNumber, o.AsnName,
                o.Firewalls, o.TotalFailures, Status = o.Status.ToString() })
            .ToListAsync(ct);

        var topAsns = await q.Where(o => o.AsnNumber != null)
            .GroupBy(o => new { o.AsnNumber, o.AsnName })
            .Select(g => new { g.Key.AsnNumber, g.Key.AsnName, Ips = g.Count(), Failures = g.Sum(o => o.TotalFailures) })
            .OrderByDescending(x => x.Failures).Take(10).ToListAsync(ct);

        var topCountries = await q.Where(o => o.CountryCode != null)
            .GroupBy(o => o.CountryCode)
            .Select(g => new { Cc = g.Key, Ips = g.Count(), Failures = g.Sum(o => o.TotalFailures) })
            .OrderByDescending(x => x.Failures).Take(10).ToListAsync(ct);

        var pendingList = await q.Where(o => o.Status == OffenderStatus.PendingReview)
            .OrderByDescending(o => o.RiskScore).Take(25)
            .Select(o => new { o.IpAddress, o.RiskScore, o.CountryCode, o.AsnNumber, o.Firewalls })
            .ToListAsync(ct);

        var rangeLabel = range ?? "all time";

        return Document.Create(doc =>
        {
            doc.Page(page =>
            {
                page.Size(PageSizes.A4);
                page.Margin(36);
                page.DefaultTextStyle(t => t.FontSize(9).FontColor("#222"));

                page.Header().Column(col =>
                {
                    col.Item().Text("VPN Login Sentinel — Management Report").FontSize(18).Bold().FontColor("#1f6feb");
                    col.Item().Text($"Failed SSL-VPN offender summary · range: {rangeLabel} · generated {nowUtc:yyyy-MM-dd HH:mm} UTC")
                        .FontSize(9).FontColor("#666");
                    col.Item().PaddingTop(6).LineHorizontal(1).LineColor("#ccc");
                });

                page.Content().PaddingVertical(10).Column(col =>
                {
                    col.Spacing(14);

                    col.Item().Row(row =>
                    {
                        void Card(string label, string value, string color) =>
                            row.RelativeItem().Border(1).BorderColor("#ddd").Padding(8).Column(c =>
                            {
                                c.Item().Text(label).FontSize(8).FontColor("#666");
                                c.Item().Text(value).FontSize(18).Bold().FontColor(color);
                            });
                        Card("Total offenders", total.ToString(), "#1f6feb");
                        Card("Blocked", blocked.ToString(), "#d1242f");
                        Card("Pending review", pending.ToString(), "#9a6700");
                        Card("Cleared", cleared.ToString(), "#1a7f37");
                        Card("Active in feed", activeBlocks.ToString(), "#d1242f");
                    });

                    Section(col, "Top offenders by risk");
                    col.Item().Table(t =>
                    {
                        t.ColumnsDefinition(c => { c.RelativeColumn(2.2f); c.RelativeColumn(0.8f);
                            c.RelativeColumn(0.8f); c.RelativeColumn(2.2f); c.RelativeColumn(2.4f);
                            c.RelativeColumn(1f); c.RelativeColumn(1.4f); });
                        Head(t, "IP", "Risk", "CC", "ASN", "Firewall", "Fails", "Status");
                        foreach (var o in topOffenders)
                            Cells(t, o.IpAddress, o.RiskScore.ToString(), o.CountryCode ?? "",
                                $"{o.AsnNumber} {o.AsnName}", o.Firewalls ?? "", o.TotalFailures.ToString(), o.Status);
                    });

                    col.Item().Row(row =>
                    {
                        row.RelativeItem().Column(c =>
                        {
                            Section(c, "Top ASNs");
                            c.Item().Table(t =>
                            {
                                t.ColumnsDefinition(cd => { cd.RelativeColumn(3); cd.RelativeColumn(1); cd.RelativeColumn(1); });
                                Head(t, "ASN", "IPs", "Fails");
                                foreach (var a in topAsns)
                                    Cells(t, $"{a.AsnNumber} {a.AsnName}", a.Ips.ToString(), a.Failures.ToString());
                            });
                        });
                        row.ConstantItem(16);
                        row.RelativeItem().Column(c =>
                        {
                            Section(c, "Top countries");
                            c.Item().Table(t =>
                            {
                                t.ColumnsDefinition(cd => { cd.RelativeColumn(2); cd.RelativeColumn(1); cd.RelativeColumn(1); });
                                Head(t, "Country", "IPs", "Fails");
                                foreach (var cc in topCountries)
                                    Cells(t, cc.Cc ?? "", cc.Ips.ToString(), cc.Failures.ToString());
                            });
                        });
                    });

                    Section(col, $"Pending review ({pending}) — action required");
                    if (pendingList.Count == 0)
                        col.Item().Text("None.").FontColor("#666");
                    else
                        col.Item().Table(t =>
                        {
                            t.ColumnsDefinition(c => { c.RelativeColumn(2.2f); c.RelativeColumn(0.8f);
                                c.RelativeColumn(0.8f); c.RelativeColumn(2f); c.RelativeColumn(2.4f); });
                            Head(t, "IP", "Risk", "CC", "ASN", "Firewall");
                            foreach (var o in pendingList)
                                Cells(t, o.IpAddress, o.RiskScore.ToString(), o.CountryCode ?? "",
                                    o.AsnNumber ?? "", o.Firewalls ?? "");
                        });
                });

                page.Footer().AlignCenter().Text(t =>
                {
                    t.Span("VPN Login Sentinel · Confidential · Page ");
                    t.CurrentPageNumber(); t.Span(" / "); t.TotalPages();
                });
            });
        }).GeneratePdf();
    }

    private static void Section(ColumnDescriptor col, string title) =>
        col.Item().PaddingTop(4).Text(title).FontSize(12).Bold().FontColor("#1f6feb");

    private static void Head(TableDescriptor t, params string[] cols)
    {
        foreach (var c in cols)
            t.Cell().Background("#1f6feb").Padding(4).Text(c).FontColor("#fff").Bold().FontSize(8);
    }

    private static void Cells(TableDescriptor t, params string[] cols)
    {
        foreach (var c in cols)
            t.Cell().BorderBottom(1).BorderColor("#eee").Padding(4).Text(c).FontSize(8);
    }
}
