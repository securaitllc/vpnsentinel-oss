using VpnSentinel.Config;
using VpnSentinel.Domain;
using VpnSentinel.Engine;

int failures = 0;

void Check(string name, bool actual, bool expected)
{
    var ok = actual == expected;
    if (!ok) failures++;
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}  (got {actual}, want {expected})");
}


// --- Range resolver: new 8h/12h tokens + datetime (not just date) from/to ---
void CheckSpan(string name, (DateTime? From, DateTime To) r, double expectHours)
{
    var ok = r.From is { } f && Math.Abs((r.To - f).TotalHours - expectHours) < 0.05;
    if (!ok) failures++;
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}  (got {(r.From is { } ff ? (r.To - ff).TotalHours : double.NaN):0.##}h, want {expectHours}h)");
}
CheckSpan("range 8h resolves to an 8h window", VpnSentinel.Api.Ranges.Resolve("8h", null, null), 8);
CheckSpan("range 12h resolves to a 12h window", VpnSentinel.Api.Ranges.Resolve("12h", null, null), 12);

var dt = VpnSentinel.Api.Ranges.Resolve(null, "2026-06-22 14:30", "2026-06-22 16:00");
Check("datetime from/to keeps the minutes (14:30→16:00 = 1.5h)",
    dt.From is { } df && Math.Abs((dt.To - df).TotalHours - 1.5) < 0.01, true);

// --- Threat-feed block attribution: a manual run records the operator; the scheduled worker doesn't ---
void CheckStr(string name, string actual, string expected)
{
    var ok = actual == expected;
    if (!ok) failures++;
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}  (got \"{actual}\", want \"{expected}\")");
}
CheckStr("manual threat-feed run records the user in the block reason",
    ThreatFeedImporter.BlockReason("Spamhaus", "alice"), "threat-feed: Spamhaus (run by alice)");
CheckStr("scheduled threat-feed run (no actor) stays anonymous",
    ThreatFeedImporter.BlockReason("Spamhaus", null), "threat-feed: Spamhaus");
CheckStr("blank actor is treated as no actor",
    ThreatFeedImporter.BlockReason("Spamhaus", "   "), "threat-feed: Spamhaus");

// --- Client-IP normalization: audit must record clean IPv4, not dual-stack noise (::ffff:.. / ::1) ---
CheckStr("IPv4-mapped IPv6 collapses to plain IPv4",
    VpnSentinel.IpUtil.NormalizeClientIp("::ffff:203.0.113.9") ?? "", "203.0.113.9");
CheckStr("IPv6 loopback ::1 becomes 127.0.0.1",
    VpnSentinel.IpUtil.NormalizeClientIp("::1") ?? "", "127.0.0.1");
CheckStr("plain IPv4 is left unchanged",
    VpnSentinel.IpUtil.NormalizeClientIp("198.51.100.7") ?? "", "198.51.100.7");
CheckStr("genuine IPv6 is preserved",
    VpnSentinel.IpUtil.NormalizeClientIp("2001:db8::5") ?? "", "2001:db8::5");

// --- Threat-feed entry detection: IP/CIDR vs domain vs neither (drives allow/block routing) ---
void CheckKind(string name, string token, string expectKind, string? expectVal = null)
{
    var (k, v) = ThreatFeedImporter.ClassifyEntry(token);
    var ok = k == expectKind && (expectVal is null || v == expectVal);
    if (!ok) failures++;
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}  (got {k}/{v ?? "-"}, want {expectKind}/{expectVal ?? "*"})");
}
CheckKind("plain IPv4 → ip", "203.0.113.9", "ip", "203.0.113.9");
CheckKind("IPv4 CIDR → ip", "203.0.113.0/24", "ip", "203.0.113.0/24");
CheckKind("IPv6 → ip", "2001:db8::1", "ip");
CheckKind("domain → domain", "evil.example.com", "domain", "evil.example.com");
CheckKind("wildcard domain → domain", "*.bad.example.org", "domain", "*.bad.example.org");
CheckKind("URL strips to domain", "http://malware.test.io/path", "domain", "malware.test.io");
CheckKind("junk → none", "not a host!!", "none");

// --- Auto-block decision: the MAIN mechanism must fire on the failure COUNT alone, every time ---
// Guards a regression: an IP reached 28 failures with MinTotalFailures=25 and was NOT blocked,
// because the old rule ANDed a MinDistinctDays>=2 gate onto the count. The count is authoritative now.
var bp = new BlockPolicyOptions();   // MinTotalFailures=25, MinDistinctDays=2, lifetime/firewall lanes off
bool Blocks(int windowFailures, int distinctDays, int total = 0, int firewalls = 0, BlockPolicyOptions? pol = null)
    => BlockEngine.Decide(windowFailures, distinctDays, total, firewalls, pol ?? bp).Block;

Check("REPORTED BUG: 28 failures on a single day MUST block (count is authoritative)",
    Blocks(windowFailures: 28, distinctDays: 1), expected: true);
Check("threshold exactly (25) on one day blocks",
    Blocks(windowFailures: 25, distinctDays: 1), expected: true);
Check("below threshold (24) on one day does NOT block",
    Blocks(windowFailures: 24, distinctDays: 1), expected: false);
Check("persistence lane: 13 failures over 2 distinct days blocks (>= half the volume floor)",
    Blocks(windowFailures: 13, distinctDays: 2), expected: true);
Check("persistence lane: 10 failures over 2 days does NOT block (below half-floor of 12)",
    Blocks(windowFailures: 10, distinctDays: 2), expected: false);
Check("noise: 5 failures over 3 days does NOT block",
    Blocks(windowFailures: 5, distinctDays: 3), expected: false);

var bpLifetime = new BlockPolicyOptions { MinLifetimeFailures = 25 };
Check("lifetime lane: 30 all-time failures block even with a cold window",
    Blocks(windowFailures: 0, distinctDays: 0, total: 30, pol: bpLifetime), expected: true);

var bpSpread = new BlockPolicyOptions { MinDistinctFirewalls = 3 };
Check("firewall-spread lane: sprayed 4 firewalls blocks with few per-firewall failures",
    Blocks(windowFailures: 2, distinctDays: 1, firewalls: 4, pol: bpSpread), expected: true);

Check("block reason names the count for a same-day volume hit",
    BlockEngine.Decide(28, 1, 0, 0, bp).Reason.Contains("28 failures"), expected: true);

Console.WriteLine(failures == 0 ? "\nALL PASS" : $"\n{failures} FAILED");
return failures == 0 ? 0 : 1;
