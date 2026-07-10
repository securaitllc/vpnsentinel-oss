using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace VpnSentinel.Data;

/// <summary>Applies performance/safety pragmas to every pooled connection on open.</summary>
public sealed class SqlitePragmaInterceptor : DbConnectionInterceptor
{
    // journal_mode=WAL asserted per-connection: synchronous=NORMAL is only crash-safe under WAL.
    private const string Pragmas =
        "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=400; " +
        "PRAGMA cache_size=-65536; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=536870912;";

    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData)
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = Pragmas;
        cmd.ExecuteNonQuery();
    }

    public override async Task ConnectionOpenedAsync(
        DbConnection connection, ConnectionEndEventData eventData, CancellationToken ct = default)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = Pragmas;
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
