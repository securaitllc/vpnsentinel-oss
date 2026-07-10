using Microsoft.EntityFrameworkCore;

namespace VpnSentinel.Data;

/// <summary>Non-destructive SQLite schema reconciliation: ALTER TABLE ADD COLUMN for model columns missing from live
/// tables (EnsureCreated doesn't migrate). Idempotent; prefer EF migrations in production.</summary>
public static class DbSchemaGuard
{
    /// <summary>CREATE TABLE IF NOT EXISTS for model tables missing from the live DB (EnsureCreated only builds the full
    /// schema on first creation, never adds a new table to an existing DB). Columns/indexes are then reconciled by the
    /// methods below. Idempotent; returns the count created.</summary>
    public static async Task<int> EnsureTablesAsync(
        SentinelDbContext db, ILogger logger, CancellationToken ct = default)
    {
        var conn = db.Database.GetDbConnection();
        if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);

        var tables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var list = conn.CreateCommand())
        {
            list.CommandText = "SELECT name FROM sqlite_master WHERE type='table';";
            await using var r = await list.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct)) tables.Add(r.GetString(0));
        }

        var created = new List<string>();
        foreach (var entity in db.Model.GetEntityTypes())
        {
            var table = entity.GetTableName();
            if (string.IsNullOrEmpty(table) || tables.Contains(table)) continue;

            var pk = entity.FindPrimaryKey();
            var cols = new List<string>();
            foreach (var prop in entity.GetProperties())
            {
                var col = prop.GetColumnName();
                if (string.IsNullOrEmpty(col)) continue;
                var single = pk is not null && pk.Properties.Count == 1 && pk.Properties[0] == prop;
                if (single && (prop.ClrType == typeof(int) || prop.ClrType == typeof(long)))
                    cols.Add($"\"{col}\" INTEGER PRIMARY KEY AUTOINCREMENT");
                else
                    cols.Add($"\"{col}\" {SqliteType(prop.ClrType)}{(prop.IsNullable ? "" : " NOT NULL")}");
            }
            await using var create = conn.CreateCommand();
            create.CommandText = $"CREATE TABLE IF NOT EXISTS \"{table}\" ({string.Join(", ", cols)});";
            await create.ExecuteNonQueryAsync(ct);
            created.Add(table);
        }

        if (created.Count > 0)
            logger.LogWarning("DB tables created (non-destructive): {Count}: {Tables}",
                created.Count, string.Join(", ", created));
        return created.Count;
    }

    /// <summary>Adds missing model columns; returns the "Table.Column" list added (empty if current).</summary>
    public static async Task<IReadOnlyList<string>> EnsureColumnsAsync(
        SentinelDbContext db, ILogger logger, CancellationToken ct = default)
    {
        var added = new List<string>();
        var conn = db.Database.GetDbConnection();
        if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);

        foreach (var entity in db.Model.GetEntityTypes())
        {
            var table = entity.GetTableName();
            if (string.IsNullOrEmpty(table)) continue;

            var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            await using (var pragma = conn.CreateCommand())
            {
                pragma.CommandText = $"PRAGMA table_info(\"{table}\");";
                await using var r = await pragma.ExecuteReaderAsync(ct);
                while (await r.ReadAsync(ct)) existing.Add(r.GetString(1)); // col 1 = name
            }
            if (existing.Count == 0) continue; // table absent — EnsureCreated handles it

            foreach (var prop in entity.GetProperties())
            {
                var col = prop.GetColumnName();
                if (string.IsNullOrEmpty(col) || existing.Contains(col)) continue;

                var sqlType = SqliteType(prop.ClrType);
                // NOT NULL on a table with existing rows needs a default.
                var nullClause = prop.IsNullable ? "" : $" NOT NULL DEFAULT {DefaultLiteral(prop.ClrType)}";
                var sql = $"ALTER TABLE \"{table}\" ADD COLUMN \"{col}\" {sqlType}{nullClause};";

                await using var alter = conn.CreateCommand();
                alter.CommandText = sql;
                await alter.ExecuteNonQueryAsync(ct);
                added.Add($"{table}.{col}");
            }
        }

        if (added.Count > 0)
            logger.LogWarning("DB schema reconciled (non-destructive): added {Count} column(s): {Cols}",
                added.Count, string.Join(", ", added));
        return added;
    }

    /// <summary>CREATE INDEX IF NOT EXISTS for model indexes missing from the live DB (EnsureCreated builds them only on
    /// first creation). Idempotent; runs ANALYZE when it creates any. Returns the count created.</summary>
    public static async Task<int> EnsureIndexesAsync(
        SentinelDbContext db, ILogger logger, CancellationToken ct = default)
    {
        var conn = db.Database.GetDbConnection();
        if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);

        var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var list = conn.CreateCommand())
        {
            list.CommandText = "SELECT name FROM sqlite_master WHERE type='index';";
            await using var r = await list.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct)) existing.Add(r.GetString(0));
        }

        // Skip indexes on not-yet-created tables, else CREATE INDEX throws and aborts the rest of reconciliation.
        var tables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var tbl = conn.CreateCommand())
        {
            tbl.CommandText = "SELECT name FROM sqlite_master WHERE type='table';";
            await using var r = await tbl.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct)) tables.Add(r.GetString(0));
        }

        // EF-model indexes deliberately superseded by a manually-built composite (IndexBuilderWorker) and
        // dropped there — don't recreate them here. IX_LoginFailures_OffenderId is the FK convention index,
        // fully covered by IX_LF_Offender_Ts (OffenderId leftmost).
        var superseded = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "IX_LoginFailures_OffenderId" };

        var created = new List<string>();
        foreach (var entity in db.Model.GetEntityTypes())
        {
            var table = entity.GetTableName();
            if (string.IsNullOrEmpty(table)) continue;
            if (!tables.Contains(table))
            {
                logger.LogWarning("Skipping index creation for missing table '{Table}'.", table);
                continue;
            }
            foreach (var index in entity.GetIndexes())
            {
                var name = index.GetDatabaseName();
                if (string.IsNullOrEmpty(name) || existing.Contains(name) || superseded.Contains(name)) continue;

                var cols = string.Join(", ", index.Properties.Select(p => $"\"{p.GetColumnName()}\""));
                var unique = index.IsUnique ? "UNIQUE " : "";
                var filter = index.GetFilter();
                var where = string.IsNullOrEmpty(filter) ? "" : $" WHERE {filter}";
                await using var create = conn.CreateCommand();
                create.CommandText = $"CREATE {unique}INDEX IF NOT EXISTS \"{name}\" ON \"{table}\" ({cols}){where};";
                await create.ExecuteNonQueryAsync(ct);
                created.Add(name);
            }
        }

        if (created.Count > 0)
        {
            logger.LogWarning("DB indexes created (non-destructive): {Count}: {Names}",
                created.Count, string.Join(", ", created));
            // New indexes are invisible to the planner until stats exist.
            await using var analyze = conn.CreateCommand();
            analyze.CommandText = "ANALYZE;";
            await analyze.ExecuteNonQueryAsync(ct);
        }
        return created.Count;
    }

    private static string SqliteType(Type clr)
    {
        clr = Nullable.GetUnderlyingType(clr) ?? clr;
        if (clr.IsEnum) return "INTEGER";
        return clr switch
        {
            _ when clr == typeof(bool) || clr == typeof(byte) || clr == typeof(short)
                || clr == typeof(int) || clr == typeof(long) => "INTEGER",
            _ when clr == typeof(float) || clr == typeof(double) => "REAL",
            _ when clr == typeof(byte[]) => "BLOB",
            _ => "TEXT", // string/DateTime/Guid/decimal: EF stores as TEXT on SQLite
        };
    }

    private static string DefaultLiteral(Type clr)
    {
        clr = Nullable.GetUnderlyingType(clr) ?? clr;
        if (clr.IsEnum) return "0";

        // '' won't materialize back into a DateTime; use the MinValue text form that round-trips through EF.
        if (clr == typeof(DateTime) || clr == typeof(DateTimeOffset)) return "'0001-01-01 00:00:00'";

        return SqliteType(clr) switch
        {
            "INTEGER" or "REAL" => "0",
            "BLOB" => "x''",
            _ => "''",
        };
    }
}
