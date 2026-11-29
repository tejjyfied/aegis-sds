using System.Globalization;
using System.Text;
using System.Threading.Channels;
using Microsoft.Data.Sqlite;

namespace AegisSDS.Core.Activity;

public enum ActivityCategory { App, Vault, Files, Scanner, Dashboard, Settings }

/// <summary>
/// How serious an entry is. Security is for events that may mean someone is trying to get in
/// (failed unlock, lockout, tampered file, wrong file password).
/// </summary>
public enum ActivitySeverity { Info, Success, Warning, Error, Security }

/// <summary>Whether the outcome was good, neutral or bad for the user.</summary>
public enum ActivityTone { Positive, Neutral, Negative }

/// <summary>One line in the Activity Log. Never contains a secret, a full path or vault entry details.</summary>
public sealed record ActivityEvent(
    long Id,
    DateTime TimestampUtc,
    ActivityCategory Category,
    string Action,
    string Message,
    ActivitySeverity Severity,
    ActivityTone Tone)
{
    public DateTime LocalTime => TimestampUtc.ToLocalTime();

    public static ActivityTone DefaultTone(ActivitySeverity severity) => severity switch
    {
        ActivitySeverity.Success => ActivityTone.Positive,
        ActivitySeverity.Info => ActivityTone.Neutral,
        _ => ActivityTone.Negative,
    };
}

/// <summary>Filters for reading the log. Empty sets mean "all".</summary>
public sealed record ActivityQuery
{
    public DateTime? FromUtc { get; init; }
    public DateTime? ToUtc { get; init; }
    public IReadOnlySet<ActivityCategory>? Categories { get; init; }
    public IReadOnlySet<ActivitySeverity>? Severities { get; init; }
    public string? Search { get; init; }
    public int Limit { get; init; } = 2_000;
}

public interface IActivityLog
{
    /// <summary>Raised on a background thread after an entry has been saved.</summary>
    event EventHandler<ActivityEvent>? Written;

    /// <summary>Raised on a background thread after the log was cleared.</summary>
    event EventHandler? Cleared;

    /// <summary>Queues an entry. Never blocks and never throws.</summary>
    void Write(ActivityCategory category, string action, string message,
        ActivitySeverity severity = ActivitySeverity.Info, ActivityTone? tone = null);

    IReadOnlyList<ActivityEvent> Query(ActivityQuery? query = null);

    /// <summary>Deletes every entry, then records that the log was cleared as the first new entry.</summary>
    void Clear();

    void SetRetention(int days, int maxRows);

    /// <summary>Waits until everything queued so far is saved. Used by tests and on exit.</summary>
    Task FlushAsync();
}

/// <summary>
/// The Activity Log, kept in its own SQLite file (activity.db) so it can be read while the vault is locked.
/// That is also why it must never hold secrets: callers pass plain messages built with <see cref="ActivityText"/>.
///
/// Writes go into a queue and are saved by one background task, so logging never slows down or breaks the app.
/// If the log file cannot be written, the entry is dropped rather than throwing into the caller.
/// </summary>
public sealed class ActivityLog : IActivityLog, IDisposable
{
    public const int MaxMessageLength = 500;
    private const int TrimEvery = 200;

    private readonly string _connectionString;
    private readonly Func<DateTime> _utcNow;
    private readonly Channel<Func<SqliteConnection, ActivityEvent?>> _queue =
        Channel.CreateUnbounded<Func<SqliteConnection, ActivityEvent?>>(new UnboundedChannelOptions { SingleReader = true });
    private readonly Task _worker;

    private int _retentionDays = 90;
    private int _maxRows = 50_000;
    private int _writesSinceTrim;

    public ActivityLog(string dbPath, Func<DateTime>? utcNow = null)
    {
        string path = Path.GetFullPath(dbPath);
        string? folder = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(folder)) Directory.CreateDirectory(folder);

        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _connectionString = new SqliteConnectionStringBuilder { DataSource = path, Pooling = false, DefaultTimeout = 10 }.ToString();

        try
        {
            using var conn = Open();
            Exec(conn, "PRAGMA journal_mode=WAL");
            Exec(conn, """
                CREATE TABLE IF NOT EXISTS ActivityEvent (
                    Id INTEGER PRIMARY KEY AUTOINCREMENT,
                    TimestampUtc TEXT NOT NULL,
                    Category TEXT NOT NULL,
                    Action TEXT NOT NULL,
                    Message TEXT NOT NULL,
                    Severity TEXT NOT NULL,
                    Tone TEXT NOT NULL)
                """);
            Exec(conn, "CREATE INDEX IF NOT EXISTS IX_ActivityEvent_Time ON ActivityEvent (TimestampUtc)");
            IsAvailable = true;
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
        {
            IsAvailable = false; // the app still works, it just cannot keep a log
        }

        _worker = Task.Run(RunAsync);
    }

    /// <summary>False if the log file could not be opened. Writes are then ignored.</summary>
    public bool IsAvailable { get; }

    public event EventHandler<ActivityEvent>? Written;
    public event EventHandler? Cleared;

    public void Write(ActivityCategory category, string action, string message,
        ActivitySeverity severity = ActivitySeverity.Info, ActivityTone? tone = null)
    {
        try
        {
            if (!IsAvailable) return;
            var ev = new ActivityEvent(0, _utcNow(), category, Clean(action, 80), Clean(message, MaxMessageLength),
                severity, tone ?? ActivityEvent.DefaultTone(severity));
            _queue.Writer.TryWrite(conn => Insert(conn, ev));
        }
        catch
        {
            // Logging must never break the app.
        }
    }

    public void Clear()
    {
        if (!IsAvailable) return;
        var cleared = new ActivityEvent(0, _utcNow(), ActivityCategory.App, "log.cleared",
            "The Activity Log was cleared.", ActivitySeverity.Warning, ActivityTone.Neutral);
        _queue.Writer.TryWrite(conn =>
        {
            Exec(conn, "DELETE FROM ActivityEvent");
            Cleared?.Invoke(this, EventArgs.Empty);
            return Insert(conn, cleared);
        });
    }

    public void SetRetention(int days, int maxRows)
    {
        _retentionDays = Math.Max(1, days);
        _maxRows = Math.Max(100, maxRows);
        _queue.Writer.TryWrite(conn => { Trim(conn); return null; });
    }

    public Task FlushAsync()
    {
        if (!IsAvailable) return Task.CompletedTask;
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_queue.Writer.TryWrite(_ => { done.TrySetResult(); return null; }))
            done.TrySetResult();
        return done.Task;
    }

    public IReadOnlyList<ActivityEvent> Query(ActivityQuery? query = null)
    {
        query ??= new ActivityQuery();
        var result = new List<ActivityEvent>();
        if (!IsAvailable) return result;

        try
        {
            using var conn = Open();
            using var cmd = conn.CreateCommand();
            var where = new List<string>();

            if (query.FromUtc is DateTime from)
            {
                where.Add("TimestampUtc >= $from");
                cmd.Parameters.AddWithValue("$from", Format(from));
            }
            if (query.ToUtc is DateTime to)
            {
                where.Add("TimestampUtc <= $to");
                cmd.Parameters.AddWithValue("$to", Format(to));
            }
            AddInFilter(cmd, where, "Category", "$c", query.Categories);
            AddInFilter(cmd, where, "Severity", "$s", query.Severities);
            if (!string.IsNullOrWhiteSpace(query.Search))
            {
                where.Add("(Message LIKE $q ESCAPE '\\' OR Action LIKE $q ESCAPE '\\')");
                string escaped = query.Search.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
                cmd.Parameters.AddWithValue("$q", "%" + escaped + "%");
            }

            cmd.CommandText = "SELECT Id, TimestampUtc, Category, Action, Message, Severity, Tone FROM ActivityEvent"
                + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "")
                + " ORDER BY Id DESC LIMIT $limit";
            cmd.Parameters.AddWithValue("$limit", Math.Clamp(query.Limit, 1, 1_000_000));

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (!Enum.TryParse(reader.GetString(2), out ActivityCategory category)) continue;
                if (!Enum.TryParse(reader.GetString(5), out ActivitySeverity severity)) continue;
                if (!Enum.TryParse(reader.GetString(6), out ActivityTone tone)) tone = ActivityEvent.DefaultTone(severity);
                result.Add(new ActivityEvent(reader.GetInt64(0), Parse(reader.GetString(1)), category,
                    reader.GetString(3), reader.GetString(4), severity, tone));
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or FormatException)
        {
            // Show what we could read.
        }
        return result;
    }

    /// <summary>Writes entries as CSV (local time). Cells that a spreadsheet could treat as a formula are made safe.</summary>
    public static void ExportCsv(IEnumerable<ActivityEvent> events, TextWriter writer)
    {
        writer.WriteLine("Time,Severity,Category,Action,Message");
        foreach (var e in events)
        {
            writer.Write(Cell(e.LocalTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))); writer.Write(',');
            writer.Write(Cell(e.Severity.ToString())); writer.Write(',');
            writer.Write(Cell(e.Category.ToString())); writer.Write(',');
            writer.Write(Cell(e.Action)); writer.Write(',');
            writer.WriteLine(Cell(e.Message));
        }
    }

    public void Dispose()
    {
        _queue.Writer.TryComplete();
        try { _worker.Wait(TimeSpan.FromSeconds(3)); } catch { /* shutting down */ }
    }

    // ---------- Background writer ----------

    private async Task RunAsync()
    {
        if (!IsAvailable) return;
        SqliteConnection? conn = null;
        try
        {
            await foreach (var job in _queue.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                ActivityEvent? saved = null;
                try
                {
                    conn ??= Open();
                    saved = job(conn);
                    if (saved is not null && ++_writesSinceTrim >= TrimEvery)
                    {
                        _writesSinceTrim = 0;
                        Trim(conn);
                    }
                }
                catch
                {
                    // Drop this entry and start with a fresh connection next time.
                    try { conn?.Dispose(); } catch { /* ignore */ }
                    conn = null;
                }

                if (saved is not null)
                {
                    try { Written?.Invoke(this, saved); } catch { /* a listener failing must not stop the log */ }
                }
            }
        }
        finally
        {
            conn?.Dispose();
        }
    }

    private ActivityEvent Insert(SqliteConnection conn, ActivityEvent ev)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO ActivityEvent (TimestampUtc, Category, Action, Message, Severity, Tone)
            VALUES ($t, $c, $a, $m, $s, $o);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$t", Format(ev.TimestampUtc));
        cmd.Parameters.AddWithValue("$c", ev.Category.ToString());
        cmd.Parameters.AddWithValue("$a", ev.Action);
        cmd.Parameters.AddWithValue("$m", ev.Message);
        cmd.Parameters.AddWithValue("$s", ev.Severity.ToString());
        cmd.Parameters.AddWithValue("$o", ev.Tone.ToString());
        long id = (long)cmd.ExecuteScalar()!;
        return ev with { Id = id };
    }

    private void Trim(SqliteConnection conn)
    {
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "DELETE FROM ActivityEvent WHERE TimestampUtc < $cutoff";
            cmd.Parameters.AddWithValue("$cutoff", Format(_utcNow().AddDays(-_retentionDays)));
            cmd.ExecuteNonQuery();
        }
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "DELETE FROM ActivityEvent WHERE Id NOT IN (SELECT Id FROM ActivityEvent ORDER BY Id DESC LIMIT $max)";
            cmd.Parameters.AddWithValue("$max", _maxRows);
            cmd.ExecuteNonQuery();
        }
    }

    // ---------- Helpers ----------

    private SqliteConnection Open()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        return conn;
    }

    private static void Exec(SqliteConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private static void AddInFilter<T>(SqliteCommand cmd, List<string> where, string column, string prefix, IReadOnlySet<T>? values)
        where T : struct, Enum
    {
        if (values is null || values.Count == 0) return;
        var names = new List<string>();
        int i = 0;
        foreach (var v in values)
        {
            string name = prefix + i++;
            names.Add(name);
            cmd.Parameters.AddWithValue(name, v.ToString());
        }
        where.Add($"{column} IN ({string.Join(", ", names)})");
    }

    // ISO 8601 with a fixed width sorts correctly as text.
    private static string Format(DateTime utc) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    private static DateTime Parse(string s) =>
        DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);

    private static string Clean(string? text, int max)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var sb = new StringBuilder(Math.Min(text.Length, max));
        foreach (char c in text)
        {
            if (sb.Length >= max) break;
            sb.Append(char.IsControl(c) ? ' ' : c);
        }
        return sb.ToString();
    }

    private static string Cell(string value)
    {
        if (value.Length > 0 && "=+-@\t\r".Contains(value[0])) value = "'" + value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }
}
