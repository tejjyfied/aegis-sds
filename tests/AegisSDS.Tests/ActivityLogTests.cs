using AegisSDS.Core.Activity;
using Xunit;

namespace AegisSDS.Tests;

public sealed class ActivityLogTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "aegis-tests", "log-" + Guid.NewGuid().ToString("N"));
    private DateTime _now = new(2026, 11, 29, 8, 0, 0, DateTimeKind.Utc);
    private readonly List<ActivityLog> _logs = new();

    public ActivityLogTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        foreach (var log in _logs) log.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_folder, recursive: true); } catch { /* temp folder */ }
    }

    private ActivityLog New()
    {
        var log = new ActivityLog(Path.Combine(_folder, "activity.db"), () => _now);
        _logs.Add(log);
        return log;
    }

    [Fact]
    public async Task Write_ThenQuery_NewestFirst()
    {
        var log = New();
        log.Write(ActivityCategory.App, "app.start", "Aegis SDS started.");
        _now = _now.AddMinutes(1);
        log.Write(ActivityCategory.Vault, "vault.unlock", "Vault unlocked.", ActivitySeverity.Success);
        await log.FlushAsync();

        var all = log.Query();
        Assert.Equal(2, all.Count);
        Assert.Equal("vault.unlock", all[0].Action);
        Assert.Equal(ActivityTone.Positive, all[0].Tone);
        Assert.Equal(ActivityTone.Neutral, all[1].Tone);
        Assert.Equal(DateTimeKind.Utc, all[0].TimestampUtc.Kind);
    }

    [Fact]
    public async Task Entries_SurviveReopening()
    {
        var log = New();
        log.Write(ActivityCategory.App, "app.start", "Started.");
        await log.FlushAsync();
        log.Dispose();

        Assert.Single(New().Query());
    }

    [Fact]
    public async Task Written_EventFires_WithSavedId()
    {
        var log = New();
        var seen = new TaskCompletionSource<ActivityEvent>();
        log.Written += (_, e) => seen.TrySetResult(e);
        log.Write(ActivityCategory.Files, "file.encrypt", "Encrypted a file.", ActivitySeverity.Success);

        var ev = await seen.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(ev.Id > 0);
    }

    [Fact]
    public async Task Filters_Category_Severity_Search_Date()
    {
        var log = New();
        log.Write(ActivityCategory.Vault, "vault.unlock.failed", "Wrong master password (attempt 1).", ActivitySeverity.Security);
        _now = _now.AddHours(1);
        log.Write(ActivityCategory.Files, "file.encrypt", "Encrypted \"report.pdf\".", ActivitySeverity.Success);
        _now = _now.AddHours(1);
        log.Write(ActivityCategory.Scanner, "scan.done", "File check finished: clean.", ActivitySeverity.Success);
        await log.FlushAsync();

        Assert.Single(log.Query(new ActivityQuery { Categories = new HashSet<ActivityCategory> { ActivityCategory.Vault } }));
        Assert.Equal(2, log.Query(new ActivityQuery { Severities = new HashSet<ActivitySeverity> { ActivitySeverity.Success } }).Count);
        Assert.Single(log.Query(new ActivityQuery { Search = "report" }));
        Assert.Single(log.Query(new ActivityQuery { Search = "unlock.failed" }));
        Assert.Equal(2, log.Query(new ActivityQuery { FromUtc = _now.AddMinutes(-90) }).Count);
        Assert.Single(log.Query(new ActivityQuery { ToUtc = _now.AddMinutes(-90) }));
    }

    [Fact]
    public async Task Search_TreatsPercentAndUnderscoreLiterally()
    {
        var log = New();
        log.Write(ActivityCategory.App, "a", "100% done");
        log.Write(ActivityCategory.App, "b", "1000 done");
        await log.FlushAsync();
        Assert.Single(log.Query(new ActivityQuery { Search = "100%" }));
    }

    [Fact]
    public async Task Clear_RemovesAll_ThenLogsTheClear()
    {
        var log = New();
        log.Write(ActivityCategory.App, "app.start", "Started.");
        log.Write(ActivityCategory.App, "app.exit", "Closed.");
        log.Clear();
        await log.FlushAsync();

        var entry = Assert.Single(log.Query());
        Assert.Equal("log.cleared", entry.Action);
    }

    [Fact]
    public async Task Retention_RemovesOldEntries_AndCapsRows()
    {
        var log = New();
        log.Write(ActivityCategory.App, "old", "Old entry.");
        _now = _now.AddDays(40);
        for (int i = 0; i < 150; i++) log.Write(ActivityCategory.App, "new", "Entry " + i);
        log.SetRetention(days: 30, maxRows: 100);
        await log.FlushAsync();

        var all = log.Query();
        Assert.Equal(100, all.Count);
        Assert.DoesNotContain(all, e => e.Action == "old");
        Assert.Equal("Entry 149", all[0].Message);
    }

    [Fact]
    public async Task Message_IsCappedAndControlCharactersRemoved()
    {
        var log = New();
        log.Write(ActivityCategory.App, "x", "line1\r\nline2" + new string('a', 2000));
        await log.FlushAsync();

        var e = Assert.Single(log.Query());
        Assert.Equal(ActivityLog.MaxMessageLength, e.Message.Length);
        Assert.DoesNotContain('\n', e.Message);
    }

    [Fact]
    public void Write_NeverThrows_EvenAfterDispose()
    {
        var log = New();
        log.Dispose();
        log.Write(ActivityCategory.App, "x", "after dispose");
        log.Write(ActivityCategory.App, null!, null!);
    }

    [Fact]
    public void UnwritableLocation_DoesNotThrow()
    {
        // A folder where the database file should be makes SQLite fail to open it.
        string blocked = Path.Combine(_folder, "blocked.db");
        Directory.CreateDirectory(blocked);
        using var log = new ActivityLog(blocked);
        Assert.False(log.IsAvailable);
        log.Write(ActivityCategory.App, "x", "ignored");
        Assert.Empty(log.Query());
    }

    [Fact]
    public void ExportCsv_EscapesQuotes_AndDefusesFormulas()
    {
        var events = new[]
        {
            new ActivityEvent(1, _now, ActivityCategory.Files, "file.encrypt", "Encrypted \"a,b.txt\".", ActivitySeverity.Success, ActivityTone.Positive),
            new ActivityEvent(2, _now, ActivityCategory.Files, "file.encrypt", "=HYPERLINK(\"x\")", ActivitySeverity.Info, ActivityTone.Neutral),
        };
        var writer = new StringWriter();
        ActivityLog.ExportCsv(events, writer);
        string[] lines = writer.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal("Time,Severity,Category,Action,Message", lines[0]);
        Assert.EndsWith("\"Encrypted \"\"a,b.txt\"\".\"", lines[1]);
        Assert.EndsWith("\"'=HYPERLINK(\"\"x\"\")\"", lines[2]);
    }

    [Theory]
    [InlineData(@"C:\Users\Ali\Documents\payroll.xlsx", true, "\"payroll.xlsx\"")]
    [InlineData(@"C:\Users\Ali\Documents\payroll.xlsx", false, "a file")]
    [InlineData("", true, "a file")]
    [InlineData(null, true, "a file")]
    public void FileName_NeverIncludesFolder(string? path, bool show, string expected)
    {
        // Backslash paths only split on Windows; normalise so the test means the same everywhere.
        string? p = path?.Replace('\\', Path.DirectorySeparatorChar);
        Assert.Equal(expected, ActivityText.FileName(p, show));
    }
}
