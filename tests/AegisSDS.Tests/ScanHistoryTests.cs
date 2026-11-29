using AegisSDS.Core.Dashboard;
using Xunit;

namespace AegisSDS.Tests;

public sealed class ScanHistoryTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-hist-" + Guid.NewGuid().ToString("N"));
    private string File_ => Path.Combine(_dir, "dashboard.json");

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    [Fact]
    public void NoFile_MeansNoScanYet()
    {
        var h = new ScanHistory(File_).Load();
        Assert.Null(h.LastScan);
        Assert.Null(h.LastScore);
    }

    [Fact]
    public void Record_ThenLoad_RoundTrips_AndStoresOnlyTimeAndScore()
    {
        var when = new DateTimeOffset(2026, 11, 20, 9, 30, 0, TimeSpan.FromHours(8));
        Assert.True(new ScanHistory(File_).Record(when, 87));

        var h = new ScanHistory(File_).Load();
        Assert.Equal(when, h.LastScan);
        Assert.Equal(87, h.LastScore);

        string json = File.ReadAllText(File_);
        Assert.Contains("lastScanUtc", json);
        Assert.DoesNotContain("Detail", json);
        Assert.False(File.Exists(File_ + ".tmp"));
    }

    [Theory]
    [InlineData("not json at all")]
    [InlineData("{\"lastScanUtc\": 5, \"lastScore\": \"high\"}")]
    [InlineData("{\"lastScore\": 999}")]
    public void DamagedFile_IsTreatedAsNoHistory(string content)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(File_, content);
        var h = new ScanHistory(File_).Load();
        Assert.Null(h.LastScan);
        Assert.Null(h.LastScore);
    }

    [Fact]
    public void Reminder_OnlyAfterAWeek()
    {
        var now = new DateTimeOffset(2026, 11, 29, 10, 0, 0, TimeSpan.Zero);
        Assert.Equal("", ScanReminder.Text(null, now));
        Assert.Equal("", ScanReminder.Text(now.AddDays(-6.9), now));
        Assert.Contains("10 days", ScanReminder.Text(now.AddDays(-10), now));
    }

    [Fact]
    public void LastScanText_IsPlain()
    {
        var now = new DateTimeOffset(2026, 11, 29, 10, 0, 0, TimeSpan.Zero);
        Assert.Equal("", ScanReminder.LastScanText(null, null, now));
        Assert.StartsWith("Last scan yesterday, score 90", ScanReminder.LastScanText(now.AddDays(-1.2), 90, now));
        Assert.Contains("3 days ago", ScanReminder.LastScanText(now.AddDays(-3), null, now));
    }

    [Fact]
    public void FixFirstActions_CarryGuidance()
    {
        var posture = SecurityPosture.Build(null, vaultCreated: false);
        var a = Assert.Single(posture.Actions);
        Assert.Equal("vault", a.Id);
        Assert.NotNull(a.Guidance);
        Assert.NotEmpty(a.Guidance!.Steps);
    }
}
