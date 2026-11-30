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

public sealed class IgnoreListTests : IDisposable
{
    private readonly string _file = Path.Combine(Path.GetTempPath(), "aegis-ignore-" + Guid.NewGuid().ToString("N"), "dashboard.json");

    public void Dispose() { try { Directory.Delete(Path.GetDirectoryName(_file)!, true); } catch { } }

    private static AegisSDS.Core.Scanning.ScanResult ScanWith(params (string Id, AegisSDS.Core.Scanning.RegHive Hive, string Path, string Name, int Value)[] changes)
    {
        var probe = FakeProbe.Healthy();
        foreach (var c in changes) probe.Dword(c.Hive, c.Path, c.Name, c.Value);
        return new AegisSDS.Core.Scanning.VulnerabilityScanner(probe).Scan();
    }

    private static AegisSDS.Core.Scanning.ScanResult RdpOn() => ScanWith(("rdp", AegisSDS.Core.Scanning.RegHive.LocalMachine, Paths.TerminalServer, "fDenyTSConnections", 0));

    [Fact]
    public void IgnoredWarning_LeavesTheScoreAndTheList_ButIsStillShown()
    {
        var scan = RdpOn();
        var before = SecurityPosture.Build(scan, vaultCreated: true);
        Assert.Contains(before.Actions, a => a.Id == "rdp");
        Assert.True(before.Score < 100);

        var after = SecurityPosture.Build(scan, vaultCreated: true, new[] { "rdp" });
        Assert.DoesNotContain(after.Actions, a => a.Id == "rdp");
        var rdp = after.Findings.Single(f => f.Id == "rdp");
        Assert.True(rdp.Ignored);
        Assert.NotEqual(AegisSDS.Core.Scanning.FindingStatus.Pass, rdp.Status); // its real status is never hidden
        Assert.True(after.IgnoredCount >= 1);
    }

    [Fact]
    public void MostImportantProtections_AndTheVault_CannotBeIgnored()
    {
        var probe = FakeProbe.Healthy();
        foreach (var profile in new[] { "DomainProfile", "StandardProfile", "PublicProfile" })
            probe.Dword(AegisSDS.Core.Scanning.RegHive.LocalMachine, Paths.Firewall(profile), "EnableFirewall", 0);
        var scan = new AegisSDS.Core.Scanning.VulnerabilityScanner(probe).Scan();

        var posture = SecurityPosture.Build(scan, vaultCreated: false, new[] { "firewall", "vault" });
        Assert.False(posture.Findings.Single(f => f.Id == "firewall").Ignored);
        Assert.Contains(posture.Actions, a => a.Id == "firewall");
        Assert.Contains(posture.Actions, a => a.Id == "vault");
        Assert.False(SecurityPosture.CanIgnore(posture.Findings.Single(f => f.Id == "firewall")));
    }

    [Fact]
    public void PassedChecks_AreNotOfferedTheIgnoreButton()
    {
        var posture = SecurityPosture.Build(new AegisSDS.Core.Scanning.VulnerabilityScanner(FakeProbe.Healthy()).Scan(), true);
        Assert.DoesNotContain(posture.Findings, SecurityPosture.CanIgnore);
    }

    [Fact]
    public void IgnoreList_IsSaved_AndKeptAcrossScans()
    {
        var h = new ScanHistory(_file).Load();
        Assert.True(h.Ignore("rdp"));
        Assert.True(h.Ignore("shares"));
        h.Record(DateTimeOffset.Now, 90);

        var again = new ScanHistory(_file).Load();
        Assert.Equal(new[] { "rdp", "shares" }, again.Ignored.Order());
        Assert.Equal(90, again.LastScore);

        again.StopIgnoring("rdp");
        Assert.Equal(new[] { "shares" }, new ScanHistory(_file).Load().Ignored);
    }

    [Fact]
    public void OddValuesInTheFile_AreDropped()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
        File.WriteAllText(_file, "{\"ignored\": [\"rdp\", 5, \"C:\\\\Users\\\\Ali\", \"\"]}");
        Assert.Equal(new[] { "rdp" }, new ScanHistory(_file).Load().Ignored);
        Assert.False(new ScanHistory(_file).Ignore("../../etc"));
    }
}
