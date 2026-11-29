using Xunit;
using AegisSDS.Core.Scanning;

namespace AegisSDS.Tests;

public class ScannerTests
{
    private static CheckOutcome Run(string id, FakeProbe probe)
        => BuiltInChecks.All.Single(c => c.Id == id).Run(probe);

    private static (string, object?)[] Row(params (string, object?)[] pairs) => pairs;

    // ---------- The list of checks ----------

    [Fact]
    public void BuiltInChecks_HaveUniqueIds_SensibleWeights_AndGuidance()
    {
        var checks = BuiltInChecks.All;
        Assert.True(checks.Count >= 30);
        Assert.Equal(checks.Count, checks.Select(c => c.Id).Distinct().Count());
        Assert.All(checks, c =>
        {
            Assert.InRange(c.Weight, 0, 3);
            Assert.False(string.IsNullOrWhiteSpace(c.Title));
            Assert.False(string.IsNullOrWhiteSpace(c.Category));
            // Every finding explains why it matters and how to fix it, and any link is one the app may open.
            Assert.NotNull(c.Guidance);
            Assert.False(string.IsNullOrWhiteSpace(c.Guidance!.WhyItMatters));
            Assert.NotEmpty(c.Guidance.Steps);
            if (c.Guidance.Link is not null) Assert.True(GuidanceLinks.IsAllowed(c.Guidance.Link), c.Guidance.Link);
        });
    }

    // ---------- Firewall ----------

    [Fact]
    public void Firewall_AllProfilesOn_Passes()
    {
        var probe = new FakeProbe();
        foreach (var p in new[] { "DomainProfile", "StandardProfile", "PublicProfile" })
            probe.Dword(RegHive.LocalMachine, Paths.Firewall(p), "EnableFirewall", 1);

        Assert.Equal(FindingStatus.Pass, Run("firewall", probe).Status);
    }

    [Fact]
    public void Firewall_PublicOff_FailsAndNamesTheProfile()
    {
        var probe = new FakeProbe()
            .Dword(RegHive.LocalMachine, Paths.Firewall("DomainProfile"), "EnableFirewall", 1)
            .Dword(RegHive.LocalMachine, Paths.Firewall("StandardProfile"), "EnableFirewall", 1)
            .Dword(RegHive.LocalMachine, Paths.Firewall("PublicProfile"), "EnableFirewall", 0);

        var outcome = Run("firewall", probe);
        Assert.Equal(FindingStatus.Fail, outcome.Status);
        Assert.Contains("Public", outcome.Detail);
        Assert.False(string.IsNullOrWhiteSpace(outcome.Recommendation));
    }

    [Fact]
    public void Firewall_NothingReadable_IsUnknown()
        => Assert.Equal(FindingStatus.Unknown, Run("firewall", new FakeProbe()).Status);

    // ---------- SMBv1 and Remote Desktop ----------

    [Theory]
    [InlineData(1, FindingStatus.Fail)]
    [InlineData(0, FindingStatus.Pass)]
    public void Smb1_ReflectsTheSetting(int value, FindingStatus expected)
    {
        var probe = new FakeProbe().Dword(RegHive.LocalMachine, Paths.Smb, "SMB1", value);
        Assert.Equal(expected, Run("smb1", probe).Status);
    }

    [Fact]
    public void Smb1_NotSet_Passes()
        => Assert.Equal(FindingStatus.Pass, Run("smb1", new FakeProbe()).Status);

    [Theory]
    [InlineData(1, FindingStatus.Pass)]
    [InlineData(0, FindingStatus.Warn)]
    public void RemoteDesktop_ReflectsTheSetting(int deny, FindingStatus expected)
    {
        var probe = new FakeProbe().Dword(RegHive.LocalMachine, Paths.TerminalServer, "fDenyTSConnections", deny);
        Assert.Equal(expected, Run("rdp", probe).Status);
    }

    [Fact]
    public void RemoteDesktop_Unreadable_IsUnknown()
        => Assert.Equal(FindingStatus.Unknown, Run("rdp", new FakeProbe()).Status);

    // ---------- Antivirus ----------

    [Fact]
    public void Antivirus_OnAndUpToDate_Passes()
    {
        var probe = new FakeProbe().Rows("AntiVirusProduct", Row(("displayName", "Windows Defender"), ("productState", 397568u)));
        var outcome = Run("antivirus", probe);
        Assert.Equal(FindingStatus.Pass, outcome.Status);
        Assert.Contains("Windows Defender", outcome.Detail);
    }

    [Fact]
    public void Antivirus_OnButOutOfDate_Warns()
    {
        var probe = new FakeProbe().Rows("AntiVirusProduct", Row(("displayName", "Windows Defender"), ("productState", 397584u)));
        Assert.Equal(FindingStatus.Warn, Run("antivirus", probe).Status);
    }

    [Fact]
    public void Antivirus_SwitchedOff_Fails()
    {
        var probe = new FakeProbe().Rows("AntiVirusProduct", Row(("displayName", "Windows Defender"), ("productState", 393472u)));
        Assert.Equal(FindingStatus.Fail, Run("antivirus", probe).Status);
    }

    [Fact]
    public void Antivirus_NoneRegistered_Fails()
        => Assert.Equal(FindingStatus.Fail, Run("antivirus", new FakeProbe()).Status);

    [Fact]
    public void Antivirus_OneOffOneOn_UsesTheWorkingOne()
    {
        var probe = new FakeProbe().Rows("AntiVirusProduct",
            Row(("displayName", "Old Product"), ("productState", 393472u)),
            Row(("displayName", "Windows Defender"), ("productState", 397568u)));

        var outcome = Run("antivirus", probe);
        Assert.Equal(FindingStatus.Pass, outcome.Status);
        Assert.Contains("Windows Defender", outcome.Detail);
    }

    [Fact]
    public void Antivirus_NotReported_IsUnknown()
        => Assert.Equal(FindingStatus.Unknown, Run("antivirus", new FakeProbe().Fails("AntiVirusProduct")).Status);

    // ---------- Updates ----------

    [Fact]
    public void UpdatePolicy_Blocked_Fails()
    {
        var probe = new FakeProbe().Dword(RegHive.LocalMachine, Paths.WindowsUpdateAu, "NoAutoUpdate", 1);
        Assert.Equal(FindingStatus.Fail, Run("update-policy", probe).Status);
    }

    [Fact]
    public void UpdatePolicy_NotBlocked_Passes()
        => Assert.Equal(FindingStatus.Pass, Run("update-policy", new FakeProbe()).Status);

    [Theory]
    [InlineData("11/10/2026", FindingStatus.Pass)]   // 10 days before the fake "now" of 20 Nov 2026
    [InlineData("09/20/2026", FindingStatus.Warn)]   // about 2 months
    [InlineData("05/01/2026", FindingStatus.Fail)]   // about 6 months
    public void RecentUpdates_GradesByAge(string installedOn, FindingStatus expected)
    {
        var probe = new FakeProbe().Rows("Win32_QuickFixEngineering", Row(("HotFixID", "KB1"), ("InstalledOn", installedOn)));
        Assert.Equal(expected, Run("recent-updates", probe).Status);
    }

    [Fact]
    public void RecentUpdates_UsesTheNewestOne()
    {
        var probe = new FakeProbe().Rows("Win32_QuickFixEngineering",
            Row(("HotFixID", "KB1"), ("InstalledOn", "01/05/2025")),
            Row(("HotFixID", "KB2"), ("InstalledOn", "11/15/2026")),
            Row(("HotFixID", "KB3"), ("InstalledOn", "")));

        Assert.Equal(FindingStatus.Pass, Run("recent-updates", probe).Status);
    }

    [Fact]
    public void RecentUpdates_AcceptsRealDates()
    {
        var probe = new FakeProbe();
        probe.Rows("Win32_QuickFixEngineering", Row(("HotFixID", "KB1"), ("InstalledOn", probe.Now.UtcDateTime.AddDays(-5))));
        Assert.Equal(FindingStatus.Pass, Run("recent-updates", probe).Status);
    }

    [Fact]
    public void RecentUpdates_NoDates_IsUnknown()
    {
        Assert.Equal(FindingStatus.Unknown, Run("recent-updates", new FakeProbe()).Status);

        var junk = new FakeProbe().Rows("Win32_QuickFixEngineering", Row(("HotFixID", "KB1"), ("InstalledOn", "not a date")));
        Assert.Equal(FindingStatus.Unknown, Run("recent-updates", junk).Status);
    }

    [Fact]
    public void RecentUpdates_QueryFails_IsUnknown()
        => Assert.Equal(FindingStatus.Unknown, Run("recent-updates", new FakeProbe().Fails("Win32_QuickFixEngineering")).Status);

    [Theory]
    [InlineData("Microsoft Windows 11 Pro", "26100", FindingStatus.Pass)]
    [InlineData("Microsoft Windows 11 Home", "22000", FindingStatus.Pass)]
    [InlineData("Microsoft Windows 10 Pro", "19045", FindingStatus.Warn)]
    [InlineData("Microsoft Windows 10 Pro", "17763", FindingStatus.Fail)]
    public void OsSupport_GradesByBuild(string caption, string build, FindingStatus expected)
    {
        var probe = new FakeProbe().Rows("Win32_OperatingSystem", Row(("Caption", caption), ("BuildNumber", build)));
        Assert.Equal(expected, Run("os-support", probe).Status);
    }

    [Fact]
    public void OsSupport_Unreadable_IsUnknown()
        => Assert.Equal(FindingStatus.Unknown, Run("os-support", new FakeProbe()).Status);

    // ---------- This device ----------

    [Theory]
    [InlineData(1u, FindingStatus.Pass)]
    [InlineData(0u, FindingStatus.Fail)]
    [InlineData(2u, FindingStatus.Unknown)]
    public void BitLocker_ReflectsProtectionStatus(uint status, FindingStatus expected)
    {
        var probe = new FakeProbe().Rows("Win32_EncryptableVolume", Row(("DriveLetter", "c:"), ("ProtectionStatus", status)));
        Assert.Equal(expected, Run("bitlocker", probe).Status);
    }

    [Fact]
    public void BitLocker_NeedsAdmin_SaysSo()
    {
        var outcome = Run("bitlocker", new FakeProbe().Fails("Win32_EncryptableVolume", accessDenied: true));
        Assert.Equal(FindingStatus.Unknown, outcome.Status);
        Assert.Contains("administrator", outcome.Detail);
    }

    [Fact]
    public void BitLocker_NotAvailableOnThisEdition_IsInformationOnly_AndPointsToAegis()
    {
        var outcome = Run("bitlocker", new FakeProbe().Fails("Win32_EncryptableVolume"));
        Assert.Equal(FindingStatus.Info, outcome.Status);
        Assert.Contains("Aegis File Encryption", outcome.Detail);
        Assert.DoesNotContain("turn it on", outcome.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void BitLocker_ChecksEveryFixedDrive_IgnoresRemovable()
    {
        var probe = new FakeProbe().Rows("Win32_EncryptableVolume",
            Row(("DriveLetter", "C:"), ("ProtectionStatus", 1u), ("VolumeType", 0u)),
            Row(("DriveLetter", "D:"), ("ProtectionStatus", 0u), ("VolumeType", 1u)),
            Row(("DriveLetter", "E:"), ("ProtectionStatus", 0u), ("VolumeType", 2u)));
        var outcome = Run("bitlocker", probe);
        Assert.Equal(FindingStatus.Fail, outcome.Status);
        Assert.Contains("D:", outcome.Detail);
        Assert.DoesNotContain("E:", outcome.Detail);
    }

    [Theory]
    [InlineData(1, FindingStatus.Pass)]
    [InlineData(0, FindingStatus.Warn)]
    public void SecureBoot_ReflectsTheSetting(int value, FindingStatus expected)
    {
        var probe = new FakeProbe().Dword(RegHive.LocalMachine, Paths.SecureBoot, "UEFISecureBootEnabled", value);
        Assert.Equal(expected, Run("secure-boot", probe).Status);
    }

    [Fact]
    public void SecureBoot_Missing_IsUnknown()
        => Assert.Equal(FindingStatus.Unknown, Run("secure-boot", new FakeProbe()).Status);

    // ---------- Accounts ----------

    [Theory]
    [InlineData(1, FindingStatus.Pass)]
    [InlineData(0, FindingStatus.Fail)]
    public void Uac_ReflectsTheSetting(int value, FindingStatus expected)
    {
        var probe = new FakeProbe().Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", value);
        Assert.Equal(expected, Run("uac", probe).Status);
    }

    [Fact]
    public void Uac_Missing_IsUnknown()
        => Assert.Equal(FindingStatus.Unknown, Run("uac", new FakeProbe()).Status);

    [Theory]
    [InlineData(true, FindingStatus.Pass)]
    [InlineData(false, FindingStatus.Fail)]
    public void Guest_ReflectsTheSetting(bool disabled, FindingStatus expected)
    {
        var probe = new FakeProbe().Rows("Win32_UserAccount",
            Row(("Name", "Owner"), ("SID", "S-1-5-21-1-2-3-1001"), ("Disabled", false)),
            Row(("Name", "Guest"), ("SID", "S-1-5-21-1-2-3-501"), ("Disabled", disabled)));
        Assert.Equal(expected, Run("guest", probe).Status);
    }

    [Fact]
    public void Guest_RenamedAccount_IsStillFoundByItsId()
    {
        var probe = new FakeProbe().Rows("Win32_UserAccount",
            Row(("Name", "Visitor"), ("SID", "S-1-5-21-1-2-3-501"), ("Disabled", false)));
        Assert.Equal(FindingStatus.Fail, Run("guest", probe).Status);
    }

    [Fact]
    public void Guest_NotFoundOrUnreadable_IsUnknown()
    {
        Assert.Equal(FindingStatus.Unknown, Run("guest", new FakeProbe()).Status);
        Assert.Equal(FindingStatus.Unknown, Run("guest", new FakeProbe().Fails("Win32_UserAccount")).Status);
    }

    [Fact]
    public void ScreenLock_ByPolicy_Passes()
    {
        var probe = new FakeProbe().Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "InactivityTimeoutSecs", 600);
        Assert.Equal(FindingStatus.Pass, Run("screen-lock", probe).Status);
    }

    [Fact]
    public void ScreenLock_ByLockedScreenSaver_Passes()
    {
        var probe = new FakeProbe()
            .Text(RegHive.CurrentUser, Paths.Desktop, "ScreenSaveActive", "1")
            .Text(RegHive.CurrentUser, Paths.Desktop, "ScreenSaverIsSecure", "1")
            .Text(RegHive.CurrentUser, Paths.Desktop, "ScreenSaveTimeout", "600");
        Assert.Equal(FindingStatus.Pass, Run("screen-lock", probe).Status);
    }

    [Theory]
    [InlineData("1800", "1")]   // waits too long
    [InlineData("600", "0")]    // does not ask for a password afterwards
    public void ScreenLock_WeakSaver_Warns(string timeout, string secure)
    {
        var probe = new FakeProbe()
            .Text(RegHive.CurrentUser, Paths.Desktop, "ScreenSaveActive", "1")
            .Text(RegHive.CurrentUser, Paths.Desktop, "ScreenSaverIsSecure", secure)
            .Text(RegHive.CurrentUser, Paths.Desktop, "ScreenSaveTimeout", timeout);
        Assert.Equal(FindingStatus.Warn, Run("screen-lock", probe).Status);
    }

    [Fact]
    public void ScreenLock_NothingSet_Warns()
        => Assert.Equal(FindingStatus.Warn, Run("screen-lock", new FakeProbe()).Status);

    [Fact]
    public void ScreenLock_PolicyTooLong_Warns()
    {
        var probe = new FakeProbe().Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "InactivityTimeoutSecs", 3600);
        Assert.Equal(FindingStatus.Warn, Run("screen-lock", probe).Status);
    }

    // ---------- Scoring ----------

    private static SecurityCheck Fixed(string id, int weight, FindingStatus status)
        => new(id, "Test", id, weight, _ => new CheckOutcome(status, "detail", (status is FindingStatus.Warn or FindingStatus.Fail) ? "fix it" : null));

    private static int? ScoreOf(params SecurityCheck[] checks)
        => new VulnerabilityScanner(new FakeProbe(), checks).Scan().Score;

    [Fact]
    public void Score_AllPass_Is100()
        => Assert.Equal(100, ScoreOf(Fixed("a", 3, FindingStatus.Pass), Fixed("b", 1, FindingStatus.Pass)));

    [Fact]
    public void Score_AllFail_IsZero()
        => Assert.Equal(0, ScoreOf(Fixed("a", 3, FindingStatus.Fail), Fixed("b", 1, FindingStatus.Fail)));

    [Fact]
    public void Score_UsesWeights()
        => Assert.Equal(75, ScoreOf(Fixed("big", 3, FindingStatus.Pass), Fixed("small", 1, FindingStatus.Fail)));

    [Fact]
    public void Score_WarningCountsHalf()
        => Assert.Equal(50, ScoreOf(Fixed("a", 2, FindingStatus.Warn)));

    [Fact]
    public void Score_MixedRoundsToNearestWhole()
        // earned 3 + 1 = 4 of 6 possible = 66.67
        => Assert.Equal(67, ScoreOf(Fixed("a", 3, FindingStatus.Pass), Fixed("b", 2, FindingStatus.Warn), Fixed("c", 1, FindingStatus.Fail)));

    [Fact]
    public void Score_UnknownIsLeftOut_NotCountedAgainstTheUser()
        => Assert.Equal(100, ScoreOf(Fixed("a", 1, FindingStatus.Pass), Fixed("b", 3, FindingStatus.Unknown)));

    [Fact]
    public void Score_NothingCheckable_IsNull()
        => Assert.Null(ScoreOf(Fixed("a", 3, FindingStatus.Unknown)));

    [Theory]
    [InlineData(100, SecurityRating.Good)]
    [InlineData(85, SecurityRating.Good)]
    [InlineData(84, SecurityRating.NeedsAttention)]
    [InlineData(60, SecurityRating.NeedsAttention)]
    [InlineData(59, SecurityRating.AtRisk)]
    [InlineData(0, SecurityRating.AtRisk)]
    public void Rating_FollowsTheScoreBands(int score, SecurityRating expected)
    {
        // Two weight-100 checks, one passing and one failing, would give 50, so build the exact score directly:
        // a pass of weight "score" against a fail of weight "100 - score".
        var checks = new List<SecurityCheck>();
        if (score > 0) checks.Add(Fixed("pass", score, FindingStatus.Pass));
        if (score < 100) checks.Add(Fixed("fail", 100 - score, FindingStatus.Fail));

        var result = new VulnerabilityScanner(new FakeProbe(), checks).Scan();

        Assert.Equal(score, result.Score);
        Assert.Equal(expected, result.Rating);
    }

    [Fact]
    public void Rating_NoScore_IsNull()
    {
        var result = new VulnerabilityScanner(new FakeProbe(), new[] { Fixed("a", 1, FindingStatus.Unknown) }).Scan();
        Assert.Null(result.Rating);
    }

    // ---------- The scanner itself ----------

    [Fact]
    public void Scan_OneCheckThrowing_DoesNotStopTheRest()
    {
        var boom = new SecurityCheck("boom", "Test", "Boom", 1, _ => throw new InvalidOperationException("boom"));
        var scanner = new VulnerabilityScanner(new FakeProbe(), new[] { boom, Fixed("ok", 1, FindingStatus.Pass) });

        var result = scanner.Scan();

        Assert.Equal(2, result.Findings.Count);
        Assert.Equal(FindingStatus.Unknown, result.Findings[0].Status);
        Assert.Contains("InvalidOperationException", result.Findings[0].Detail); // the kind of error, never its message (could hold a path)
        Assert.Equal(FindingStatus.Pass, result.Findings[1].Status);
    }

    [Fact]
    public void Scan_ReportsProgress_UpToTheTotal()
    {
        var reports = new ListProgress();
        var checks = new[] { Fixed("a", 1, FindingStatus.Pass), Fixed("b", 1, FindingStatus.Pass), Fixed("c", 1, FindingStatus.Pass) };

        new VulnerabilityScanner(new FakeProbe(), checks).Scan(reports);

        Assert.Equal(4, reports.Items.Count);
        Assert.All(reports.Items, r => Assert.Equal(3, r.Total));
        Assert.Equal(3, reports.Items[^1].Completed);
        Assert.Equal("a", reports.Items[0].CurrentTitle);
    }

    [Fact]
    public void Scan_AlreadyCancelled_Throws()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var scanner = new VulnerabilityScanner(new FakeProbe());
        Assert.Throws<OperationCanceledException>(() => scanner.Scan(cancellation: cts.Token));
    }

    [Fact]
    public async Task ScanAsync_GivesTheSameFindingsAsScan()
    {
        var scanner = new VulnerabilityScanner(FakeProbe.Healthy());
        var result = await scanner.ScanAsync();
        Assert.Equal(BuiltInChecks.All.Count, result.Findings.Count);
    }

    [Fact]
    public void Scan_HealthyComputer_ScoresFullMarks()
    {
        var result = new VulnerabilityScanner(FakeProbe.Healthy()).Scan();

        Assert.Equal(BuiltInChecks.All.Count, result.Findings.Count);
        Assert.Equal(BuiltInChecks.All.Count(c => c.Weight > 0), result.Count(FindingStatus.Pass));
        Assert.Equal(BuiltInChecks.All.Count(c => c.Weight == 0), result.Count(FindingStatus.Info));
        Assert.Equal(100, result.Score);
        Assert.All(result.Findings.Where(f => f.Status == FindingStatus.Pass), f => Assert.Null(f.Recommendation));
    }

    [Fact]
    public void Scan_EmptyComputer_StillCompletes_AndFlagsProblemsWithAdvice()
    {
        var result = new VulnerabilityScanner(new FakeProbe()).Scan();

        Assert.Equal(BuiltInChecks.All.Count, result.Findings.Count);
        Assert.NotNull(result.Score);
        Assert.All(result.Findings.Where(f => f.Status is FindingStatus.Warn or FindingStatus.Fail),
            f => Assert.False(string.IsNullOrWhiteSpace(f.Recommendation)));
        Assert.All(result.Findings, f => Assert.False(string.IsNullOrWhiteSpace(f.Detail)));
    }

    [Fact]
    public void Scan_OneProblemOnAHealthyComputer_LowersTheScore()
    {
        var probe = FakeProbe.Healthy()
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", 0);   // UAC off, weight 2

        var result = new VulnerabilityScanner(probe).Scan();
        int total = BuiltInChecks.All.Sum(c => c.Weight);

        Assert.Equal(FindingStatus.Fail, result.Findings.Single(f => f.Id == "uac").Status);
        Assert.Equal((int)Math.Round(100.0 * (total - 2) / total, MidpointRounding.AwayFromZero), result.Score);
    }

    // ---------- The real Windows probe (runs on Windows only) ----------

    [Fact]
    public void WindowsProbe_ReadsRealRegistryAndWmi()
    {
        if (!OperatingSystem.IsWindows()) return;

        var probe = new WindowsProbe();

        string? build = probe.GetString(RegHive.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild");
        Assert.False(string.IsNullOrWhiteSpace(build));

        Assert.Null(probe.GetDword(RegHive.LocalMachine, @"SOFTWARE\Aegis\DoesNotExist", "Nope"));

        var os = probe.Query(@"root\CIMV2", "SELECT Caption, BuildNumber FROM Win32_OperatingSystem");
        Assert.Single(os);
        Assert.False(string.IsNullOrWhiteSpace(os[0]["Caption"]?.ToString()));
    }

    [Fact]
    public void WindowsProbe_BadNamespace_ThrowsProbeUnavailable()
    {
        if (!OperatingSystem.IsWindows()) return;

        Assert.Throws<ProbeUnavailableException>(() =>
        {
            if (!OperatingSystem.IsWindows()) throw new ProbeUnavailableException("Not Windows.");
            new WindowsProbe().Query(@"root\DoesNotExist", "SELECT * FROM Nothing");
        });
    }

    [Fact]
    public void FullScanOnThisComputer_CompletesWithEveryFinding()
    {
        if (!OperatingSystem.IsWindows()) return;

        var result = new VulnerabilityScanner(new WindowsProbe()).Scan();

        Assert.Equal(BuiltInChecks.All.Count, result.Findings.Count);
        Assert.All(result.Findings, f => Assert.False(string.IsNullOrWhiteSpace(f.Detail)));
    }

    private sealed class ListProgress : IProgress<ScanProgress>
    {
        public List<ScanProgress> Items { get; } = new();
        public void Report(ScanProgress value) => Items.Add(value);
    }
}
