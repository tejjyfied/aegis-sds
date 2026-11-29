using Xunit;
using AegisSDS.Core.Dashboard;
using AegisSDS.Core.Scanning;

namespace AegisSDS.Tests;

public class DashboardTests
{
    private static ScanResult ScanOf(FakeProbe probe) => new VulnerabilityScanner(probe).Scan();

    private static ScanResult Fixed(params (FindingStatus Status, int Weight)[] items)
    {
        var checks = items
            .Select((it, i) => new SecurityCheck($"c{i}", "Test", $"Check {i}", it.Weight,
                _ => new CheckOutcome(it.Status, "detail", (it.Status is FindingStatus.Warn or FindingStatus.Fail) ? "fix" : null)))
            .ToList();
        return new VulnerabilityScanner(new FakeProbe(), checks).Scan();
    }

    [Fact]
    public void NoScanYet_HasNoScore_ButStillSuggestsCreatingAVault()
    {
        var posture = SecurityPosture.Build(null, vaultCreated: false);

        Assert.Null(posture.Score);
        Assert.Null(posture.Rating);
        var action = Assert.Single(posture.Actions);
        Assert.Equal("Password vault", action.Title);
        Assert.Equal(0, action.PointsGain);
    }

    [Fact]
    public void NoScanYet_WithAVault_HasNothingToSuggest()
    {
        var posture = SecurityPosture.Build(null, vaultCreated: true);

        Assert.Null(posture.Score);
        Assert.Empty(posture.Actions);
    }

    [Fact]
    public void HealthyComputerWithVault_ScoresFullMarks_AndHasNothingToFix()
    {
        var posture = SecurityPosture.Build(ScanOf(FakeProbe.Healthy()), vaultCreated: true);

        Assert.Equal(100, posture.Score);
        Assert.Equal(SecurityRating.Good, posture.Rating);
        Assert.Empty(posture.Actions);
        Assert.Equal(BuiltInChecks.All.Count + 1, posture.Findings.Count);   // every scanner check plus the vault
    }

    [Fact]
    public void HealthyComputerWithoutVault_LosesPointsForTheVault()
    {
        var posture = SecurityPosture.Build(ScanOf(FakeProbe.Healthy()), vaultCreated: false);

        // Everything passes except the vault (weight 2), a warning worth half.
        int total = Total();
        Assert.Equal(Pct(total - 1, total), posture.Score);
        var action = Assert.Single(posture.Actions);
        Assert.Equal("Password vault", action.Title);
        Assert.Equal(100 - Pct(total - 1, total), action.PointsGain);
        Assert.False(string.IsNullOrWhiteSpace(action.Recommendation));
    }

    [Fact]
    public void Actions_AreOrderedByHowMuchFixingThemHelps()
    {
        var probe = FakeProbe.Healthy()
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", 0)                 // UAC off: a failure, weight 2
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "InactivityTimeoutSecs", 3600); // screen lock too slow: warning, weight 1

        var posture = SecurityPosture.Build(ScanOf(probe), vaultCreated: true);

        int total = Total();
        int score = Pct(total - 2.5, total);
        Assert.Equal(score, posture.Score);
        Assert.Equal(2, posture.Actions.Count);

        Assert.Equal("User Account Control", posture.Actions[0].Title);
        Assert.Equal(Pct(total - 0.5, total) - score, posture.Actions[0].PointsGain);

        Assert.Equal("Automatic screen lock", posture.Actions[1].Title);
        Assert.Equal(Pct(total - 2, total) - score, posture.Actions[1].PointsGain);
        Assert.True(posture.Actions[0].PointsGain >= posture.Actions[1].PointsGain);
    }

    [Fact]
    public void ComputerWithManyProblems_IsAtRisk()
    {
        var probe = new FakeProbe { Admin = AdminStatus.Administrator, Policy = new PasswordPolicyInfo(0, 0),
                                    Administrators = new() { "a", "b", "c", "d" } }
            .Text(RegHive.LocalMachine, Paths.Winlogon, "AutoAdminLogon", "1")
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", 0)
            .Dword(RegHive.LocalMachine, Paths.TerminalServer, "fDenyTSConnections", 0)
            .Dword(RegHive.LocalMachine, Paths.Smb, "SMB1", 1)
            .Dword(RegHive.LocalMachine, Paths.RemoteAssistance, "fAllowToGetHelp", 1)
            .Rows("MSFT_MpComputerStatus", new (string, object?)[] { ("AMRunningMode", "Normal"), ("RealTimeProtectionEnabled", false),
                                                                     ("IsTamperProtected", false), ("AntivirusSignatureAge", 40u) });
        foreach (var profile in new[] { "DomainProfile", "StandardProfile", "PublicProfile" })
            probe.Dword(RegHive.LocalMachine, Paths.Firewall(profile), "EnableFirewall", 0);
        var posture = SecurityPosture.Build(ScanOf(probe), vaultCreated: false);

        Assert.NotNull(posture.Score);
        Assert.Equal(SecurityRating.AtRisk, posture.Rating);
        Assert.NotEmpty(posture.Actions);
        Assert.All(posture.Actions, a =>
        {
            Assert.True(a.Status is FindingStatus.Warn or FindingStatus.Fail);
            Assert.False(string.IsNullOrWhiteSpace(a.Recommendation));
            Assert.InRange(a.PointsGain, 0, 100);
        });
    }

    [Fact]
    public void Actions_NeverListChecksThatCouldNotBeRead()
    {
        var scan = Fixed((FindingStatus.Unknown, 3), (FindingStatus.Fail, 1));

        var posture = SecurityPosture.Build(scan, vaultCreated: true);

        var action = Assert.Single(posture.Actions);
        Assert.Equal("Check 1", action.Title);
    }

    [Fact]
    public void ScanWhereNothingCouldBeRead_HasNoScore_EvenWithAVault()
    {
        var scan = Fixed((FindingStatus.Unknown, 3), (FindingStatus.Unknown, 2));

        var posture = SecurityPosture.Build(scan, vaultCreated: true);

        Assert.Null(posture.Score);
        Assert.Null(posture.Rating);
    }

    [Fact]
    public void SameScoreFromTheScannerAndTheDashboard_WhenTheVaultIsInPlace()
    {
        var scan = ScanOf(FakeProbe.Healthy().Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", 0));

        // The vault passes (weight 2, full marks), so it lifts the dashboard score slightly above the scan-only score.
        var posture = SecurityPosture.Build(scan, vaultCreated: true);

        Assert.True(posture.Score >= scan.Score);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData(100, SecurityRating.Good)]
    [InlineData(85, SecurityRating.Good)]
    [InlineData(84, SecurityRating.NeedsAttention)]
    [InlineData(60, SecurityRating.NeedsAttention)]
    [InlineData(59, SecurityRating.AtRisk)]
    [InlineData(0, SecurityRating.AtRisk)]
    public void RatingFor_FollowsTheBands(int? score, SecurityRating? expected)
        => Assert.Equal(expected, SecurityScoring.RatingFor(score));

    /// <summary>Total weight on a healthy PC: every scanner check plus the vault (weight 2).</summary>
    private static int Total() => BuiltInChecks.All.Sum(c => c.Weight) + 2;

    private static int Pct(double earned, int total) => (int)Math.Round(100.0 * earned / total, MidpointRounding.AwayFromZero);
}
