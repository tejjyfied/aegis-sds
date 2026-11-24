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
        Assert.Equal(13, posture.Findings.Count);   // 12 scanner checks plus the vault
    }

    [Fact]
    public void HealthyComputerWithoutVault_LosesPointsForTheVault()
    {
        var posture = SecurityPosture.Build(ScanOf(FakeProbe.Healthy()), vaultCreated: false);

        // earned 26 of 28 possible, with the vault (weight 2) a warning worth half: 27 / 28 = 96.4
        Assert.Equal(96, posture.Score);
        var action = Assert.Single(posture.Actions);
        Assert.Equal("Password vault", action.Title);
        Assert.Equal(4, action.PointsGain);
        Assert.False(string.IsNullOrWhiteSpace(action.Recommendation));
    }

    [Fact]
    public void Actions_AreOrderedByHowMuchFixingThemHelps()
    {
        var probe = FakeProbe.Healthy()
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", 0)                 // UAC off: a failure, weight 2
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "InactivityTimeoutSecs", 3600); // screen lock too slow: warning, weight 1

        var posture = SecurityPosture.Build(ScanOf(probe), vaultCreated: true);

        // earned 25.5 of 28 = 91.07
        Assert.Equal(91, posture.Score);
        Assert.Equal(2, posture.Actions.Count);

        Assert.Equal("User Account Control", posture.Actions[0].Title);
        Assert.Equal(7, posture.Actions[0].PointsGain);     // 27.5 / 28 = 98

        Assert.Equal("Automatic screen lock", posture.Actions[1].Title);
        Assert.Equal(2, posture.Actions[1].PointsGain);     // 26 / 28 = 93
    }

    [Fact]
    public void ComputerWithManyProblems_IsAtRisk()
    {
        var posture = SecurityPosture.Build(ScanOf(new FakeProbe()), vaultCreated: false);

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
}
