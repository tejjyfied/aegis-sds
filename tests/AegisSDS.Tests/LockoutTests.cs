using AegisSDS.Core.Vault;
using Microsoft.Data.Sqlite;
using Xunit;

namespace AegisSDS.Tests;

public sealed class LockoutTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "aegis-tests", "lockout-" + Guid.NewGuid().ToString("N"));
    private DateTime _now = new(2026, 12, 1, 9, 0, 0, DateTimeKind.Utc);
    private LockoutPolicy _policy = LockoutPolicy.Default;

    public LockoutTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_folder, recursive: true); } catch { /* temp */ }
    }

    private sealed class MemoryStore : ILockoutStore
    {
        public LockoutState? State;
        public LockoutState? Load() => State;
        public void Save(LockoutState state) => State = state;
        public void Clear() => State = null;
    }

    private LockoutService New(params ILockoutStore[] stores) =>
        new(stores.Length == 0 ? new ILockoutStore[] { new MemoryStore() } : stores, () => _policy, () => _now);

    private static void Fail(LockoutService s, int times)
    {
        for (int i = 0; i < times; i++) s.RecordFailure();
    }

    [Fact]
    public void FirstFourWrongTries_NoWait_CountsDown()
    {
        var s = New();
        Assert.True(s.Check().CanTry);
        Assert.Equal(5, s.Check().TriesBeforeWaits);

        Fail(s, 4);
        var status = s.Check();
        Assert.True(status.CanTry);
        Assert.Equal(1, status.TriesBeforeWaits);
        Assert.Equal(6, status.TriesBeforeBlock);
    }

    [Theory]
    [InlineData(5, 30)]
    [InlineData(6, 60)]
    [InlineData(7, 300)]
    [InlineData(8, 900)]
    [InlineData(9, 3600)]
    public void WaitsGrowAsDocumented(int failures, int seconds)
    {
        var s = New();
        Fail(s, failures);
        var status = s.Check();
        Assert.False(status.CanTry);
        Assert.False(status.Blocked);
        Assert.Equal(TimeSpan.FromSeconds(seconds), status.Wait);
    }

    [Fact]
    public void WaitEnds_ThenYouCanTryAgain()
    {
        var s = New();
        Fail(s, 5);
        Assert.False(s.Check().CanTry);
        _now = _now.AddSeconds(31);
        Assert.True(s.Check().CanTry);
    }

    [Fact]
    public void TenthWrongTry_BlocksForGood()
    {
        var s = New();
        Fail(s, 10);
        var status = s.Check();
        Assert.True(status.Blocked);
        Assert.False(status.CanTry);

        _now = _now.AddYears(1);
        Assert.True(s.Check().Blocked); // time does not unblock it
    }

    [Fact]
    public void Success_ResetsCount()
    {
        var s = New();
        Fail(s, 4);
        s.RecordSuccess();
        Assert.Equal(0, s.Check().Failures);
        Assert.Equal(5, s.Check().TriesBeforeWaits);
    }

    [Fact]
    public void Reset_ClearsBlock()
    {
        var s = New();
        Fail(s, 10);
        s.Reset();
        Assert.True(s.Check().CanTry);
        Assert.Equal(0, s.Check().Failures);
    }

    [Fact]
    public void ClockMovedBack_KeepsTheLock()
    {
        var s = New();
        Fail(s, 5);              // 30 s wait from 09:00:00
        _now = _now.AddSeconds(10);
        Assert.False(s.Check().CanTry);

        _now = _now.AddDays(-1); // someone moves the clock back a day
        var status = s.Check();
        Assert.False(status.CanTry);
        Assert.True(status.Wait <= TimeSpan.FromSeconds(20));

        // Moving the clock forward again only counts from the last time we saw it.
        _now = _now.AddDays(1).AddSeconds(21);
        Assert.True(s.Check().CanTry);
    }

    [Fact]
    public void ClockMovedBack_DoesNotShortenTheWait()
    {
        var s = New();
        Fail(s, 6); // 60 s
        _now = _now.AddMinutes(-30);
        Assert.Equal(TimeSpan.FromSeconds(60), s.Check().Wait);
    }

    [Fact]
    public void StrictestCopyWins_DeletingOneDoesNotReset()
    {
        var a = new MemoryStore();
        var b = new MemoryStore();
        var s = New(a, b);
        Fail(s, 7);

        a.Clear(); // e.g. someone deleted lockout.dat
        var again = New(a, b);
        Assert.Equal(7, again.Check().Failures);
        Assert.False(again.Check().CanTry);
    }

    [Fact]
    public void StateSurvivesRestart_InFileStore()
    {
        string path = Path.Combine(_folder, "lockout.dat");
        Fail(New(new FileLockoutStore(path)), 6);

        var restarted = New(new FileLockoutStore(path));
        Assert.Equal(6, restarted.Check().Failures);
        Assert.False(restarted.Check().CanTry);
    }

    [Fact]
    public void DamagedFile_IsIgnored_OtherCopyStillApplies()
    {
        string path = Path.Combine(_folder, "lockout.dat");
        var vault = new VaultService(Path.Combine(_folder, "vault.db"), 1_000);
        vault.Create("t9#Rk2!vQm7Lx");
        var s = New(new FileLockoutStore(path), new VaultFileLockoutStore(vault));
        Fail(s, 10);

        File.WriteAllText(path, "garbage");
        var again = New(new FileLockoutStore(path), new VaultFileLockoutStore(vault));
        Assert.True(again.Check().Blocked);
    }

    [Fact]
    public void VaultStore_DoesNothingWithoutVault()
    {
        var vault = new VaultService(Path.Combine(_folder, "none.db"), 1_000);
        var store = new VaultFileLockoutStore(vault);
        store.Save(LockoutState.Clean(_now));
        Assert.Null(store.Load());
    }

    [Fact]
    public void StoredState_HoldsOnlyCountsAndTimes()
    {
        string json = new LockoutState(3, _now, _now, false).ToJson();
        Assert.Equal(new[] { "blocked", "failures", "lastSeen", "lockedUntil" },
            System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject().Select(p => p.Key).OrderBy(k => k));
    }

    [Fact]
    public void PolicyFromSettings_MatchesDefaults_AndStricter()
    {
        var settings = new AegisSDS.Core.Settings.SettingsService(Path.Combine(_folder, "settings.json"));
        var p = AegisSDS.Core.Settings.SettingsServiceExtensions.LockoutPolicy(settings);
        Assert.Equal(5, p.WaitsStartAfter);
        Assert.Equal(10, p.BlockAfter);
        Assert.Equal(LockoutPolicy.StandardWaits, p.Waits);

        settings.ApplyPreset(AegisSDS.Core.Settings.PresetKind.Stricter);
        p = AegisSDS.Core.Settings.SettingsServiceExtensions.LockoutPolicy(settings);
        Assert.Equal(3, p.WaitsStartAfter);
        Assert.Equal(8, p.BlockAfter);
    }

    [Fact]
    public void LowerBlockLimit_AppliesToExistingCount()
    {
        var s = New();
        Fail(s, 8);
        _policy = _policy with { BlockAfter = 8 };
        Assert.True(s.Check().Blocked);
    }
}
