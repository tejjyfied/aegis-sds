using AegisSDS.Core.Vault;
using Microsoft.Data.Sqlite;
using Xunit;

namespace AegisSDS.Tests;

public sealed class VaultPurgerTests : IDisposable
{
    private const string Master = "t9#Rk2!vQm7Lx";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "aegis-tests", "purge-" + Guid.NewGuid().ToString("N"));
    private string DbPath => Path.Combine(_folder, "vault.db");
    private string LockoutPath => Path.Combine(_folder, "lockout.dat");

    public VaultPurgerTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_folder, recursive: true); } catch { /* temp */ }
    }

    private VaultService NewVault() => new(DbPath, 1_000);

    private LockoutService Lockout(VaultService vault) =>
        new(new ILockoutStore[] { new FileLockoutStore(LockoutPath), new VaultFileLockoutStore(vault) }, () => LockoutPolicy.Default);

    private VaultService CreateWithEntry()
    {
        var v = NewVault();
        v.Create(Master);
        v.Add("Bank", "owner", "very secret 123", "", "");
        return v;
    }

    private void AssertGone()
    {
        Assert.False(File.Exists(DbPath));
        Assert.False(NewVault().Exists());
        Assert.False(File.Exists(DbPath + ".erasing"));
    }

    [Fact]
    public void Purge_FromLocked()
    {
        using (CreateWithEntry()) { }
        var result = new VaultPurger(DbPath, null).Purge(includeBackups: true);
        Assert.True(result.Completed);
        Assert.Contains("vault.db", result.Removed);
        AssertGone();
    }

    [Fact]
    public void Purge_FromUnlocked()
    {
        using var v = CreateWithEntry();
        Assert.True(v.IsUnlocked);
        v.Lock(); // the app locks first so the key leaves memory
        Assert.True(new VaultPurger(DbPath, null).Purge(true).Completed);
        AssertGone();
    }

    [Fact]
    public void Purge_FromBlocked_NoPasswordNeeded_AndResetsLockout()
    {
        using var v = CreateWithEntry();
        v.Lock();
        var lockout = Lockout(v);
        for (int i = 0; i < 10; i++) lockout.RecordFailure();
        Assert.True(lockout.Check().Blocked);

        Assert.True(new VaultPurger(DbPath, lockout).Purge(true).Completed);
        AssertGone();
        Assert.False(File.Exists(LockoutPath));
        Assert.True(Lockout(NewVault()).Check().CanTry);
    }

    [Fact]
    public void Purge_OverwritesBeforeDeleting()
    {
        using (CreateWithEntry()) { }
        byte[] original = File.ReadAllBytes(DbPath);
        byte[]? seen = null;
        var purger = new VaultPurger(DbPath, null) { BeforeDelete = p => { if (p == DbPath) seen = File.ReadAllBytes(p); } };
        purger.Purge(true);

        Assert.NotNull(seen);
        Assert.Equal(original.Length, seen!.Length);
        Assert.False(seen.AsSpan().StartsWith("SQLite format 3"u8), "the file must be random data, not a database, before it is deleted");
    }

    [Fact]
    public void Purge_RemovesSqliteSideFiles_AndBackupsWhenChosen()
    {
        using (CreateWithEntry()) { }
        File.WriteAllText(DbPath + "-journal", "j");
        string backup = Path.Combine(_folder, "vault.v1-backup-20261101-090000.db");
        File.WriteAllText(backup, "old vault");

        var purger = new VaultPurger(DbPath, null);
        Assert.Single(purger.FindBackups());
        purger.Purge(includeBackups: true);

        Assert.False(File.Exists(DbPath + "-journal"));
        Assert.False(File.Exists(backup));
    }

    [Fact]
    public void Purge_KeepsBackups_WhenNotChosen_AndNeverTouchesOtherFiles()
    {
        using (CreateWithEntry()) { }
        string backup = Path.Combine(_folder, "vault.v1-backup-20261101-090000.db");
        string settings = Path.Combine(_folder, "settings.json");
        string log = Path.Combine(_folder, "activity.db");
        string other = Path.Combine(_folder, "vault-notes.txt");
        foreach (var f in new[] { backup, settings, log, other }) File.WriteAllText(f, "keep");

        new VaultPurger(DbPath, null).Purge(includeBackups: false);

        foreach (var f in new[] { backup, settings, log, other }) Assert.True(File.Exists(f), f);
    }

    [Fact]
    public void Purge_ReadOnlyVaultFile_StillRemoved()
    {
        using (CreateWithEntry()) { }
        File.SetAttributes(DbPath, FileAttributes.ReadOnly);
        Assert.True(new VaultPurger(DbPath, null).Purge(true).Completed);
        AssertGone();
    }

    [Fact]
    public void InterruptedPurge_KeysAlreadyGone_FinishedOnNextStart()
    {
        using (CreateWithEntry()) { }
        // Simulate a crash straight after step 2: marker written, keys destroyed, file still there.
        File.WriteAllText(DbPath + ".erasing", "{\"includeBackups\":true}");
        using (var conn = new SqliteConnection($"Data Source={DbPath};Pooling=False"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM VaultMeta WHERE Key IN ('slot.password','salt')";
            cmd.ExecuteNonQuery();
        }

        // The half-erased file does not look like a vault, so the app would show "create a vault", not a broken unlock.
        Assert.False(NewVault().Exists());

        var purger = new VaultPurger(DbPath, null);
        Assert.True(purger.IsInterrupted);
        var result = purger.ResumeIfInterrupted();
        Assert.NotNull(result);
        Assert.True(result!.Completed);
        AssertGone();
    }

    [Fact]
    public void Resume_DoesNothing_WhenNoMarker()
    {
        using (CreateWithEntry()) { }
        Assert.Null(new VaultPurger(DbPath, null).ResumeIfInterrupted());
        Assert.True(NewVault().Exists());
    }

    [Fact]
    public void AfterPurge_NewVaultCanBeCreated_OldPasswordUseless()
    {
        using (CreateWithEntry()) { }
        new VaultPurger(DbPath, null).Purge(true);

        using var fresh = NewVault();
        fresh.Create("brand new pass phrase 42!");
        Assert.Empty(fresh.List());
        fresh.Lock();
        Assert.Throws<WrongMasterPasswordException>(() => fresh.Unlock(Master));
    }

    [Fact]
    public void Purge_CorruptVaultFile_StillRemoved()
    {
        File.WriteAllText(DbPath, "not a database at all");
        Assert.True(new VaultPurger(DbPath, null).Purge(true).Completed);
        Assert.False(File.Exists(DbPath));
    }

    [Fact]
    public void Purge_NoVault_IsHarmless()
    {
        var result = new VaultPurger(DbPath, null).Purge(true);
        Assert.True(result.Completed);
        Assert.Empty(result.Removed);
    }
}
