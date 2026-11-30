using AegisSDS.Core.Vault;
using Microsoft.Data.Sqlite;
using Xunit;

namespace AegisSDS.Tests;

public sealed class VaultBackupTests : IDisposable
{
    private const string Master = "t9#Rk2!vQm7Lx";
    private const string OtherMaster = "Bq4@nW8!zL3#k";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "aegis-tests", "backup-" + Guid.NewGuid().ToString("N"));
    private string DbPath => Path.Combine(_folder, "data", "vault.db");
    private string BackupPath => Path.Combine(_folder, "usb", VaultBackup.SuggestedName(new DateTime(2026, 11, 30)));

    public VaultBackupTests() => Directory.CreateDirectory(Path.Combine(_folder, "data"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_folder, recursive: true); } catch { }
    }

    private VaultService Vault(string? path = null) => new(path ?? DbPath, 1_000);

    private void MakeVault(string password, params string[] titles)
    {
        using var v = Vault();
        v.Create(password);
        foreach (var t in titles) v.Add(t, "user", "pw-" + t, "", "");
    }

    private void MakeBackup(string password, params string[] titles)
    {
        MakeVault(password, titles);
        using var v = Vault();
        v.Unlock(password);
        VaultBackup.Create(v, BackupPath);
    }

    private List<string> Titles(string password)
    {
        using var v = Vault();
        v.Unlock(password);
        return v.List().Select(e => e.Title).Order().ToList();
    }

    [Fact]
    public void SuggestedName_IsPlain()
        => Assert.Equal("Aegis vault backup 2026-11-30.aegisvault", VaultBackup.SuggestedName(new DateTime(2026, 11, 30)));

    [Fact]
    public void Backup_NeedsAnUnlockedVault()
    {
        MakeVault(Master, "Bank");
        using var v = Vault();
        Assert.Throws<VaultLockedException>(() => VaultBackup.Create(v, BackupPath));
        Assert.False(File.Exists(BackupPath));
    }

    [Fact]
    public void Backup_IsReadable_AndStillLockedByTheMasterPassword()
    {
        MakeVault(Master, "Bank", "Supplier");
        using var v = Vault();
        v.Unlock(Master);
        var info = VaultBackup.Create(v, BackupPath);

        Assert.Equal(2, info.EntryCount);
        Assert.Equal(VaultService.CurrentFormat, info.FormatVersion);
        Assert.False(info.NeedsKeyFile);

        // The backup holds no readable entry data.
        byte[] raw = File.ReadAllBytes(BackupPath);
        Assert.Equal(-1, IndexOf(raw, "Supplier"u8.ToArray()));
        Assert.Equal(-1, IndexOf(raw, "pw-Bank"u8.ToArray()));

        // And opens with the master password.
        using var copy = Vault(BackupPath);
        Assert.Throws<WrongMasterPasswordException>(() => copy.Unlock("wrong-password-1"));
        copy.Unlock(Master);
        Assert.Equal(2, copy.List().Count);
    }

    [Fact]
    public void Backup_DoesNotCarryTheLockoutCounter()
    {
        MakeVault(Master, "Bank");
        using var v = Vault();
        v.WriteLockoutRecord("{\"failures\":3}");
        v.Unlock(Master);
        VaultBackup.Create(v, BackupPath);

        using var copy = Vault(BackupPath);
        Assert.Null(copy.ReadLockoutRecord());
        Assert.NotNull(v.ReadLockoutRecord());
    }

    [Fact]
    public void Backup_RefusesToOverwriteTheVaultItself()
    {
        MakeVault(Master, "Bank");
        using var v = Vault();
        v.Unlock(Master);
        Assert.Throws<InvalidOperationException>(() => VaultBackup.Create(v, DbPath));
    }

    [Fact]
    public void Backup_LeavesNoTempFiles()
    {
        MakeBackup(Master, "Bank");
        Assert.Equal(new[] { Path.GetFileName(BackupPath) }, Directory.GetFiles(Path.GetDirectoryName(BackupPath)!).Select(Path.GetFileName));
    }

    [Theory]
    [InlineData("not a database")]
    [InlineData("")]
    public void Inspect_RejectsFilesThatAreNotBackups(string content)
    {
        string path = Path.Combine(_folder, "fake.aegisvault");
        File.WriteAllText(path, content);
        Assert.Throws<InvalidVaultBackupException>(() => VaultBackup.Inspect(path));
    }

    [Fact]
    public void Inspect_RejectsOtherSqliteFiles()
    {
        string path = Path.Combine(_folder, "other.db");
        using (var c = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "CREATE TABLE Shop (Name TEXT)";
            cmd.ExecuteNonQuery();
        }
        Assert.Throws<InvalidVaultBackupException>(() => VaultBackup.Inspect(path));
    }

    [Fact]
    public void Restore_WrongPassword_ChangesNothing()
    {
        MakeBackup(Master, "Bank");
        File.Delete(DbPath);
        MakeVault(OtherMaster, "Current");

        Assert.Throws<WrongMasterPasswordException>(() => VaultBackup.Restore(BackupPath, DbPath, OtherMaster));

        Assert.Equal(new[] { "Current" }, Titles(OtherMaster));
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(DbPath)!, "*before-restore*"));
        Assert.Empty(Directory.GetDirectories(Path.GetDirectoryName(DbPath)!));
    }

    [Fact]
    public void Restore_ReplacesTheVault_AndKeepsTheOldOne()
    {
        MakeBackup(Master, "Bank", "Supplier");
        File.Delete(DbPath);
        MakeVault(OtherMaster, "Current");

        string? kept = VaultBackup.Restore(BackupPath, DbPath, Master);

        Assert.Equal(new[] { "Bank", "Supplier" }, Titles(Master));
        Assert.NotNull(kept);
        Assert.Contains(".before-restore-", kept);
        using var old = Vault(kept);
        old.Unlock(OtherMaster);
        Assert.Equal("Current", old.List().Single().Title);
        Assert.True(File.Exists(BackupPath)); // the backup itself is left as it was
    }

    [Fact]
    public void Restore_WhenThereIsNoVault_JustRestores()
    {
        MakeBackup(Master, "Bank");
        File.Delete(DbPath);

        Assert.Null(VaultBackup.Restore(BackupPath, DbPath, Master));
        Assert.Equal(new[] { "Bank" }, Titles(Master));
    }

    [Fact]
    public void Restore_WithKeyFile_NeedsTheKeyFile()
    {
        string key = Path.Combine(_folder, "my.key");
        KeyFile.Create(key);
        using (var v = Vault())
        {
            v.Create(Master, key);
            v.Add("Bank", "u", "p", "", "");
            VaultBackup.Create(v, BackupPath);
        }
        Assert.True(VaultBackup.Inspect(BackupPath).NeedsKeyFile);
        File.Delete(DbPath);

        Assert.Throws<KeyFileRequiredException>(() => VaultBackup.Restore(BackupPath, DbPath, Master));
        Assert.False(File.Exists(DbPath));

        VaultBackup.Restore(BackupPath, DbPath, Master, key);
        using var restored = Vault();
        restored.Unlock(Master, key);
        Assert.Single(restored.List());
    }

    [Fact]
    public void Restore_OldFormat1Backup_IsUpgraded()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(BackupPath)!);
        Format1Fixture.Create(BackupPath, Master, ("Till PC", "cashier", "pa55word"));
        Assert.Equal(1, VaultBackup.Inspect(BackupPath).FormatVersion);

        VaultBackup.Restore(BackupPath, DbPath, Master);

        using var v = Vault();
        v.Unlock(Master);
        Assert.Equal(VaultService.CurrentFormat, v.FormatVersion());
        Assert.Equal("Till PC", v.List().Single().Title);
        Assert.Equal(1, VaultBackup.Inspect(BackupPath).FormatVersion); // the backup file is not touched
    }

    [Fact]
    public void Erase_AlsoRemovesTheVaultKeptAsideByARestore()
    {
        MakeBackup(Master, "Bank");
        string? kept = VaultBackup.Restore(BackupPath, DbPath, Master);
        Assert.NotNull(kept);

        var purger = new VaultPurger(DbPath, null);
        Assert.Contains(kept, purger.FindBackups());
        purger.Purge(includeBackups: true);

        Assert.False(File.Exists(DbPath));
        Assert.False(File.Exists(kept));
        Assert.True(File.Exists(BackupPath)); // a backup the person saved elsewhere is theirs to keep
    }

    private static int IndexOf(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle)) return i;
        return -1;
    }
}
