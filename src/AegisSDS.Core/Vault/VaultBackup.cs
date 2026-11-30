using Microsoft.Data.Sqlite;

namespace AegisSDS.Core.Vault;

/// <summary>What a backup file is, read without unlocking it.</summary>
public sealed record VaultBackupInfo(int FormatVersion, bool NeedsKeyFile, int EntryCount, DateTime FileTimeUtc);

public sealed class InvalidVaultBackupException : Exception
{
    public InvalidVaultBackupException(string message) : base(message) { }
}

/// <summary>
/// Backup and restore for the Credential Vault.
///
/// A backup is an exact copy of the encrypted vault. It is still locked by the same master password (and key file,
/// if one is used). There is no separate backup password and no way to open it without the master password, so this
/// is not a recovery path: someone who has forgotten the master password cannot use a backup either.
///
/// Restoring first unlocks a private copy of the backup with the password the person types, so the current vault is
/// only replaced once we know the backup really opens. The current vault is kept as "vault.before-restore-...db" next
/// to it; erasing the vault removes that copy too.
/// </summary>
public static class VaultBackup
{
    public const string Extension = ".aegisvault";

    public static string SuggestedName(DateTime date) => $"Aegis vault backup {date:yyyy-MM-dd}{Extension}";

    /// <summary>
    /// Writes a backup of the (unlocked) vault to <paramref name="destination"/>. Written to a temp file, checked,
    /// then moved into place, so a failure never leaves a half-written backup. The lock-out counter is not copied.
    /// </summary>
    public static VaultBackupInfo Create(VaultService vault, string destination)
    {
        if (!vault.IsUnlocked) throw new VaultLockedException();
        string target = Path.GetFullPath(destination);
        if (string.Equals(target, vault.FilePath, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Choose a different file from the vault itself.");

        string folder = Path.GetDirectoryName(target)!;
        Directory.CreateDirectory(folder);
        string temp = Path.Combine(folder, "." + Path.GetFileName(target) + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp");
        try
        {
            Snapshot(vault.FilePath, temp);
            using (var conn = OpenFile(temp, readOnly: false))
            {
                // The counter belongs to this PC's copy, not to the backup.
                Exec(conn, "DELETE FROM VaultMeta WHERE Key = 'lockout'");
                Exec(conn, "VACUUM");
            }
            var info = Inspect(temp);
            File.Move(temp, target, overwrite: true);
            return info with { FileTimeUtc = File.GetLastWriteTimeUtc(target) };
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            TryDelete(temp);
        }
    }

    /// <summary>Reads what a backup file is without unlocking it. Throws <see cref="InvalidVaultBackupException"/> if it is not an Aegis vault.</summary>
    public static VaultBackupInfo Inspect(string path)
    {
        if (!File.Exists(path)) throw new InvalidVaultBackupException("The backup file was not found.");
        try
        {
            using var conn = OpenFile(path, readOnly: true);
            byte[]? salt = ReadMeta(conn, "salt");
            byte[]? check = ReadMeta(conn, "slot.password") ?? ReadMeta(conn, "verifier");
            if (salt is null || check is null) throw new InvalidVaultBackupException("This file is not an Aegis SDS vault backup.");

            byte[]? format = ReadMeta(conn, "format");
            int version = format is { Length: 4 } ? BitConverter.ToInt32(format) : 1;
            if (version > VaultService.CurrentFormat)
                throw new InvalidVaultBackupException("This backup was made by a newer version of Aegis SDS. Update Aegis SDS to restore it.");

            byte[]? keyFile = ReadMeta(conn, "keyfile");
            bool needsKeyFile = keyFile is { Length: > 0 } && keyFile[0] == 1;

            using var count = conn.CreateCommand();
            count.CommandText = "SELECT COUNT(*) FROM CredentialEntry";
            int entries = Convert.ToInt32(count.ExecuteScalar());

            return new VaultBackupInfo(version, needsKeyFile, entries, File.GetLastWriteTimeUtc(path));
        }
        catch (SqliteException)
        {
            throw new InvalidVaultBackupException("This file is not an Aegis SDS vault backup, or it is damaged.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
        }
    }

    /// <summary>
    /// Replaces the vault at <paramref name="vaultPath"/> with the backup, but only if <paramref name="masterPassword"/>
    /// (and key file) opens the backup. Throws <see cref="WrongMasterPasswordException"/> or <see cref="KeyFileRequiredException"/>
    /// and changes nothing otherwise. Returns the path the old vault was kept at, or null if there was none.
    /// The caller must have locked any open VaultService for this path first.
    /// </summary>
    public static string? Restore(string backupPath, string vaultPath, string masterPassword, string? keyFilePath = null)
    {
        Inspect(backupPath);
        string vault = Path.GetFullPath(vaultPath);
        string folder = Path.GetDirectoryName(vault)!;
        Directory.CreateDirectory(folder);

        string work = Path.Combine(folder, ".restore-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(work);
        try
        {
            // 1. Unlock a private copy. An old format-1 backup is upgraded here, in the copy.
            string candidate = Path.Combine(work, "vault.db");
            Snapshot(backupPath, candidate);
            using (var test = new VaultService(candidate))
            {
                test.Unlock(masterPassword, keyFilePath);
                test.WriteLockoutRecord(null);
            }

            // 2. Keep the current vault, then put the checked copy in its place.
            string? kept = null;
            if (File.Exists(vault))
            {
                kept = KeptPath(vault, DateTime.Now);
                Snapshot(vault, kept);
                foreach (string suffix in new[] { "", "-journal", "-wal", "-shm" }) TryDelete(vault + suffix);
            }
            File.Move(candidate, vault, overwrite: true);
            return kept;
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>Where the current vault is kept when a backup replaces it. The purger looks for this pattern.</summary>
    public static string KeptPath(string vaultPath, DateTime when)
    {
        string folder = Path.GetDirectoryName(vaultPath)!;
        string stem = Path.GetFileNameWithoutExtension(vaultPath);
        string path = Path.Combine(folder, $"{stem}.before-restore-{when:yyyyMMdd-HHmmss}.db");
        for (int n = 2; File.Exists(path); n++)
            path = Path.Combine(folder, $"{stem}.before-restore-{when:yyyyMMdd-HHmmss}-{n}.db");
        return path;
    }

    // ---------- helpers ----------

    /// <summary>A consistent copy using SQLite's own backup, so a file that is half-way through a write is never copied.</summary>
    private static void Snapshot(string source, string destination)
    {
        using var from = OpenFile(source, readOnly: true);
        using var to = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = destination, Pooling = false }.ToString());
        to.Open();
        from.BackupDatabase(to);
    }

    private static SqliteConnection OpenFile(string path, bool readOnly)
    {
        var conn = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite,
            Pooling = false,
        }.ToString());
        conn.Open();
        if (!readOnly) Exec(conn, "PRAGMA secure_delete = ON");
        return conn;
    }

    private static byte[]? ReadMeta(SqliteConnection conn, string key)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Value FROM VaultMeta WHERE Key = $k";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar() as byte[];
    }

    private static void Exec(SqliteConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
