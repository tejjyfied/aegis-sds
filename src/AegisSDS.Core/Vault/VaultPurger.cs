using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace AegisSDS.Core.Vault;

public sealed record PurgeResult(bool Completed, IReadOnlyList<string> Removed, IReadOnlyList<string> NotRemoved);

/// <summary>
/// "Erase vault and start over". The honest way out of a forgotten master password: there is no recovery,
/// so the only option is to destroy the vault and create a new one. This is deliberate data loss, not a recovery.
///
/// It needs no password (the person may have forgotten it) and works while locked out or blocked,
/// because it destroys data instead of opening it.
///
/// Order, so a crash at any point cannot leave something that looks like a working vault:
///  1. Write a "purge in progress" marker. If the app stops, the next start finishes the job.
///  2. Destroy the wrapped vault key (and the old verifier and salt). From here on the data cannot be decrypted by anyone.
///  3. Overwrite every vault file with random data, then delete it: the database, SQLite's journal/WAL files,
///     and (if chosen) the backup copies Aegis made when upgrading the vault format.
///  4. Reset the lockout state.
///  5. Remove the marker.
/// Settings and the Activity Log are kept.
/// </summary>
public sealed class VaultPurger
{
    private readonly string _vaultPath;
    private readonly LockoutService? _lockout;

    public VaultPurger(string vaultPath, LockoutService? lockout)
    {
        _vaultPath = Path.GetFullPath(vaultPath);
        _lockout = lockout;
    }

    public string MarkerPath => _vaultPath + ".erasing";

    /// <summary>True when a previous erase did not finish.</summary>
    public bool IsInterrupted => File.Exists(MarkerPath);

    /// <summary>Test seam: called with each file's path after it is overwritten and before it is deleted.</summary>
    public Action<string>? BeforeDelete { get; set; }

    /// <summary>Copies Aegis SDS made of this vault next to it (before the format upgrade, or before a restore).</summary>
    public IReadOnlyList<string> FindBackups()
    {
        string? folder = Path.GetDirectoryName(_vaultPath);
        if (folder is null || !Directory.Exists(folder)) return Array.Empty<string>();
        string stem = Path.GetFileNameWithoutExtension(_vaultPath);
        // Copies made before a format upgrade, and the vault kept aside when a backup was restored over it.
        return Directory.GetFiles(folder, stem + ".v1-backup-*.db")
            .Concat(Directory.GetFiles(folder, stem + ".before-restore-*.db"))
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public PurgeResult Purge(bool includeBackups)
    {
        WriteMarker(includeBackups);
        DestroyKeys();

        var removed = new List<string>();
        var failed = new List<string>();
        foreach (string path in FilesToRemove(includeBackups))
        {
            if (!File.Exists(path)) continue;
            if (OverwriteAndDelete(path)) removed.Add(Path.GetFileName(path));
            else failed.Add(Path.GetFileName(path));
        }

        _lockout?.Reset();

        bool completed = failed.Count == 0;
        if (completed)
        {
            try { File.Delete(MarkerPath); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return new PurgeResult(completed, removed, failed);
    }

    /// <summary>Finishes an erase that was interrupted (for example by a crash or power cut). Call at start-up.</summary>
    public PurgeResult? ResumeIfInterrupted()
    {
        if (!IsInterrupted) return null;
        bool includeBackups = true;
        try
        {
            includeBackups = JsonNode.Parse(File.ReadAllText(MarkerPath))?["includeBackups"]?.GetValue<bool>() ?? true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidOperationException)
        {
            // Unreadable marker: be thorough.
        }
        return Purge(includeBackups);
    }

    // ----- Steps -----

    private void WriteMarker(bool includeBackups)
    {
        string? folder = Path.GetDirectoryName(MarkerPath);
        if (!string.IsNullOrEmpty(folder)) Directory.CreateDirectory(folder);
        var json = new JsonObject { ["includeBackups"] = includeBackups, ["startedUtc"] = DateTime.UtcNow.ToString("O") };
        using var stream = new FileStream(MarkerPath, FileMode.Create, FileAccess.Write, FileShare.None);
        using (var writer = new StreamWriter(stream, leaveOpen: true)) writer.Write(json.ToJsonString());
        stream.Flush(flushToDisk: true);
    }

    /// <summary>Removes the wrapped key first: this alone makes every entry unreadable.</summary>
    private void DestroyKeys()
    {
        if (!File.Exists(_vaultPath)) return;
        try
        {
            using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _vaultPath, Pooling = false }.ToString());
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                PRAGMA secure_delete = ON;
                DELETE FROM VaultMeta WHERE Key IN ('slot.password', 'verifier', 'salt', 'iterations', 'format', 'keyfile', 'lockout');
                """;
            cmd.ExecuteNonQuery();
        }
        catch (SqliteException)
        {
            // Damaged or not a vault: the overwrite below still destroys it.
        }
    }

    private IEnumerable<string> FilesToRemove(bool includeBackups)
    {
        foreach (string suffix in new[] { "", "-journal", "-wal", "-shm" })
            yield return _vaultPath + suffix;
        if (!includeBackups) yield break;
        foreach (string backup in FindBackups())
        foreach (string suffix in new[] { "", "-journal", "-wal", "-shm" })
            yield return backup + suffix;
    }

    private bool OverwriteAndDelete(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.IsReadOnly) info.IsReadOnly = false;

            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                long length = stream.Length;
                byte[] buffer = new byte[64 * 1024];
                for (long written = 0; written < length; written += buffer.Length)
                {
                    RandomNumberGenerator.Fill(buffer);
                    stream.Write(buffer, 0, (int)Math.Min(buffer.Length, length - written));
                }
                stream.Flush(flushToDisk: true);
            }

            BeforeDelete?.Invoke(path);
            File.Delete(path);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
