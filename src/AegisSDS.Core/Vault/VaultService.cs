using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AegisSDS.Core.Crypto;
using AegisSDS.Core.Security;
using Microsoft.Data.Sqlite;

namespace AegisSDS.Core.Vault;

/// <summary>
/// Credential Vault: a local SQLite file whose entries are sealed with AES-256-GCM.
///
/// Format 2 (key slots, current):
///  - A random 256-bit vault key encrypts every entry.
///  - The vault key is stored only in wrapped form ("slot.password"): sealed with AES-GCM under a key-encryption key.
///  - The key-encryption key is PBKDF2-HMAC-SHA256 of the master password, mixed with the key file's hash when
///    the vault uses a key file. Adding or removing a key file re-wraps the vault key; the master password does not change.
///  - A wrong password (or key file) fails the GCM check on the slot, so no separate verifier is needed.
///
/// Format 1 (original): entries were sealed directly with the password key, with a sealed "verifier" record.
/// A format-1 vault is upgraded to format 2 on its first successful unlock, after a backup copy of the file is made.
///
/// Each entry's row Id is bound in as associated data, so a blob copied into another row fails authentication.
/// There is deliberately no password recovery and no way to change the master password.
/// </summary>
public sealed class VaultService : IDisposable
{
    public const int CurrentFormat = 2;

    private static readonly byte[] VerifierPlain = "AEGIS-SDS-VAULT-OK"u8.ToArray();
    private static readonly byte[] VerifierAad = "verifier"u8.ToArray();
    private static readonly byte[] PasswordSlotAad = "slot.password.v2"u8.ToArray();

    private readonly string _dbPath;
    private readonly string _connectionString;
    private byte[]? _key;

    public VaultService(string dbPath, int iterations = CryptoEngine.DefaultIterations)
    {
        _dbPath = Path.GetFullPath(dbPath);
        NewVaultIterations = iterations;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = _dbPath,
            Pooling = false
        }.ToString();

        string? dir = Path.GetDirectoryName(_dbPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    }

    public bool IsUnlocked => _key is not null;

    public string FilePath => _dbPath;

    /// <summary>Key-derivation cost used when a new vault is created. An existing vault keeps the cost stored in it.</summary>
    public int NewVaultIterations { get; set; }

    /// <summary>Set by <see cref="Unlock"/> when an old-format vault was upgraded. Holds the path of the backup that was made first.</summary>
    public string? UpgradeBackupPath { get; private set; }

    /// <summary>Set by <see cref="Unlock"/> when an upgrade was attempted but failed. The vault still works in the old format.</summary>
    public Exception? UpgradeError { get; private set; }

    /// <summary>True when a vault has already been created at this location.</summary>
    public bool Exists()
    {
        if (!File.Exists(_dbPath)) return false;
        try
        {
            using var conn = Open();
            return ReadMeta(conn, "salt") is not null;
        }
        catch (SqliteException)
        {
            return false;
        }
    }

    /// <summary>1 for the original format, 2 for key slots. 0 when there is no vault.</summary>
    public int FormatVersion()
    {
        if (!Exists()) return 0;
        using var conn = Open();
        return ReadFormat(conn);
    }

    /// <summary>True when this vault needs a key file as well as the master password. Readable while locked.</summary>
    public bool RequiresKeyFile()
    {
        if (!Exists()) return false;
        using var conn = Open();
        return ReadMeta(conn, "keyfile") is [1];
    }

    // ---------- Create / unlock / lock ----------

    /// <summary>
    /// Creates a new vault protected by <paramref name="masterPassword"/> (and the key file, if given) and leaves it unlocked.
    /// </summary>
    public void Create(string masterPassword, string? keyFilePath = null)
    {
        var strength = PasswordStrength.Evaluate(masterPassword);
        if (!strength.IsAcceptable)
            throw new ArgumentException("That master password is too easy to guess. " + strength.Message, nameof(masterPassword));
        if (Exists())
            throw new InvalidOperationException("A vault already exists.");

        byte[]? keyHash = keyFilePath is null ? null : KeyFile.Hash(keyFilePath);
        byte[] salt = CryptoEngine.GenerateSalt();
        byte[] vaultKey = RandomNumberGenerator.GetBytes(CryptoEngine.KeySize);
        byte[] kek = DeriveKek(masterPassword, salt, NewVaultIterations, keyHash);
        try
        {
            byte[] slot = CryptoEngine.EncryptGcm(vaultKey, kek, PasswordSlotAad);

            using var conn = Open();
            using var tx = conn.BeginTransaction();
            Exec(conn, tx, "CREATE TABLE IF NOT EXISTS VaultMeta (Key TEXT PRIMARY KEY, Value BLOB NOT NULL)");
            Exec(conn, tx, "CREATE TABLE IF NOT EXISTS CredentialEntry (Id TEXT PRIMARY KEY, Payload BLOB NOT NULL, CreatedUtc TEXT NOT NULL, UpdatedUtc TEXT NOT NULL)");
            WriteMeta(conn, tx, "format", BitConverter.GetBytes(CurrentFormat));
            WriteMeta(conn, tx, "salt", salt);
            WriteMeta(conn, tx, "iterations", BitConverter.GetBytes(NewVaultIterations));
            WriteMeta(conn, tx, "keyfile", new[] { (byte)(keyHash is null ? 0 : 1) });
            WriteMeta(conn, tx, "slot.password", slot);
            tx.Commit();
        }
        catch
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            if (keyHash is not null) CryptographicOperations.ZeroMemory(keyHash);
        }

        Lock();
        _key = vaultKey;
    }

    /// <exception cref="WrongMasterPasswordException">The password (or key file) is incorrect.</exception>
    /// <exception cref="KeyFileRequiredException">The vault needs a key file and none was given.</exception>
    public void Unlock(string masterPassword, string? keyFilePath = null)
    {
        UpgradeBackupPath = null;
        UpgradeError = null;
        if (!File.Exists(_dbPath)) throw new InvalidOperationException("No vault exists yet.");
        if (string.IsNullOrEmpty(masterPassword)) throw new WrongMasterPasswordException();

        Header header;
        using (var conn = Open()) header = ReadHeader(conn);

        if (header.Format >= 2 && header.NeedsKeyFile && keyFilePath is null)
            throw new KeyFileRequiredException();

        byte[] key = header.Format >= 2
            ? UnlockV2(masterPassword, keyFilePath, header)
            : UnlockV1(masterPassword, header);

        Lock();
        _key = key;

        if (header.Format < 2) TryUpgrade(masterPassword, header);
    }

    /// <summary>Wipes the key from memory. Entries cannot be read until the next unlock.</summary>
    public void Lock()
    {
        if (_key is not null) CryptographicOperations.ZeroMemory(_key);
        _key = null;
    }

    public void Dispose() => Lock();

    // ---------- Key file ----------

    /// <summary>
    /// Adds a key file to an unlocked vault. The master password is asked again so a passer-by at an unlocked PC cannot do it.
    /// The vault key is re-wrapped; the master password itself does not change.
    /// </summary>
    public void AddKeyFile(string masterPassword, string keyFilePath)
    {
        RequireKey();
        RequireCurrentFormat();
        if (RequiresKeyFile()) throw new InvalidOperationException("This vault already uses a key file.");

        byte[] keyHash = KeyFile.Hash(keyFilePath);
        try
        {
            Rewrap(masterPassword, currentKeyHash: null, newKeyHash: keyHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyHash);
        }
    }

    /// <summary>Removes the key file. Needs the master password and the current key file.</summary>
    public void RemoveKeyFile(string masterPassword, string currentKeyFilePath)
    {
        RequireKey();
        RequireCurrentFormat();
        if (!RequiresKeyFile()) throw new InvalidOperationException("This vault does not use a key file.");

        byte[] currentHash = KeyFile.Hash(currentKeyFilePath);
        try
        {
            Rewrap(masterPassword, currentKeyHash: currentHash, newKeyHash: null);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(currentHash);
        }
    }

    private void Rewrap(string masterPassword, byte[]? currentKeyHash, byte[]? newKeyHash)
    {
        Header header;
        using (var conn = Open()) header = ReadHeader(conn);

        // Prove the person knows the current secrets: the current slot must open and give the key in memory.
        byte[] currentKek = DeriveKek(masterPassword, header.Salt, header.Iterations, currentKeyHash);
        byte[] check;
        try
        {
            check = CryptoEngine.DecryptGcm(header.Slot!, currentKek, PasswordSlotAad);
        }
        catch (CryptographicException)
        {
            throw new WrongMasterPasswordException();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(currentKek);
        }

        bool same = CryptographicOperations.FixedTimeEquals(check, _key!);
        CryptographicOperations.ZeroMemory(check);
        if (!same) throw new WrongMasterPasswordException();

        // A fresh salt each time the slot is re-wrapped.
        byte[] salt = CryptoEngine.GenerateSalt();
        byte[] newKek = DeriveKek(masterPassword, salt, header.Iterations, newKeyHash);
        try
        {
            byte[] slot = CryptoEngine.EncryptGcm(_key!, newKek, PasswordSlotAad);
            using var conn = Open();
            using var tx = conn.BeginTransaction();
            WriteMeta(conn, tx, "salt", salt);
            WriteMeta(conn, tx, "keyfile", new[] { (byte)(newKeyHash is null ? 0 : 1) });
            WriteMeta(conn, tx, "slot.password", slot);
            tx.Commit();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(newKek);
        }
    }

    // ---------- Lockout record ----------

    /// <summary>The lockout state kept inside the vault file (plain counts and times, no secrets). Null if none.</summary>
    public string? ReadLockoutRecord()
    {
        if (!Exists()) return null;
        try
        {
            using var conn = Open();
            return ReadMeta(conn, "lockout") is byte[] b ? Encoding.UTF8.GetString(b) : null;
        }
        catch (SqliteException)
        {
            return null;
        }
    }

    /// <summary>Saves (or with null, removes) the lockout record. Does nothing when there is no vault.</summary>
    public void WriteLockoutRecord(string? json)
    {
        if (!Exists()) return;
        try
        {
            using var conn = Open();
            using var tx = conn.BeginTransaction();
            if (json is null) Exec(conn, tx, "DELETE FROM VaultMeta WHERE Key = 'lockout'");
            else WriteMeta(conn, tx, "lockout", Encoding.UTF8.GetBytes(json));
            tx.Commit();
        }
        catch (SqliteException)
        {
            // The DPAPI copy still holds the state.
        }
    }

    // ---------- Format details ----------

    private sealed record Header(int Format, byte[] Salt, int Iterations, bool NeedsKeyFile, byte[]? Slot, byte[]? Verifier);

    private static Header ReadHeader(SqliteConnection conn)
    {
        byte[] salt = ReadMeta(conn, "salt") ?? throw new InvalidOperationException("No vault exists yet.");
        byte[]? iterBytes = ReadMeta(conn, "iterations");
        if (iterBytes is not { Length: 4 }) throw new InvalidDataException("Vault data is incomplete.");
        int iterations = BitConverter.ToInt32(iterBytes);
        if (iterations < CryptoEngine.MinIterations || iterations > CryptoEngine.MaxIterations)
            throw new InvalidDataException("Vault key settings are invalid.");

        int format = ReadFormat(conn);
        if (format > CurrentFormat)
            throw new InvalidDataException("This vault was made by a newer version of Aegis SDS.");

        bool needsKeyFile = ReadMeta(conn, "keyfile") is [1];
        byte[]? slot = ReadMeta(conn, "slot.password");
        byte[]? verifier = ReadMeta(conn, "verifier");
        if (format >= 2 && slot is null) throw new InvalidDataException("Vault data is incomplete.");
        if (format < 2 && verifier is null) throw new InvalidDataException("Vault data is incomplete.");
        return new Header(format, salt, iterations, needsKeyFile, slot, verifier);
    }

    private static int ReadFormat(SqliteConnection conn) =>
        ReadMeta(conn, "format") is { Length: 4 } f ? BitConverter.ToInt32(f) : 1;

    private static byte[] DeriveKek(string password, byte[] salt, int iterations, byte[]? keyHash)
    {
        byte[] passwordKey = CryptoEngine.DeriveKey(password, salt, iterations);
        if (keyHash is null) return passwordKey;
        try
        {
            return KeyFile.Mix(passwordKey, keyHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordKey);
        }
    }

    private static byte[] UnlockV2(string password, string? keyFilePath, Header header)
    {
        // A vault without a key file ignores any key file given, so the result only depends on what the vault needs.
        byte[]? keyHash = header.NeedsKeyFile ? KeyFile.Hash(keyFilePath!) : null;
        byte[] kek = DeriveKek(password, header.Salt, header.Iterations, keyHash);
        try
        {
            byte[] vaultKey = CryptoEngine.DecryptGcm(header.Slot!, kek, PasswordSlotAad);
            if (vaultKey.Length != CryptoEngine.KeySize)
            {
                CryptographicOperations.ZeroMemory(vaultKey);
                throw new InvalidDataException("Vault key slot is damaged.");
            }
            return vaultKey;
        }
        catch (CryptographicException)
        {
            throw new WrongMasterPasswordException();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            if (keyHash is not null) CryptographicOperations.ZeroMemory(keyHash);
        }
    }

    private static byte[] UnlockV1(string password, Header header)
    {
        byte[] key = CryptoEngine.DeriveKey(password, header.Salt, header.Iterations);
        bool ok;
        try
        {
            byte[] plain = CryptoEngine.DecryptGcm(header.Verifier!, key, VerifierAad);
            ok = CryptographicOperations.FixedTimeEquals(plain, VerifierPlain);
            CryptographicOperations.ZeroMemory(plain);
        }
        catch (CryptographicException)
        {
            ok = false;
        }

        if (!ok)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new WrongMasterPasswordException();
        }
        return key;
    }

    /// <summary>
    /// Format 1 to 2: back up the file, make a random vault key, re-seal every entry with it, and wrap it in a password slot.
    /// All in one transaction, so a failure leaves the old format untouched (and still working).
    /// </summary>
    private void TryUpgrade(string password, Header header)
    {
        byte[] oldKey = _key!;
        byte[] vaultKey = RandomNumberGenerator.GetBytes(CryptoEngine.KeySize);
        byte[]? newKek = null;
        try
        {
            string backup = Path.Combine(Path.GetDirectoryName(_dbPath)!,
                Path.GetFileNameWithoutExtension(_dbPath) + $".v1-backup-{DateTime.Now:yyyyMMdd-HHmmss}.db");
            File.Copy(_dbPath, backup, overwrite: false);

            byte[] salt = CryptoEngine.GenerateSalt();
            newKek = DeriveKek(password, salt, header.Iterations, keyHash: null);
            byte[] slot = CryptoEngine.EncryptGcm(vaultKey, newKek, PasswordSlotAad);

            using (var conn = Open())
            using (var tx = conn.BeginTransaction())
            {
                var rows = new List<(string Id, byte[] Blob)>();
                using (var cmd = conn.CreateCommand())
                {
                    cmd.Transaction = tx;
                    cmd.CommandText = "SELECT Id, Payload FROM CredentialEntry";
                    using var reader = cmd.ExecuteReader();
                    while (reader.Read()) rows.Add((reader.GetString(0), (byte[])reader.GetValue(1)));
                }

                foreach (var (id, blob) in rows)
                {
                    byte[] aad = Encoding.UTF8.GetBytes(id);
                    byte[] plain = CryptoEngine.DecryptGcm(blob, oldKey, aad);
                    try
                    {
                        Exec(conn, tx, "UPDATE CredentialEntry SET Payload = $p WHERE Id = $id",
                            ("$p", CryptoEngine.EncryptGcm(plain, vaultKey, aad)), ("$id", id));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(plain);
                    }
                }

                WriteMeta(conn, tx, "salt", salt);
                WriteMeta(conn, tx, "keyfile", new byte[] { 0 });
                WriteMeta(conn, tx, "slot.password", slot);
                Exec(conn, tx, "DELETE FROM VaultMeta WHERE Key = 'verifier'");
                WriteMeta(conn, tx, "format", BitConverter.GetBytes(CurrentFormat)); // written last, inside the transaction
                tx.Commit();
            }

            CryptographicOperations.ZeroMemory(oldKey);
            _key = vaultKey;
            UpgradeBackupPath = backup;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SqliteException
                                       or CryptographicException or InvalidDataException)
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            UpgradeError = ex; // stay on format 1, which still works with the key already in memory
        }
        finally
        {
            if (newKek is not null) CryptographicOperations.ZeroMemory(newKek);
        }
    }

    private void RequireCurrentFormat()
    {
        if (FormatVersion() < CurrentFormat)
            throw new InvalidOperationException("This vault has to be upgraded before a key file can be added. Lock and unlock it once.");
    }

    // ---------- Entries ----------

    public IReadOnlyList<VaultEntry> List()
    {
        byte[] key = RequireKey();
        var result = new List<VaultEntry>();

        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, Payload, CreatedUtc, UpdatedUtc FROM CredentialEntry";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string idText = reader.GetString(0);
            byte[] blob = (byte[])reader.GetValue(1);
            result.Add(Unseal(idText, blob, key, ParseDate(reader.GetString(2)), ParseDate(reader.GetString(3))));
        }

        result.Sort((a, b) => string.Compare(a.Title, b.Title, StringComparison.OrdinalIgnoreCase));
        return result;
    }

    public VaultEntry Add(string title, string username, string password, string url, string notes)
    {
        byte[] key = RequireKey();
        if (string.IsNullOrWhiteSpace(title))
            throw new ArgumentException("A title is required.", nameof(title));

        DateTime now = DateTime.UtcNow;
        var entry = new VaultEntry(Guid.NewGuid(), title.Trim(), username ?? "", password ?? "", url ?? "", notes ?? "", now, now);

        using var conn = Open();
        Exec(conn, null,
            "INSERT INTO CredentialEntry (Id, Payload, CreatedUtc, UpdatedUtc) VALUES ($id, $p, $c, $u)",
            ("$id", entry.Id.ToString()), ("$p", Seal(entry, key)),
            ("$c", FormatDate(entry.CreatedUtc)), ("$u", FormatDate(entry.UpdatedUtc)));
        return entry;
    }

    /// <summary>Saves changes to an existing entry and returns it with a new UpdatedUtc.</summary>
    public VaultEntry Update(VaultEntry entry)
    {
        byte[] key = RequireKey();
        ArgumentNullException.ThrowIfNull(entry);
        if (string.IsNullOrWhiteSpace(entry.Title))
            throw new ArgumentException("A title is required.", nameof(entry));

        var updated = entry with { Title = entry.Title.Trim(), UpdatedUtc = DateTime.UtcNow };

        using var conn = Open();
        int rows = Exec(conn, null,
            "UPDATE CredentialEntry SET Payload = $p, UpdatedUtc = $u WHERE Id = $id",
            ("$p", Seal(updated, key)), ("$u", FormatDate(updated.UpdatedUtc)), ("$id", updated.Id.ToString()));
        if (rows == 0) throw new KeyNotFoundException("That entry no longer exists.");
        return updated;
    }

    public void Delete(Guid id)
    {
        RequireKey();
        using var conn = Open();
        Exec(conn, null, "DELETE FROM CredentialEntry WHERE Id = $id", ("$id", id.ToString()));
    }

    // ---------- Helpers ----------

    private sealed record Payload(string Title, string Username, string Password, string Url, string Notes);

    private static byte[] Seal(VaultEntry entry, byte[] key)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(
            new Payload(entry.Title, entry.Username, entry.Password, entry.Url, entry.Notes));
        try
        {
            return CryptoEngine.EncryptGcm(json, key, Encoding.UTF8.GetBytes(entry.Id.ToString()));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private static VaultEntry Unseal(string idText, byte[] blob, byte[] key, DateTime created, DateTime updated)
    {
        byte[] json = CryptoEngine.DecryptGcm(blob, key, Encoding.UTF8.GetBytes(idText));
        try
        {
            var p = JsonSerializer.Deserialize<Payload>(json) ?? throw new InvalidDataException("Entry is corrupted.");
            return new VaultEntry(Guid.Parse(idText), p.Title, p.Username, p.Password, p.Url, p.Notes, created, updated);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private byte[] RequireKey() => _key ?? throw new VaultLockedException();

    private SqliteConnection Open()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        // Deleted or replaced data (old key slots, old entry versions) is overwritten with zeros instead of lingering in the file.
        Exec(conn, null, "PRAGMA secure_delete = ON");
        return conn;
    }

    private static void WriteMeta(SqliteConnection conn, SqliteTransaction tx, string key, byte[] value) =>
        Exec(conn, tx, "INSERT INTO VaultMeta (Key, Value) VALUES ($k, $v) ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value",
            ("$k", key), ("$v", value));

    private static byte[]? ReadMeta(SqliteConnection conn, string key)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Value FROM VaultMeta WHERE Key = $k";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar() as byte[];
    }

    private static int Exec(SqliteConnection conn, SqliteTransaction? tx, string sql, params (string Name, object Value)[] parameters)
    {
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
            cmd.Parameters.AddWithValue(name, value);
        return cmd.ExecuteNonQuery();
    }

    private static string FormatDate(DateTime utc) => utc.ToString("O", CultureInfo.InvariantCulture);

    private static DateTime ParseDate(string s) =>
        DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
}
