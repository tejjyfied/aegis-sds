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
///  - The master password is never stored. A key is derived from it with PBKDF2-HMAC-SHA256.
///  - A small "verifier" record is sealed with that key so a wrong password is detected.
///  - Each entry is one encrypted blob. Its row Id is bound in as associated data, so a blob
///    copied into another row fails authentication.
///  - There is deliberately no password recovery.
/// </summary>
public sealed class VaultService : IDisposable
{
    private static readonly byte[] VerifierPlain = "AEGIS-SDS-VAULT-OK"u8.ToArray();
    private static readonly byte[] VerifierAad = "verifier"u8.ToArray();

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

    /// <summary>Key-derivation cost used when a new vault is created. An existing vault keeps the cost stored in it.</summary>
    public int NewVaultIterations { get; set; }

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

    // ---------- Create / unlock / lock ----------

    /// <summary>Creates a new vault protected by <paramref name="masterPassword"/> and leaves it unlocked.</summary>
    public void Create(string masterPassword)
    {
        var strength = PasswordStrength.Evaluate(masterPassword);
        if (!strength.IsAcceptable)
            throw new ArgumentException("That master password is too easy to guess. " + strength.Message, nameof(masterPassword));
        if (Exists())
            throw new InvalidOperationException("A vault already exists.");

        byte[] salt = CryptoEngine.GenerateSalt();
        byte[] key = CryptoEngine.DeriveKey(masterPassword, salt, NewVaultIterations);
        byte[] verifier = CryptoEngine.EncryptGcm(VerifierPlain, key, VerifierAad);

        using (var conn = Open())
        using (var tx = conn.BeginTransaction())
        {
            Exec(conn, tx, "CREATE TABLE IF NOT EXISTS VaultMeta (Key TEXT PRIMARY KEY, Value BLOB NOT NULL)");
            Exec(conn, tx, "CREATE TABLE IF NOT EXISTS CredentialEntry (Id TEXT PRIMARY KEY, Payload BLOB NOT NULL, CreatedUtc TEXT NOT NULL, UpdatedUtc TEXT NOT NULL)");
            Exec(conn, tx, "INSERT INTO VaultMeta (Key, Value) VALUES ($k, $v)", ("$k", "salt"), ("$v", salt));
            Exec(conn, tx, "INSERT INTO VaultMeta (Key, Value) VALUES ($k, $v)", ("$k", "iterations"), ("$v", BitConverter.GetBytes(NewVaultIterations)));
            Exec(conn, tx, "INSERT INTO VaultMeta (Key, Value) VALUES ($k, $v)", ("$k", "verifier"), ("$v", verifier));
            tx.Commit();
        }

        Lock();
        _key = key;
    }

    /// <exception cref="WrongMasterPasswordException">The password is incorrect.</exception>
    public void Unlock(string masterPassword)
    {
        if (!File.Exists(_dbPath)) throw new InvalidOperationException("No vault exists yet.");
        if (string.IsNullOrEmpty(masterPassword)) throw new WrongMasterPasswordException();

        byte[] salt, verifier;
        int iterations;
        using (var conn = Open())
        {
            salt = ReadMeta(conn, "salt") ?? throw new InvalidOperationException("No vault exists yet.");
            verifier = ReadMeta(conn, "verifier") ?? throw new InvalidDataException("Vault data is incomplete.");
            byte[]? iterBytes = ReadMeta(conn, "iterations");
            if (iterBytes is not { Length: 4 }) throw new InvalidDataException("Vault data is incomplete.");
            iterations = BitConverter.ToInt32(iterBytes);
        }
        if (iterations < CryptoEngine.MinIterations || iterations > CryptoEngine.MaxIterations)
            throw new InvalidDataException("Vault key settings are invalid.");

        byte[] key = CryptoEngine.DeriveKey(masterPassword, salt, iterations);
        bool ok = false;
        try
        {
            byte[] plain = CryptoEngine.DecryptGcm(verifier, key, VerifierAad);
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

        Lock();
        _key = key;
    }

    /// <summary>Wipes the key from memory. Entries cannot be read until the next unlock.</summary>
    public void Lock()
    {
        if (_key is not null) CryptographicOperations.ZeroMemory(_key);
        _key = null;
    }

    public void Dispose() => Lock();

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
        return conn;
    }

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
