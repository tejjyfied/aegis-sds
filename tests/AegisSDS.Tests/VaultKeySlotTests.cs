using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AegisSDS.Core.Crypto;
using AegisSDS.Core.Vault;
using Microsoft.Data.Sqlite;
using Xunit;

namespace AegisSDS.Tests;

/// <summary>Key slots (format 2), the upgrade from format 1, and key files.</summary>
public sealed class VaultKeySlotTests : IDisposable
{
    private const string Master = "t9#Rk2!vQm7Lx";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "aegis-tests", "slots-" + Guid.NewGuid().ToString("N"));
    private string DbPath => Path.Combine(_folder, "vault.db");

    public VaultKeySlotTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_folder, recursive: true); } catch { /* temp */ }
    }

    private VaultService NewVault() => new(DbPath, 1_000);

    private string NewKeyFile(string name = "my.key")
    {
        string path = Path.Combine(_folder, name);
        KeyFile.Create(path);
        return path;
    }

    // ---------- Format 2 ----------

    [Fact]
    public void Create_WritesFormat2_WithoutVerifier()
    {
        using var v = NewVault();
        v.Create(Master);
        Assert.Equal(2, v.FormatVersion());
        Assert.False(v.RequiresKeyFile());
        Assert.Null(ReadMeta("verifier"));
        Assert.NotNull(ReadMeta("slot.password"));
    }

    [Fact]
    public void Format2_RoundTrip_AndWrongPassword()
    {
        using (var v = NewVault())
        {
            v.Create(Master);
            v.Add("Shop email", "ali", "s3cret!", "https://mail.example", "");
        }

        using var again = NewVault();
        Assert.Throws<WrongMasterPasswordException>(() => again.Unlock("wrong password"));
        again.Unlock(Master);
        Assert.Equal("s3cret!", Assert.Single(again.List()).Password);
    }

    [Fact]
    public void TamperedSlot_IsTreatedAsWrongPassword()
    {
        using (var v = NewVault()) v.Create(Master);
        byte[] slot = ReadMeta("slot.password")!;
        slot[^1] ^= 0x01;
        WriteMeta("slot.password", slot);

        using var again = NewVault();
        Assert.Throws<WrongMasterPasswordException>(() => again.Unlock(Master));
    }

    [Fact]
    public void NewerFormat_IsRefusedClearly()
    {
        using (var v = NewVault()) v.Create(Master);
        WriteMeta("format", BitConverter.GetBytes(99));
        using var again = NewVault();
        var ex = Assert.Throws<InvalidDataException>(() => again.Unlock(Master));
        Assert.Contains("newer", ex.Message);
    }

    // ---------- Upgrade from format 1 ----------

    [Fact]
    public void Format1Vault_OpensAndIsUpgraded_WithBackup()
    {
        Format1Fixture.Create(DbPath, Master, ("Till PC", "cashier", "pa55word"), ("Supplier", "orders@shop", "hunter22"));

        using (var v = NewVault())
        {
            Assert.Equal(1, v.FormatVersion());
            v.Unlock(Master);

            Assert.Null(v.UpgradeError);
            Assert.NotNull(v.UpgradeBackupPath);
            Assert.True(File.Exists(v.UpgradeBackupPath));
            Assert.Equal(2, v.FormatVersion());

            // Entries still readable straight after the upgrade, and still writable.
            var list = v.List();
            Assert.Equal(new[] { "Supplier", "Till PC" }, list.Select(e => e.Title));
            v.Add("New", "", "x", "", "");
        }

        // The backup is the untouched old file: it still opens as format 1 with the same password.
        string backup = Directory.GetFiles(_folder, "vault.v1-backup-*.db").Single();
        using (var old = new VaultService(backup, 1_000))
        {
            Assert.Equal(1, old.FormatVersion());
        }

        // After a restart it unlocks as format 2.
        using var again = NewVault();
        again.Unlock(Master);
        Assert.Null(again.UpgradeBackupPath);
        Assert.Equal(3, again.List().Count);
        Assert.Null(ReadMeta("verifier"));
    }

    [Fact]
    public void Format1Vault_WrongPassword_NoUpgrade_NoBackup()
    {
        Format1Fixture.Create(DbPath, Master, ("A", "u", "p"));
        using var v = NewVault();
        Assert.Throws<WrongMasterPasswordException>(() => v.Unlock("nope nope nope"));
        Assert.Equal(1, v.FormatVersion());
        Assert.Empty(Directory.GetFiles(_folder, "*backup*"));
    }

    [Fact]
    public void Format1Vault_UpgradeFails_StillUsable()
    {
        Format1Fixture.Create(DbPath, Master, ("A", "u", "p"));
        // A corrupt entry makes re-sealing fail half way: the transaction must roll back.
        Format1Fixture.CorruptFirstEntry(DbPath);
        Format1Fixture.AddEntry(DbPath, Master, ("B", "u2", "p2"));

        using var v = NewVault();
        v.Unlock(Master);
        Assert.NotNull(v.UpgradeError);
        Assert.Equal(1, v.FormatVersion()); // nothing half-written
        Assert.NotNull(ReadMeta("verifier"));
    }

    // ---------- Key file ----------

    [Fact]
    public void KeyFile_Create_RefusesToOverwrite()
    {
        string path = NewKeyFile();
        Assert.Throws<IOException>(() => KeyFile.Create(path));
        Assert.Equal(32, KeyFile.Hash(path).Length);
    }

    [Fact]
    public void KeyFile_EmptyFile_Refused()
    {
        string path = Path.Combine(_folder, "empty.key");
        File.WriteAllBytes(path, Array.Empty<byte>());
        Assert.Throws<InvalidDataException>(() => KeyFile.Hash(path));
    }

    [Fact]
    public void CreateWithKeyFile_NeedsBoth()
    {
        string key = NewKeyFile();
        using (var v = NewVault())
        {
            v.Create(Master, key);
            v.Add("A", "u", "p", "", "");
            Assert.True(v.RequiresKeyFile());
        }

        using var again = NewVault();
        Assert.Throws<KeyFileRequiredException>(() => again.Unlock(Master));
        Assert.Throws<WrongMasterPasswordException>(() => again.Unlock(Master, NewKeyFile("other.key")));
        Assert.Throws<WrongMasterPasswordException>(() => again.Unlock("wrong password", key));
        again.Unlock(Master, key);
        Assert.Single(again.List());
    }

    [Fact]
    public void ChangedKeyFile_NoLongerOpensVault()
    {
        string key = NewKeyFile();
        using (var v = NewVault()) v.Create(Master, key);
        File.AppendAllText(key, " ");
        using var again = NewVault();
        Assert.Throws<WrongMasterPasswordException>(() => again.Unlock(Master, key));
    }

    [Fact]
    public void AnyFileCanBeAKeyFile()
    {
        string photo = Path.Combine(_folder, "photo.jpg");
        File.WriteAllBytes(photo, RandomNumberGenerator.GetBytes(5000));
        using (var v = NewVault()) v.Create(Master, photo);
        using var again = NewVault();
        again.Unlock(Master, photo);
        Assert.True(again.IsUnlocked);
    }

    [Fact]
    public void AddKeyFile_ThenRemove_EntriesKept_PasswordUnchanged()
    {
        string key = NewKeyFile();
        using (var v = NewVault())
        {
            v.Create(Master);
            v.Add("A", "u", "p", "", "");

            Assert.Throws<WrongMasterPasswordException>(() => v.AddKeyFile("wrong password", key));
            Assert.False(v.RequiresKeyFile());

            v.AddKeyFile(Master, key);
            Assert.True(v.RequiresKeyFile());
            Assert.Single(v.List()); // still unlocked and readable
        }

        using (var v = NewVault())
        {
            Assert.Throws<KeyFileRequiredException>(() => v.Unlock(Master));
            v.Unlock(Master, key);

            Assert.Throws<WrongMasterPasswordException>(() => v.RemoveKeyFile(Master, NewKeyFile("wrong.key")));
            v.RemoveKeyFile(Master, key);
            Assert.False(v.RequiresKeyFile());
        }

        using var last = NewVault();
        last.Unlock(Master); // same master password as day one
        Assert.Single(last.List());
    }

    [Fact]
    public void AddKeyFile_NeedsUnlockedVault()
    {
        using (var v = NewVault()) v.Create(Master);
        using var locked = NewVault();
        Assert.Throws<VaultLockedException>(() => locked.AddKeyFile(Master, NewKeyFile()));
    }

    [Fact]
    public void OldSlotIsNotLeftInTheFile()
    {
        string key = NewKeyFile();
        byte[] oldSlot;
        using (var v = NewVault())
        {
            v.Create(Master);
            oldSlot = ReadMeta("slot.password")!;
            v.AddKeyFile(Master, key);
        }
        SqliteConnection.ClearAllPools();
        byte[] file = File.ReadAllBytes(DbPath);
        Assert.False(Contains(file, oldSlot), "the old password-only slot must not remain in the database file");
    }

    // ---------- Helpers ----------

    private byte[]? ReadMeta(string key)
    {
        using var conn = new SqliteConnection($"Data Source={DbPath};Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Value FROM VaultMeta WHERE Key = $k";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar() as byte[];
    }

    private void WriteMeta(string key, byte[] value)
    {
        using var conn = new SqliteConnection($"Data Source={DbPath};Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO VaultMeta (Key, Value) VALUES ($k, $v)";
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", value);
        cmd.ExecuteNonQuery();
    }

    private static bool Contains(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle)) return true;
        return false;
    }
}

/// <summary>
/// Writes a vault exactly the way version 0.1 did (format 1): entries and a verifier sealed directly
/// with the PBKDF2 key, no format row. This is the old-format fixture for the upgrade tests.
/// </summary>
internal static class Format1Fixture
{
    private const int Iterations = 1_000;

    public static void Create(string path, string password, params (string Title, string User, string Pass)[] entries)
    {
        byte[] salt = CryptoEngine.GenerateSalt();
        byte[] key = CryptoEngine.DeriveKey(password, salt, Iterations);
        using var conn = Open(path);
        Exec(conn, "CREATE TABLE VaultMeta (Key TEXT PRIMARY KEY, Value BLOB NOT NULL)");
        Exec(conn, "CREATE TABLE CredentialEntry (Id TEXT PRIMARY KEY, Payload BLOB NOT NULL, CreatedUtc TEXT NOT NULL, UpdatedUtc TEXT NOT NULL)");
        Meta(conn, "salt", salt);
        Meta(conn, "iterations", BitConverter.GetBytes(Iterations));
        Meta(conn, "verifier", CryptoEngine.EncryptGcm("AEGIS-SDS-VAULT-OK"u8.ToArray(), key, "verifier"u8.ToArray()));
        foreach (var e in entries) Insert(conn, key, e);
    }

    public static void AddEntry(string path, string password, (string Title, string User, string Pass) e)
    {
        using var conn = Open(path);
        byte[] salt, iter;
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT Value FROM VaultMeta WHERE Key = 'salt'";
            salt = (byte[])cmd.ExecuteScalar()!;
            cmd.CommandText = "SELECT Value FROM VaultMeta WHERE Key = 'iterations'";
            iter = (byte[])cmd.ExecuteScalar()!;
        }
        Insert(conn, CryptoEngine.DeriveKey(password, salt, BitConverter.ToInt32(iter)), e);
    }

    public static void CorruptFirstEntry(string path)
    {
        using var conn = Open(path);
        Exec(conn, "UPDATE CredentialEntry SET Payload = zeroblob(40) WHERE rowid = (SELECT MIN(rowid) FROM CredentialEntry)");
    }

    private static void Insert(SqliteConnection conn, byte[] key, (string Title, string User, string Pass) e)
    {
        string id = Guid.NewGuid().ToString();
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(new { Title = e.Title, Username = e.User, Password = e.Pass, Url = "", Notes = "" });
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO CredentialEntry VALUES ($id, $p, $c, $u)";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$p", CryptoEngine.EncryptGcm(json, key, Encoding.UTF8.GetBytes(id)));
        cmd.Parameters.AddWithValue("$c", DateTime.UtcNow.ToString("O"));
        cmd.Parameters.AddWithValue("$u", DateTime.UtcNow.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    private static SqliteConnection Open(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var conn = new SqliteConnection($"Data Source={path};Pooling=False");
        conn.Open();
        return conn;
    }

    private static void Exec(SqliteConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private static void Meta(SqliteConnection conn, string key, byte[] value)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO VaultMeta (Key, Value) VALUES ($k, $v)";
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", value);
        cmd.ExecuteNonQuery();
    }
}
