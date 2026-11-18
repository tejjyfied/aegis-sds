using System.Security.Cryptography;
using System.Text;
using AegisSDS.Core.Vault;
using Microsoft.Data.Sqlite;
using Xunit;

namespace AegisSDS.Tests;

public sealed class VaultServiceTests : IDisposable
{
    private const string Master = "t9#Rk2!vQm7Lx";
    private readonly string _path = Path.Combine(Path.GetTempPath(), "aegis-tests", Guid.NewGuid() + ".db");

    // 1,000 iterations keeps the suite fast.
    private VaultService NewVault() => new(_path, 1_000);

    public void Dispose()
    {
        try { File.Delete(_path); } catch { /* temp file, ignore */ }
    }

    [Fact]
    public void Exists_FalseBeforeCreate_TrueAfter()
    {
        using var v = NewVault();
        Assert.False(v.Exists());
        v.Create(Master);
        Assert.True(v.Exists());
        Assert.True(v.IsUnlocked);
    }

    [Theory]
    [InlineData("short")]
    [InlineData("password123")]
    [InlineData("Password123!")]
    [InlineData("qwertyuiop12")]
    [InlineData("aaaaaaaaaaaaaaaa")]
    [InlineData("12345678901234")]
    public void Create_WeakPassword_Rejected(string weak)
    {
        using var v = NewVault();
        Assert.Throws<ArgumentException>(() => v.Create(weak));
        Assert.False(v.Exists());
    }

    [Fact]
    public void Create_LongPassphraseOfWords_Accepted()
    {
        using var v = NewVault();
        v.Create("correct horse battery staple");
        Assert.True(v.IsUnlocked);
    }

    [Fact]
    public void Create_Twice_Throws()
    {
        using var v = NewVault();
        v.Create(Master);
        Assert.Throws<InvalidOperationException>(() => v.Create(Master));
    }

    [Fact]
    public void Unlock_CorrectPassword_Works_FromNewInstance()
    {
        using (var v = NewVault()) v.Create(Master);

        using var again = NewVault();
        Assert.False(again.IsUnlocked);
        again.Unlock(Master);
        Assert.True(again.IsUnlocked);
    }

    [Fact]
    public void Unlock_WrongPassword_Throws_AndStaysLocked()
    {
        using (var v = NewVault()) v.Create(Master);

        using var again = NewVault();
        Assert.Throws<WrongMasterPasswordException>(() => again.Unlock("not-the-password"));
        Assert.False(again.IsUnlocked);
    }

    [Fact]
    public void Add_ThenList_ReturnsSameData()
    {
        using var v = NewVault();
        v.Create(Master);
        var added = v.Add("Maybank", "ali@shop.my", "P@ss-w0rd!", "https://maybank2u.com.my", "POS terminal login");

        var list = v.List();
        var item = Assert.Single(list);
        Assert.Equal(added.Id, item.Id);
        Assert.Equal("Maybank", item.Title);
        Assert.Equal("ali@shop.my", item.Username);
        Assert.Equal("P@ss-w0rd!", item.Password);
        Assert.Equal("https://maybank2u.com.my", item.Url);
        Assert.Equal("POS terminal login", item.Notes);
    }

    [Fact]
    public void Entries_SurviveLockAndUnlock()
    {
        using var v = NewVault();
        v.Create(Master);
        v.Add("Wi-Fi", "admin", "secret-1", "", "");
        v.Lock();
        v.Unlock(Master);
        Assert.Equal("Wi-Fi", Assert.Single(v.List()).Title);
    }

    [Fact]
    public void List_IsSortedByTitle()
    {
        using var v = NewVault();
        v.Create(Master);
        v.Add("zeta", "", "p", "", "");
        v.Add("Alpha", "", "p", "", "");
        v.Add("beta", "", "p", "", "");
        Assert.Equal(new[] { "Alpha", "beta", "zeta" }, v.List().Select(e => e.Title).ToArray());
    }

    [Fact]
    public void Update_ChangesEntry()
    {
        using var v = NewVault();
        v.Create(Master);
        var e = v.Add("Router", "admin", "old", "", "");
        v.Update(e with { Password = "new-password" });

        var item = Assert.Single(v.List());
        Assert.Equal("new-password", item.Password);
        Assert.True(item.UpdatedUtc >= item.CreatedUtc);
    }

    [Fact]
    public void Update_MissingEntry_Throws()
    {
        using var v = NewVault();
        v.Create(Master);
        var ghost = new VaultEntry(Guid.NewGuid(), "x", "", "", "", "", DateTime.UtcNow, DateTime.UtcNow);
        Assert.Throws<KeyNotFoundException>(() => v.Update(ghost));
    }

    [Fact]
    public void Delete_RemovesEntry()
    {
        using var v = NewVault();
        v.Create(Master);
        var e = v.Add("Temp", "", "p", "", "");
        v.Delete(e.Id);
        Assert.Empty(v.List());
    }

    [Fact]
    public void Add_EmptyTitle_Throws()
    {
        using var v = NewVault();
        v.Create(Master);
        Assert.Throws<ArgumentException>(() => v.Add("  ", "u", "p", "", ""));
    }

    [Fact]
    public void WhenLocked_OperationsThrow()
    {
        using var v = NewVault();
        v.Create(Master);
        v.Lock();
        Assert.False(v.IsUnlocked);
        Assert.Throws<VaultLockedException>(() => v.List());
        Assert.Throws<VaultLockedException>(() => v.Add("a", "", "", "", ""));
        Assert.Throws<VaultLockedException>(() => v.Delete(Guid.NewGuid()));
    }

    [Fact]
    public void DatabaseFile_ContainsNoPlaintext()
    {
        using (var v = NewVault())
        {
            v.Create(Master);
            v.Add("Unique-Title-Maybank", "unique.user@shop.my", "Zq9!unique-secret-Pw", "https://unique.example", "unique-note-text");
        }

        string raw = Encoding.Latin1.GetString(File.ReadAllBytes(_path));
        Assert.DoesNotContain("Unique-Title-Maybank", raw);
        Assert.DoesNotContain("unique.user@shop.my", raw);
        Assert.DoesNotContain("Zq9!unique-secret-Pw", raw);
        Assert.DoesNotContain("unique-note-text", raw);
        Assert.DoesNotContain(Master, raw);
    }

    [Fact]
    public void BlobMovedToAnotherRow_IsRejected()
    {
        Guid idA, idB;
        using (var v = NewVault())
        {
            v.Create(Master);
            idA = v.Add("A", "", "pa", "", "").Id;
            idB = v.Add("B", "", "pb", "", "").Id;
        }

        string cs = new SqliteConnectionStringBuilder { DataSource = _path, Pooling = false }.ToString();
        using (var c = new SqliteConnection(cs))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE CredentialEntry SET Payload = (SELECT Payload FROM CredentialEntry WHERE Id = $b) WHERE Id = $a";
            cmd.Parameters.AddWithValue("$a", idA.ToString());
            cmd.Parameters.AddWithValue("$b", idB.ToString());
            cmd.ExecuteNonQuery();
        }

        using var again = NewVault();
        again.Unlock(Master);
        Assert.ThrowsAny<CryptographicException>(() => again.List());
    }
}
