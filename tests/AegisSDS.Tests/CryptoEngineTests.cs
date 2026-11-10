using System.Security.Cryptography;
using System.Text;
using AegisSDS.Core.Crypto;
using Xunit;

namespace AegisSDS.Tests;

// Low iteration count keeps the suite fast; DefaultIterations is asserted separately.
public class CryptoEngineTests
{
    private const int FastIterations = 1_000;

    // ---- Key derivation ----

    [Fact]
    public void DefaultIterations_MeetsMinimumOf600000()
        => Assert.True(CryptoEngine.DefaultIterations >= 600_000);

    [Fact]
    public void DeriveKey_SameInputs_SameKey()
    {
        var salt = CryptoEngine.GenerateSalt();
        var a = CryptoEngine.DeriveKey("correct horse", salt, FastIterations);
        var b = CryptoEngine.DeriveKey("correct horse", salt, FastIterations);
        Assert.Equal(a, b);
        Assert.Equal(32, a.Length);
    }

    [Fact]
    public void DeriveKey_DifferentPassword_DifferentKey()
    {
        var salt = CryptoEngine.GenerateSalt();
        Assert.NotEqual(
            CryptoEngine.DeriveKey("password-one", salt, FastIterations),
            CryptoEngine.DeriveKey("password-two", salt, FastIterations));
    }

    [Fact]
    public void DeriveKey_DifferentSalt_DifferentKey()
        => Assert.NotEqual(
            CryptoEngine.DeriveKey("same", CryptoEngine.GenerateSalt(), FastIterations),
            CryptoEngine.DeriveKey("same", CryptoEngine.GenerateSalt(), FastIterations));

    [Fact]
    public void DeriveKey_EmptyPassword_Throws()
        => Assert.Throws<ArgumentException>(() => CryptoEngine.DeriveKey("", CryptoEngine.GenerateSalt(), FastIterations));

    // ---- AES-256-GCM ----

    [Fact]
    public void Gcm_RoundTrip_ReturnsOriginal()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var plain = Encoding.UTF8.GetBytes("shop-wifi: S3cret!");
        var blob = CryptoEngine.EncryptGcm(plain, key);
        Assert.Equal(plain, CryptoEngine.DecryptGcm(blob, key));
    }

    [Fact]
    public void Gcm_SamePlaintextTwice_DifferentCiphertext()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var plain = Encoding.UTF8.GetBytes("same");
        Assert.NotEqual(CryptoEngine.EncryptGcm(plain, key), CryptoEngine.EncryptGcm(plain, key));
    }

    [Fact]
    public void Gcm_WrongKey_Throws()
    {
        var blob = CryptoEngine.EncryptGcm(new byte[] { 1, 2, 3 }, RandomNumberGenerator.GetBytes(32));
        Assert.ThrowsAny<CryptographicException>(() => CryptoEngine.DecryptGcm(blob, RandomNumberGenerator.GetBytes(32)));
    }

    [Fact]
    public void Gcm_TamperedCiphertext_Throws()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var blob = CryptoEngine.EncryptGcm(Encoding.UTF8.GetBytes("hello world"), key);
        blob[^1] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() => CryptoEngine.DecryptGcm(blob, key));
    }

    [Fact]
    public void Gcm_WrongAssociatedData_Throws()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var blob = CryptoEngine.EncryptGcm(new byte[] { 9 }, key, new byte[] { 1 });
        Assert.ThrowsAny<CryptographicException>(() => CryptoEngine.DecryptGcm(blob, key, new byte[] { 2 }));
    }

    [Fact]
    public void Gcm_BadKeyLength_Throws()
        => Assert.Throws<ArgumentException>(() => CryptoEngine.EncryptGcm(new byte[] { 1 }, new byte[16]));

    // ---- File container (AES-256-CBC + HMAC-SHA256) ----

    private static byte[] Encrypt(byte[] data, string pw)
    {
        using var input = new MemoryStream(data);
        using var output = new MemoryStream();
        CryptoEngine.EncryptFile(input, output, pw, FastIterations);
        return output.ToArray();
    }

    private static byte[] Decrypt(byte[] container, string pw)
    {
        using var input = new MemoryStream(container);
        using var output = new MemoryStream();
        CryptoEngine.DecryptFile(input, output, pw);
        return output.ToArray();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(100_000)]
    public void File_RoundTrip_VariousSizes(int size)
    {
        var data = RandomNumberGenerator.GetBytes(size);
        Assert.Equal(data, Decrypt(Encrypt(data, "pw-123"), "pw-123"));
    }

    [Fact]
    public void File_WrongPassword_ThrowsInvalidData()
    {
        var container = Encrypt(Encoding.UTF8.GetBytes("secret"), "right");
        Assert.Throws<InvalidDataException>(() => Decrypt(container, "wrong"));
    }

    [Theory]
    [InlineData(0)]    // magic
    [InlineData(20)]   // salt
    [InlineData(45)]   // ciphertext
    public void File_TamperedByte_Detected(int index)
    {
        var container = Encrypt(RandomNumberGenerator.GetBytes(200), "pw");
        container[index] ^= 0x01;
        Assert.Throws<InvalidDataException>(() => Decrypt(container, "pw"));
    }

    [Fact]
    public void File_TamperedMac_Detected()
    {
        var container = Encrypt(RandomNumberGenerator.GetBytes(200), "pw");
        container[^1] ^= 0x01;
        Assert.Throws<InvalidDataException>(() => Decrypt(container, "pw"));
    }

    [Fact]
    public void File_Truncated_Detected()
    {
        var container = Encrypt(RandomNumberGenerator.GetBytes(200), "pw");
        var cut = container[..(container.Length - 20)];
        Assert.Throws<InvalidDataException>(() => Decrypt(cut, "pw"));
    }

    [Fact]
    public void File_NotAContainer_Rejected()
        => Assert.Throws<InvalidDataException>(() => Decrypt(RandomNumberGenerator.GetBytes(300), "pw"));

    [Fact]
    public void File_NoPlaintextInContainer()
    {
        var marker = Encoding.UTF8.GetBytes("TOP-SECRET-MARKER-TOP-SECRET-MARKER");
        var container = Encrypt(marker, "pw");
        Assert.DoesNotContain("TOP-SECRET", Encoding.Latin1.GetString(container));
    }

    [Fact]
    public void File_SamePlaintextTwice_DifferentContainers()
    {
        var data = Encoding.UTF8.GetBytes("same content");
        Assert.NotEqual(Encrypt(data, "pw"), Encrypt(data, "pw"));
    }
}
