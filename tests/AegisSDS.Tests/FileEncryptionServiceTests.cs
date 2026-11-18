using System.Security.Cryptography;
using System.Text;
using AegisSDS.Core.Files;
using Xunit;

namespace AegisSDS.Tests;

public sealed class FileEncryptionServiceTests : IDisposable
{
    private const string Password = "a-long-enough-password";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-file-tests", Guid.NewGuid().ToString("N"));
    private readonly FileEncryptionService _svc = new(1_000); // low iterations keeps tests fast

    public FileEncryptionServiceTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* temp folder, ignore */ }
    }

    private string MakeFile(string name, byte[] content)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    [Fact]
    public void RoundTrip_RestoresOriginalBytes()
    {
        byte[] data = RandomNumberGenerator.GetBytes(50_000);
        string src = MakeFile("report.xlsx", data);
        string enc = FileEncryptionService.SuggestEncryptedPath(src);
        string dec = Path.Combine(_dir, "restored.xlsx");

        _svc.Encrypt(src, enc, Password);
        _svc.Decrypt(enc, dec, Password);

        Assert.Equal(data, File.ReadAllBytes(dec));
    }

    [Fact]
    public void Encrypt_KeepsOriginal_AndHidesPlaintext()
    {
        byte[] data = Encoding.UTF8.GetBytes("CUSTOMER-LIST-CONFIDENTIAL-CUSTOMER-LIST-CONFIDENTIAL");
        string src = MakeFile("customers.txt", data);
        string enc = FileEncryptionService.SuggestEncryptedPath(src);

        _svc.Encrypt(src, enc, Password);

        Assert.True(File.Exists(src));
        Assert.Equal(data, File.ReadAllBytes(src));
        Assert.DoesNotContain("CONFIDENTIAL", Encoding.Latin1.GetString(File.ReadAllBytes(enc)));
    }

    [Fact]
    public void Decrypt_WrongPassword_Throws_AndLeavesNoOutputOrTempFiles()
    {
        string src = MakeFile("a.txt", Encoding.UTF8.GetBytes("hello"));
        string enc = FileEncryptionService.SuggestEncryptedPath(src);
        _svc.Encrypt(src, enc, Password);

        string dec = Path.Combine(_dir, "a-restored.txt");
        Assert.Throws<InvalidDataException>(() => _svc.Decrypt(enc, dec, "not-the-password-at-all"));

        Assert.False(File.Exists(dec));
        Assert.Equal(2, Directory.GetFiles(_dir).Length); // only the source and the .aegis file
    }

    [Fact]
    public void Decrypt_TamperedFile_Throws()
    {
        string src = MakeFile("b.txt", RandomNumberGenerator.GetBytes(500));
        string enc = FileEncryptionService.SuggestEncryptedPath(src);
        _svc.Encrypt(src, enc, Password);

        byte[] bytes = File.ReadAllBytes(enc);
        bytes[60] ^= 0x01;
        File.WriteAllBytes(enc, bytes);

        Assert.Throws<InvalidDataException>(() => _svc.Decrypt(enc, Path.Combine(_dir, "b-out.txt"), Password));
    }

    [Fact]
    public void Decrypt_PlainFile_RejectedAsNotAContainer()
    {
        string notAegis = MakeFile("plain.aegis", RandomNumberGenerator.GetBytes(300));
        Assert.Throws<InvalidDataException>(() => _svc.Decrypt(notAegis, Path.Combine(_dir, "out.bin"), Password));
    }

    [Fact]
    public void Encrypt_ShortPassword_Rejected()
    {
        string src = MakeFile("c.txt", new byte[] { 1, 2, 3 });
        Assert.Throws<ArgumentException>(() => _svc.Encrypt(src, src + ".aegis", "short"));
        Assert.False(File.Exists(src + ".aegis"));
    }

    [Fact]
    public void Encrypt_DestinationExists_ThrowsUnlessOverwrite()
    {
        string src = MakeFile("d.txt", new byte[] { 1, 2, 3 });
        string enc = FileEncryptionService.SuggestEncryptedPath(src);
        _svc.Encrypt(src, enc, Password);

        Assert.Throws<IOException>(() => _svc.Encrypt(src, enc, Password));
        _svc.Encrypt(src, enc, Password, overwrite: true); // allowed when asked
    }

    [Fact]
    public void Encrypt_DestinationSameAsSource_Rejected()
    {
        string src = MakeFile("e.txt", new byte[] { 1, 2, 3 });
        Assert.Throws<ArgumentException>(() => _svc.Encrypt(src, src, Password));
    }

    [Fact]
    public void Encrypt_MissingSource_Throws()
        => Assert.Throws<FileNotFoundException>(() =>
            _svc.Encrypt(Path.Combine(_dir, "nope.txt"), Path.Combine(_dir, "nope.txt.aegis"), Password));

    [Fact]
    public void EmptyFile_RoundTrips()
    {
        string src = MakeFile("empty.txt", Array.Empty<byte>());
        string enc = FileEncryptionService.SuggestEncryptedPath(src);
        string dec = Path.Combine(_dir, "empty-out.txt");

        _svc.Encrypt(src, enc, Password);
        _svc.Decrypt(enc, dec, Password);

        Assert.Empty(File.ReadAllBytes(dec));
    }

    [Theory]
    [InlineData(@"C:\docs\report.xlsx", @"C:\docs\report.xlsx.aegis")]
    public void SuggestEncryptedPath_AppendsExtension(string source, string expected)
        => Assert.Equal(expected, FileEncryptionService.SuggestEncryptedPath(source));

    [Theory]
    [InlineData(@"C:\docs\report.xlsx.aegis", @"C:\docs\report.xlsx")]
    [InlineData(@"C:\docs\REPORT.XLSX.AEGIS", @"C:\docs\REPORT.XLSX")]
    [InlineData(@"C:\docs\mystery.bin", @"C:\docs\mystery.bin.decrypted")]
    public void SuggestDecryptedPath_RemovesExtension(string encrypted, string expected)
        => Assert.Equal(expected, FileEncryptionService.SuggestDecryptedPath(encrypted));
}
