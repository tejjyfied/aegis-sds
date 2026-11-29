using System.Security.Cryptography;
using AegisSDS.Core.Crypto;
using AegisSDS.Core.Files;
using Xunit;

namespace AegisSDS.Tests;

/// <summary>Container format 2 (hidden names), verify-before-replace, free names, batches and cancel.</summary>
public sealed class FileEncryptionV2Tests : IDisposable
{
    private const string Password = "m4$Tz9!kQp2#Vx";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-tests", "files2-" + Guid.NewGuid().ToString("N"));
    private readonly FileEncryptionService _svc = new(1_000);

    public FileEncryptionV2Tests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* temp */ }
    }

    private string MakeFile(string name, int size = 20_000)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(size));
        return path;
    }

    private string[] FilesInDir() => Directory.GetFiles(_dir).Select(Path.GetFileName).OrderBy(n => n).ToArray()!;

    // ---------- Format ----------

    [Fact]
    public void NewFiles_AreFormat2()
    {
        var r = _svc.EncryptOne(MakeFile("a.txt"), Password, new EncryptOptions());
        Assert.True(r.Succeeded);
        Assert.Equal(2, File.ReadAllBytes(r.Output!)[4]);
    }

    [Fact]
    public void Format1File_StillOpens()
    {
        byte[] data = RandomNumberGenerator.GetBytes(10_000);
        string old = Path.Combine(_dir, "old report.pdf.aegis");
        using (var input = new MemoryStream(data))
        using (var output = File.Create(old))
            CryptoEngine.EncryptFile(input, output, Password, 1_000, null, null, default, formatVersion: 1);
        Assert.Equal(1, File.ReadAllBytes(old)[4]);

        var r = _svc.DecryptOne(old, Password);
        Assert.True(r.Succeeded, r.Message);
        Assert.Equal("old report.pdf", Path.GetFileName(r.Output));
        Assert.Equal(data, File.ReadAllBytes(r.Output!));
    }

    [Fact]
    public void ChangingTheVersionByte_IsDetected()
    {
        var r = _svc.EncryptOne(MakeFile("a.txt"), Password, new EncryptOptions());
        byte[] bytes = File.ReadAllBytes(r.Output!);
        bytes[4] = 1; // pretend to be format 1: the HMAC covers the header, so this must fail
        File.WriteAllBytes(r.Output!, bytes);
        Assert.Equal(FileOpStatus.WrongPasswordOrChanged, _svc.DecryptOne(r.Output!, Password).Status);
    }

    // ---------- Hidden names ----------

    [Fact]
    public void HiddenName_NeutralOutsideName_RestoredOnDecrypt()
    {
        string src = MakeFile("Payroll November.xlsx");
        byte[] data = File.ReadAllBytes(src);
        var enc = _svc.EncryptOne(src, Password, new EncryptOptions { HideName = true });

        Assert.True(enc.Succeeded);
        string encName = Path.GetFileName(enc.Output!);
        Assert.Matches(@"^Encrypted file \d{4}-\d{2}-\d{2} 1\.aegis$", encName);
        Assert.False(ContainsAscii(File.ReadAllBytes(enc.Output!), "Payroll"), "the real name must not be readable in the file");

        File.Delete(src);
        var dec = _svc.DecryptOne(enc.Output!, Password);
        Assert.True(dec.Succeeded);
        Assert.Equal("Payroll November.xlsx", Path.GetFileName(dec.Output));
        Assert.Equal(data, File.ReadAllBytes(dec.Output!));
    }

    [Fact]
    public void NeutralNames_CountUp()
    {
        var a = _svc.EncryptOne(MakeFile("a.txt"), Password, new EncryptOptions { HideName = true });
        var b = _svc.EncryptOne(MakeFile("b.txt"), Password, new EncryptOptions { HideName = true });
        Assert.EndsWith(" 1.aegis", a.Output);
        Assert.EndsWith(" 2.aegis", b.Output);
    }

    [Theory]
    [InlineData(@"..\..\Windows\evil.exe", "evil.exe")]
    [InlineData("../../etc/passwd", "passwd")]
    [InlineData(@"C:\Users\x\report.pdf", "report.pdf")]
    [InlineData("CON.txt", "_CON.txt")]
    [InlineData("a<b>c?.txt", "a_b_c_.txt")]
    [InlineData("..", null)]
    [InlineData("   ", null)]
    [InlineData(null, null)]
    public void SafeFileName_NeverEscapesTheFolder(string? input, string? expected)
        => Assert.Equal(expected, FileEncryptionService.SafeFileName(input));

    // ---------- Never overwrite ----------

    [Fact]
    public void Encrypt_ExistingOutput_GetsFreeName()
    {
        string src = MakeFile("report.pdf");
        File.WriteAllText(src + ".aegis", "someone else's file");
        var r = _svc.EncryptOne(src, Password, new EncryptOptions());
        Assert.Equal("report (2).pdf.aegis", Path.GetFileName(r.Output));
        Assert.Equal("someone else's file", File.ReadAllText(src + ".aegis"));
    }

    [Fact]
    public void Decrypt_ExistingOriginal_GetsFreeName_OriginalUntouched()
    {
        string src = MakeFile("report.pdf");
        byte[] data = File.ReadAllBytes(src);
        var enc = _svc.EncryptOne(src, Password, new EncryptOptions());
        var dec = _svc.DecryptOne(enc.Output!, Password);
        Assert.Equal("report (2).pdf", Path.GetFileName(dec.Output));
        Assert.Equal(data, File.ReadAllBytes(src));
        Assert.Equal(data, File.ReadAllBytes(dec.Output!));
    }

    [Fact]
    public void OutputFolder_IsUsed()
    {
        string outDir = Directory.CreateDirectory(Path.Combine(_dir, "out")).FullName;
        var r = _svc.EncryptOne(MakeFile("a.txt"), Password, new EncryptOptions { OutputFolder = outDir });
        Assert.Equal(outDir, Path.GetDirectoryName(r.Output));
    }

    // ---------- Failures leave nothing ----------

    [Fact]
    public void WrongPassword_NoOutput_NoTempFiles()
    {
        var enc = _svc.EncryptOne(MakeFile("a.txt"), Password, new EncryptOptions());
        string[] before = FilesInDir();
        var r = _svc.DecryptOne(enc.Output!, "wrong password!!");
        Assert.Equal(FileOpStatus.WrongPasswordOrChanged, r.Status);
        Assert.Equal(before, FilesInDir());
    }

    [Fact]
    public void Truncated_IsNotAegisFile()
    {
        var enc = _svc.EncryptOne(MakeFile("a.txt"), Password, new EncryptOptions());
        byte[] bytes = File.ReadAllBytes(enc.Output!);
        File.WriteAllBytes(enc.Output!, bytes[..30]);
        Assert.Equal(FileOpStatus.NotAegisFile, _svc.DecryptOne(enc.Output!, Password).Status);
    }

    [Fact]
    public void WeakPassword_Refused_NothingWritten()
    {
        string src = MakeFile("a.txt");
        var r = _svc.EncryptOne(src, "password", new EncryptOptions());
        Assert.Equal(FileOpStatus.Failed, r.Status);
        Assert.Equal(new[] { "a.txt" }, FilesInDir());
    }

    [Fact]
    public void Cancel_DuringEncrypt_LeavesNothing_OriginalKept()
    {
        string src = MakeFile("big.bin", 3_000_000);
        using var cts = new CancellationTokenSource();
        var progress = new InlineProgress(_ => cts.Cancel());
        var r = _svc.EncryptOne(src, Password, new EncryptOptions(), progress, cts.Token);

        Assert.Equal(FileOpStatus.Cancelled, r.Status);
        Assert.Equal(new[] { "big.bin" }, FilesInDir());
    }

    [Fact]
    public void Cancel_DuringDecrypt_LeavesNothing()
    {
        var enc = _svc.EncryptOne(MakeFile("big.bin", 3_000_000), Password, new EncryptOptions());
        string[] before = FilesInDir();
        using var cts = new CancellationTokenSource();
        var r = _svc.DecryptOne(enc.Output!, Password, null, new InlineProgress(_ => cts.Cancel()), cts.Token);
        Assert.Equal(FileOpStatus.Cancelled, r.Status);
        Assert.Equal(before, FilesInDir());
    }

    [Fact]
    public void Encrypt_IsVerified_ReadBackFromDisk()
    {
        // The encrypted file is decrypted again before it is put in place; if it decrypts, it matches the original.
        string src = MakeFile("a.bin", 100_000);
        var r = _svc.EncryptOne(src, Password, new EncryptOptions());
        Assert.True(r.Succeeded);
        Assert.Contains("checked", r.Message);
        Assert.Equal(File.ReadAllBytes(src), DecryptToBytes(r.Output!));
    }

    // ---------- Batch ----------

    [Fact]
    public void Classify()
    {
        Assert.Equal(BatchKind.Empty, FileBatch.Classify(Array.Empty<string>()));
        Assert.Equal(BatchKind.Encrypt, FileBatch.Classify(new[] { "a.txt", "b.pdf" }));
        Assert.Equal(BatchKind.Decrypt, FileBatch.Classify(new[] { "a.txt.aegis", "B.AEGIS" }));
        Assert.Equal(BatchKind.Mixed, FileBatch.Classify(new[] { "a.txt", "b.aegis" }));
    }

    [Fact]
    public void Batch_ContinuesPastAFailure()
    {
        string a = MakeFile("a.txt"), c = MakeFile("c.txt");
        string missing = Path.Combine(_dir, "b.txt");
        var results = FileBatch.Run(new[] { a, missing, c },
            (f, p, t) => _svc.EncryptOne(f, Password, new EncryptOptions(), p, t));

        Assert.Equal(3, results.Count);
        Assert.True(results[0].Succeeded);
        Assert.Equal(FileOpStatus.Failed, results[1].Status);
        Assert.True(results[2].Succeeded);
    }

    [Fact]
    public void Batch_Decrypt_OneWrongPassword_OthersFine()
    {
        var x = _svc.EncryptOne(MakeFile("x.txt"), Password, new EncryptOptions());
        var y = _svc.EncryptOne(MakeFile("y.txt"), "Zq8#vL2!mR9@pXw", new EncryptOptions());
        Assert.True(y.Succeeded, y.Message);
        File.Delete(Path.Combine(_dir, "x.txt"));
        File.Delete(Path.Combine(_dir, "y.txt"));

        var results = FileBatch.Run(new[] { x.Output!, y.Output! }, (f, p, t) => _svc.DecryptOne(f, Password, null, p, t));
        Assert.True(results[0].Succeeded);
        Assert.Equal(FileOpStatus.WrongPasswordOrChanged, results[1].Status);
    }

    [Fact]
    public void Batch_Cancel_RemainingNotStarted()
    {
        var files = new[] { MakeFile("1.txt"), MakeFile("2.txt"), MakeFile("3.txt") };
        using var cts = new CancellationTokenSource();
        var results = FileBatch.Run(files, (f, p, t) =>
        {
            var r = _svc.EncryptOne(f, Password, new EncryptOptions(), p, t);
            cts.Cancel(); // stop after the first file
            return r;
        }, null, cts.Token);

        Assert.True(results[0].Succeeded);
        Assert.All(results.Skip(1), r => Assert.Equal(FileOpStatus.Cancelled, r.Status));
    }

    [Fact]
    public void Batch_ReportsProgress()
    {
        var seen = new List<BatchProgress>();
        FileBatch.Run(new[] { MakeFile("1.txt"), MakeFile("2.txt") },
            (f, p, t) => _svc.EncryptOne(f, Password, new EncryptOptions(), p, t),
            new InlineProgress<BatchProgress>(seen.Add));
        Assert.Contains(seen, s => s.Index == 2 && s.FileFraction >= 1);
        Assert.Equal(1.0, seen[^1].Overall);
    }

    // ---------- Helpers ----------

    private static byte[] DecryptToBytes(string path)
    {
        using var input = File.OpenRead(path);
        using var output = new MemoryStream();
        CryptoEngine.DecryptFile(input, output, Password);
        return output.ToArray();
    }

    private static bool ContainsAscii(byte[] data, string text)
    {
        byte[] needle = System.Text.Encoding.UTF8.GetBytes(text);
        for (int i = 0; i <= data.Length - needle.Length; i++)
            if (data.AsSpan(i, needle.Length).SequenceEqual(needle)) return true;
        return false;
    }

    private sealed class InlineProgress : IProgress<long>
    {
        private readonly Action<long> _a;
        public InlineProgress(Action<long> a) => _a = a;
        public void Report(long value) => _a(value);
    }

    private sealed class InlineProgress<T> : IProgress<T>
    {
        private readonly Action<T> _a;
        public InlineProgress(Action<T> a) => _a = a;
        public void Report(T value) => _a(value);
    }
}
