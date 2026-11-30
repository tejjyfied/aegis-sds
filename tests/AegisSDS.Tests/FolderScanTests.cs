using AegisSDS.Core.Files;
using Xunit;

namespace AegisSDS.Tests;

public sealed class FolderScanTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "aegis-tests", "folder-" + Guid.NewGuid().ToString("N"));
    private string Shop => Path.Combine(_root, "Invoices");

    public FolderScanTests() => Directory.CreateDirectory(Shop);

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch { }
    }

    private string Make(string relative, string text = "x")
    {
        string path = Path.Combine(Shop, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    private static ShredGuard Guard() => new();

    [Fact]
    public void FindsFilesInSubfolders_WithTheirRelativeFolder()
    {
        Make("a.pdf");
        Make(Path.Combine("2026", "b.pdf"));
        Make(Path.Combine("2026", "Nov", "c.xlsx"));

        var r = FolderScan.Expand(Shop, Guard());

        Assert.Equal(BatchKind.Encrypt, r.Kind);
        Assert.Equal(3, r.Files.Count);
        Assert.Contains(r.Files, f => f.Path.EndsWith("c.xlsx") && f.RelativeFolder == Path.Combine("2026", "Nov"));
        Assert.Contains(r.Files, f => f.Path.EndsWith("a.pdf") && f.RelativeFolder == "");
    }

    [Fact]
    public void FolderWithSomeEncryptedFiles_EncryptsOnlyTheOthers()
    {
        Make("a.pdf");
        Make("b.pdf.aegis");
        var r = FolderScan.Expand(Shop, Guard());
        Assert.Equal(BatchKind.Encrypt, r.Kind);
        Assert.Single(r.Files);
        Assert.Equal(1, r.SkippedAlreadyEncrypted);
        Assert.Contains("1 file already encrypted", FolderScan.SkippedText(r));
    }

    [Fact]
    public void FolderOfOnlyEncryptedFiles_IsDecrypted()
    {
        Make("a.pdf.aegis");
        Make(Path.Combine("sub", "b.pdf.aegis"));
        var r = FolderScan.Expand(Shop, Guard());
        Assert.Equal(BatchKind.Decrypt, r.Kind);
        Assert.Equal(2, r.Files.Count);
    }

    [Fact]
    public void EmptyFolder_IsEmpty()
    {
        var r = FolderScan.Expand(Shop, Guard());
        Assert.True(r.IsEmpty);
        Assert.Equal(BatchKind.Empty, r.Kind);
        Assert.Null(r.Refused);
    }

    [Fact]
    public void HiddenFiles_AreLeftOut()
    {
        Make("a.pdf");
        string hidden = Make("desktop.ini");
        File.SetAttributes(hidden, FileAttributes.Hidden);
        Make(".dotfile");

        var r = FolderScan.Expand(Shop, Guard());
        Assert.Single(r.Files);
        Assert.Equal(2, r.SkippedHiddenOrSystem);
    }

    [Fact]
    public void Links_AreNeverFollowed()
    {
        Make("a.pdf");
        string outside = Path.Combine(_root, "Secret");
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "payroll.xlsx"), "x");
        try { Directory.CreateSymbolicLink(Path.Combine(Shop, "link"), outside); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; } // no rights to make links here

        var r = FolderScan.Expand(Shop, Guard());
        Assert.DoesNotContain(r.Files, f => f.Path.Contains("payroll"));
        Assert.Equal(1, r.SkippedLinks);
    }

    [Fact]
    public void TooManyFiles_IsRefused_WithAPlainReason()
    {
        for (int i = 0; i < 6; i++) Make($"f{i}.txt");
        var r = FolderScan.Expand(Shop, Guard(), maxFiles: 5);
        Assert.True(r.TooMany);
        Assert.Empty(r.Files);
        Assert.Contains("more than 5 files", r.Refused);
    }

    [Fact]
    public void ProtectedFolders_AreRefused()
    {
        var guard = new ShredGuard().Protect(_root, "it holds Aegis SDS's own data");
        var r = FolderScan.Expand(Shop, guard);
        Assert.Empty(r.Files);
        Assert.Contains("Aegis SDS's own data", r.Refused);

        var drive = FolderScan.Expand(Path.GetPathRoot(_root)!, new ShredGuard());
        Assert.Contains("whole drive", drive.Refused);
    }

    [Fact]
    public void OutputFolder_KeepsTheSubfolders()
    {
        string output = Path.Combine("D:", "Encrypted");
        Assert.Equal(Path.Combine(output, "Invoices"), FolderScan.OutputFolderFor(output, Shop, ""));
        Assert.Equal(Path.Combine(output, "Invoices", "2026", "Nov"),
                     FolderScan.OutputFolderFor(output, Shop + Path.DirectorySeparatorChar, Path.Combine("2026", "Nov")));
    }

    [Fact]
    public void WholeFolder_EncryptsAndDecryptsBack()
    {
        Make("a.txt", "alpha");
        Make(Path.Combine("2026", "b.txt"), "bravo");
        var scan = FolderScan.Expand(Shop, Guard());
        var service = new FileEncryptionService(1_000);
        const string pw = "Zq8#vL2!mR9@pXw";

        var enc = FileBatch.Run(scan.Files.Select(f => f.Path).ToList(), (f, p, t) => service.EncryptOne(f, pw, new EncryptOptions(), p, t));
        Assert.All(enc, r => Assert.True(r.Succeeded));
        foreach (var f in scan.Files) File.Delete(f.Path);

        var back = FolderScan.Expand(Shop, Guard());
        Assert.Equal(BatchKind.Decrypt, back.Kind);
        var dec = FileBatch.Run(back.Files.Select(f => f.Path).ToList(), (f, p, t) => service.DecryptOne(f, pw, null, p, t));
        Assert.All(dec, r => Assert.True(r.Succeeded));
        Assert.Equal("bravo", File.ReadAllText(Path.Combine(Shop, "2026", "b.txt")));
    }
}
