using System.Security.Cryptography;
using AegisSDS.Core.Files;
using Xunit;

namespace AegisSDS.Tests;

public sealed class FileShredderTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-tests", "shred-" + Guid.NewGuid().ToString("N"));
    private readonly string _protectedApp;
    private readonly string _profile;

    public FileShredderTests()
    {
        Directory.CreateDirectory(_dir);
        _protectedApp = Directory.CreateDirectory(Path.Combine(_dir, "AegisData")).FullName;
        _profile = Directory.CreateDirectory(Path.Combine(_dir, "Users", "Ali")).FullName;
    }

    public void Dispose()
    {
        try
        {
            foreach (var f in Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
            Directory.Delete(_dir, recursive: true);
        }
        catch { /* temp */ }
    }

    private FileShredder New() => new(new ShredGuard()
        .Protect(_protectedApp, "it holds Aegis SDS's own data")
        .ProtectWhole(_profile, "it is your whole user folder"));

    private string MakeFile(string relative, int size = 50_000)
    {
        string path = Path.Combine(_dir, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(size));
        return path;
    }

    // ---------- Plan and refusals ----------

    [Fact]
    public void Plan_File_NeedsOnlyTick_FolderNeedsTypedConfirmation()
    {
        var one = New().Plan(new[] { MakeFile("a.txt") });
        Assert.Single(one.Files);
        Assert.False(one.NeedsTypedConfirmation);

        var many = New().Plan(new[] { MakeFile("b.txt"), MakeFile("c.txt") });
        Assert.True(many.NeedsTypedConfirmation);

        MakeFile(Path.Combine("folder", "d.txt"));
        var folder = New().Plan(new[] { Path.Combine(_dir, "folder") });
        Assert.True(folder.NeedsTypedConfirmation);
    }

    [Fact]
    public void Plan_CountsFilesSizeAndFirstNames()
    {
        for (int i = 0; i < 12; i++) MakeFile(Path.Combine("docs", $"f{i:00}.txt"), 1000);
        MakeFile(Path.Combine("docs", "sub", "deep.txt"), 500);
        var plan = New().Plan(new[] { Path.Combine(_dir, "docs") });
        Assert.Equal(13, plan.Files.Count);
        Assert.Equal(12_500, plan.TotalBytes);
        Assert.Equal(2, plan.Folders.Count);
        Assert.Equal(10, plan.FirstNames().Count);
    }

    [Fact]
    public void Refuses_ProtectedFolder_AndInsideIt_AndAboveIt()
    {
        string inside = Path.Combine(_protectedApp, "vault.db");
        File.WriteAllText(inside, "x");
        var plan = New().Plan(new[] { _protectedApp, inside, _dir });
        Assert.Empty(plan.Files);
        Assert.Equal(3, plan.Refused.Count);
        Assert.True(File.Exists(inside));
    }

    [Fact]
    public void Refuses_WholeProfile_AndFolderAboveIt_ButAllowsInside()
    {
        string doc = Path.Combine(_profile, "Documents", "note.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(doc)!);
        File.WriteAllText(doc, "x");
        var guard = new ShredGuard().ProtectWhole(_profile, "it is your whole user folder");

        Assert.NotNull(guard.Refusal(_profile));
        Assert.NotNull(guard.Refusal(Path.GetDirectoryName(_profile)!)); // e.g. C:\Users
        Assert.Null(guard.Refusal(doc));
    }

    [Fact]
    public void Refuses_DriveRoot()
        => Assert.Equal("it is a whole drive", new ShredGuard().Refusal(Path.GetPathRoot(_dir)!));

    [Fact]
    public void ThisPcGuard_RefusesAegisDataFolder()
    {
        var guard = ShredGuard.ForThisPC(_protectedApp);
        Assert.NotNull(guard.Refusal(Path.Combine(_protectedApp, "vault.db")));
    }

    [Fact]
    public void Plan_MissingPath_Refused()
    {
        var plan = New().Plan(new[] { Path.Combine(_dir, "nope.txt") });
        Assert.Empty(plan.Files);
        Assert.Single(plan.Refused);
    }

    [Fact]
    public void Symlink_IsNeverFollowed()
    {
        string target = MakeFile(Path.Combine("elsewhere", "precious.txt"));
        string folder = Directory.CreateDirectory(Path.Combine(_dir, "toShred")).FullName;
        MakeFile(Path.Combine("toShred", "junk.txt"));
        string link = Path.Combine(folder, "link-to-precious.txt");
        try { File.CreateSymbolicLink(link, target); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; } // no permission to make links here

        var shredder = New();
        var plan = shredder.Plan(new[] { folder });
        Assert.Contains(link, plan.SkippedLinks);
        Assert.DoesNotContain(plan.Files, f => f.Path == link || f.Path == target);

        shredder.Execute(plan, 1);
        Assert.True(File.Exists(target), "the file the link points to must be untouched");

        // Choosing the link itself is refused.
        Assert.Single(New().Plan(new[] { link }).Refused);
    }

    // ---------- Shredding ----------

    [Fact]
    public void Shred_OverwritesBeforeDelete()
    {
        string path = MakeFile("secret.txt");
        byte[] original = File.ReadAllBytes(path);
        byte[]? afterPass = null;
        long sizeBeforeDelete = -1;
        string? renamedTo = null;

        var shredder = New();
        shredder.AfterPass = (stream, pass) =>
        {
            stream.Position = 0;
            afterPass = new byte[stream.Length];
            stream.ReadExactly(afterPass);
        };
        shredder.BeforeDelete = p => { renamedTo = p; sizeBeforeDelete = new FileInfo(p).Length; };
        var results = shredder.Execute(shredder.Plan(new[] { path }), 1);

        Assert.Equal(ShredStatus.Shredded, results.Single().Status);
        Assert.NotNull(afterPass);
        Assert.Equal(original.Length, afterPass!.Length);
        Assert.NotEqual(original, afterPass);       // every byte was replaced
        Assert.Equal(0, sizeBeforeDelete);           // cut to zero length
        Assert.NotEqual("secret.txt", Path.GetFileName(renamedTo)); // renamed before delete
        Assert.False(File.Exists(path));
        Assert.Empty(Directory.GetFiles(_dir));      // nothing left behind
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(7)]
    public void Shred_RunsTheChosenNumberOfPasses(int passes)
    {
        int count = 0;
        var shredder = New();
        shredder.AfterPass = (_, _) => count++;
        shredder.Execute(shredder.Plan(new[] { MakeFile("a.txt", 1000) }), passes);
        Assert.Equal(passes, count);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(35)]
    public void Shred_OtherPassCounts_Refused(int passes)
    {
        var shredder = New();
        Assert.Throws<ArgumentOutOfRangeException>(() => shredder.Execute(shredder.Plan(new[] { MakeFile("a.txt") }), passes));
    }

    [Fact]
    public void Shred_ReadOnlyFile()
    {
        string path = MakeFile("readonly.txt");
        File.SetAttributes(path, FileAttributes.ReadOnly);
        var shredder = New();
        Assert.Equal(ShredStatus.Shredded, shredder.Execute(shredder.Plan(new[] { path }), 1).Single().Status);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void Shred_LockedFile_ReportedInUse_LeftAlone()
    {
        if (!OperatingSystem.IsWindows()) return; // file locking that blocks other writers is a Windows behaviour
        string path = MakeFile("open.xlsx");
        var shredder = New();
        var plan = shredder.Plan(new[] { path });
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.Equal(ShredStatus.InUse, shredder.Execute(plan, 1).Single().Status);
        }
        Assert.True(File.Exists(path));
    }

    [Fact]
    public void Shred_EmptyFile()
    {
        string path = MakeFile("empty.txt", 0);
        var shredder = New();
        Assert.Equal(ShredStatus.Shredded, shredder.Execute(shredder.Plan(new[] { path }), 3).Single().Status);
    }

    [Fact]
    public void Shred_Folder_RecursesThenRemovesEmptyFolders()
    {
        MakeFile(Path.Combine("old", "a.txt"));
        MakeFile(Path.Combine("old", "sub", "b.txt"));
        string folder = Path.Combine(_dir, "old");
        var shredder = New();
        var results = shredder.Execute(shredder.Plan(new[] { folder }), 1);

        Assert.Equal(2, results.Count(r => r.Status == ShredStatus.Shredded));
        Assert.Equal(2, results.Count(r => r.Status == ShredStatus.FolderRemoved));
        Assert.False(Directory.Exists(folder));
    }

    [Fact]
    public void Cancel_MidWay_StopsAndReportsHonestly()
    {
        var files = Enumerable.Range(0, 3).Select(i => MakeFile($"f{i}.bin", 3_000_000)).ToArray();
        using var cts = new CancellationTokenSource();
        var shredder = New();
        var plan = shredder.Plan(files);
        var progress = new InlineProgress(p => { if (p.BytesDone > 1_000_000) cts.Cancel(); });
        var results = shredder.Execute(plan, 1, progress, cts.Token);

        Assert.Equal(ShredStatus.Cancelled, results[0].Status);
        Assert.Contains("partly overwritten", results[0].Message);
        Assert.True(File.Exists(files[0]), "a file stopped part way is not deleted");
        Assert.All(results.Skip(1), r => Assert.Equal(ShredStatus.NotStarted, r.Status));
        Assert.True(File.Exists(files[1]) && File.Exists(files[2]));
    }

    [Fact]
    public void Progress_ReachesTheEnd()
    {
        var seen = new List<ShredProgress>();
        var shredder = New();
        shredder.Execute(shredder.Plan(new[] { MakeFile("a.bin", 2_500_000), MakeFile("b.bin", 100) }), 3, new InlineProgress(seen.Add));
        Assert.Equal(1.0, seen[^1].Overall, 3);
    }

    [Theory]
    [InlineData(@"D:\Google Drive\a.txt", true)]
    [InlineData(@"G:\My Drive\a.txt", true)]
    [InlineData(@"C:\Users\Ali\Dropbox\a.txt", true)]
    [InlineData(@"C:\Users\Ali\Documents\a.txt", false)]
    public void CloudFolders_Recognised(string path, bool expected)
        => Assert.Equal(expected, StorageInfo.IsCloudSynced(path));

    [Fact]
    public void EveryStorageKind_HasAnHonestNote()
    {
        foreach (var kind in Enum.GetValues<StorageKind>())
            Assert.False(string.IsNullOrWhiteSpace(StorageInfo.ShredNote(kind)));
        Assert.Contains("encrypt", StorageInfo.WhyBestEffort, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class InlineProgress : IProgress<ShredProgress>
    {
        private readonly Action<ShredProgress> _a;
        public InlineProgress(Action<ShredProgress> a) => _a = a;
        public void Report(ShredProgress value) => _a(value);
    }
}
