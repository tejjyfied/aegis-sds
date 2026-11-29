using System.Security.Cryptography;

namespace AegisSDS.Core.Files;

/// <summary>
/// Places that must never be shredded, because that would break Windows, programs, the user's account or Aegis itself.
/// The vault is only ever erased through "Erase vault", never through the shredder.
/// </summary>
public sealed class ShredGuard
{
    private readonly List<(string Path, string Reason)> _trees = new();   // the folder and everything inside it
    private readonly List<(string Path, string Reason)> _whole = new();   // the folder itself or any folder above it

    public ShredGuard Protect(string? folder, string reason)
    {
        if (!string.IsNullOrWhiteSpace(folder)) _trees.Add((Normalise(folder), reason));
        return this;
    }

    public ShredGuard ProtectWhole(string? folder, string reason)
    {
        if (!string.IsNullOrWhiteSpace(folder)) _whole.Add((Normalise(folder), reason));
        return this;
    }

    /// <summary>The usual protected places on this PC.</summary>
    public static ShredGuard ForThisPC(string aegisDataFolder)
    {
        var guard = new ShredGuard()
            .Protect(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "it is the Windows folder")
            .Protect(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "it is where programs are installed")
            .Protect(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "it is where programs are installed")
            .Protect(aegisDataFolder, "it holds Aegis SDS's own data (use \"Erase vault\" for the vault)")
            .ProtectWhole(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "it is your whole user folder");
        return guard;
    }

    /// <summary>A plain reason why this path is refused, or null if it may be shredded.</summary>
    public string? Refusal(string path)
    {
        string full = Normalise(path);
        string? root = Path.GetPathRoot(full);
        if (root is not null && string.Equals(Normalise(root), full, StringComparison.OrdinalIgnoreCase))
            return "it is a whole drive";

        foreach (var (tree, reason) in _trees)
            if (IsSameOrInside(full, tree) || IsSameOrInside(tree, full)) return reason;

        foreach (var (whole, reason) in _whole)
            if (IsSameOrInside(whole, full)) return reason;

        return null;
    }

    private static string Normalise(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    /// <summary>True when <paramref name="path"/> is <paramref name="folder"/> or somewhere inside it.</summary>
    private static bool IsSameOrInside(string path, string folder)
    {
        if (string.Equals(path, folder, StringComparison.OrdinalIgnoreCase)) return true;
        string prefix = folder.EndsWith(Path.DirectorySeparatorChar) ? folder : folder + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }
}

public sealed record ShredItem(string Path, long Size);

/// <summary>What would be shredded, worked out before asking for confirmation.</summary>
public sealed class ShredPlan
{
    public List<ShredItem> Files { get; } = new();

    /// <summary>Folders the user chose (and their subfolders), removed after their files if they end up empty.</summary>
    public List<string> Folders { get; } = new();

    /// <summary>Things that will not be touched, with a plain reason.</summary>
    public List<(string Path, string Reason)> Refused { get; } = new();

    /// <summary>Links (symbolic links, junctions) found inside chosen folders. They are left alone, never followed.</summary>
    public List<string> SkippedLinks { get; } = new();

    public long TotalBytes => Files.Sum(f => f.Size);
    public bool IsEmpty => Files.Count == 0 && Folders.Count == 0;

    /// <summary>Several files or any folder: the stronger confirmation (type SHRED) is needed.</summary>
    public bool NeedsTypedConfirmation => Files.Count > 1 || Folders.Count > 0;

    public IReadOnlyList<string> FirstNames(int count = 10) =>
        Files.Select(f => System.IO.Path.GetFileName(f.Path)).Take(count).ToList();
}

public enum ShredStatus
{
    Shredded,
    InUse,
    Denied,
    Failed,
    /// <summary>Stopped part way through this file: it was partly overwritten (so it is damaged) but not deleted.</summary>
    Cancelled,
    NotStarted,
    FolderRemoved,
    FolderNotEmpty,
}

public sealed record ShredResult(string Path, ShredStatus Status, string Message)
{
    public bool IsFolder => Status is ShredStatus.FolderRemoved or ShredStatus.FolderNotEmpty;
}

public sealed record ShredProgress(int FileIndex, int FileCount, string FileName, long BytesDone, long BytesTotal)
{
    public double Overall => BytesTotal == 0 ? (FileCount == 0 ? 1 : (double)FileIndex / FileCount) : Math.Clamp((double)BytesDone / BytesTotal, 0, 1);
}

/// <summary>
/// Secure File Shredding. For each file: overwrite every byte with cryptographically random data (1, 3 or 7 passes),
/// flush to disk, cut the file to zero length, rename it to a random name (so the old name is not left in the folder
/// listing), then delete it. Folders are emptied, then removed.
///
/// Rules: only paths the user chose; never follow links; protected places are refused; files in use are reported
/// (the caller can offer to retry); read-only files are handled.
///
/// Honest limit: this is best-effort. SSDs and USB sticks move data around internally (wear levelling) and may keep
/// old copies; cloud-synced folders keep versions online; Windows shadow copies and backups can hold copies.
/// Encrypting sensitive files first is what really protects them; shredding is a clean-up, not a guarantee.
/// </summary>
public sealed class FileShredder
{
    public static readonly int[] AllowedPasses = { 1, 3, 7 };
    private const int ChunkSize = 1024 * 1024;

    private readonly ShredGuard _guard;

    public FileShredder(ShredGuard guard) => _guard = guard;

    /// <summary>Test seam: called with the file's (renamed) path after it was overwritten and cut, just before delete.</summary>
    public Action<string>? BeforeDelete { get; set; }

    /// <summary>
    /// Test seam: called after each pass with the open file (readable and seekable) and the pass number,
    /// so a test can check what was really written. The position is restored afterwards.
    /// </summary>
    public Action<Stream, int>? AfterPass { get; set; }

    // ---------- Plan ----------

    public ShredPlan Plan(IEnumerable<string> chosen)
    {
        var plan = new ShredPlan();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string raw in chosen)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw));
            if (!seen.Add(path)) continue;

            if (_guard.Refusal(path) is string reason)
            {
                plan.Refused.Add((path, $"Not shredded: {reason}."));
                continue;
            }

            FileSystemInfo? info = File.Exists(path) ? new FileInfo(path) : Directory.Exists(path) ? new DirectoryInfo(path) : null;
            if (info is null)
            {
                plan.Refused.Add((path, "Not found."));
                continue;
            }
            if (IsLink(info))
            {
                plan.Refused.Add((path, "Not shredded: it is a link to somewhere else. Aegis never follows links; delete it normally."));
                continue;
            }

            if (info is FileInfo file) plan.Files.Add(new ShredItem(file.FullName, file.Length));
            else AddFolder((DirectoryInfo)info, plan, seen);
        }
        return plan;
    }

    private static void AddFolder(DirectoryInfo folder, ShredPlan plan, HashSet<string> seen)
    {
        plan.Folders.Add(folder.FullName);
        IEnumerable<FileSystemInfo> entries;
        try
        {
            entries = folder.EnumerateFileSystemInfos("*", new EnumerationOptions
            {
                RecurseSubdirectories = false,
                AttributesToSkip = 0,
                IgnoreInaccessible = true,
            }).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            plan.Refused.Add((folder.FullName, "Some of this folder could not be read."));
            return;
        }

        foreach (var entry in entries)
        {
            if (!seen.Add(entry.FullName)) continue;
            if (IsLink(entry))
            {
                plan.SkippedLinks.Add(entry.FullName); // never followed, and not deleted
                continue;
            }
            if (entry is FileInfo f) plan.Files.Add(new ShredItem(f.FullName, f.Length));
            else if (entry is DirectoryInfo d) AddFolder(d, plan, seen);
        }
    }

    private static bool IsLink(FileSystemInfo info) =>
        info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget is not null;

    // ---------- Shred ----------

    public IReadOnlyList<ShredResult> Execute(ShredPlan plan, int passes, IProgress<ShredProgress>? progress = null,
        CancellationToken cancel = default)
    {
        if (!AllowedPasses.Contains(passes)) throw new ArgumentOutOfRangeException(nameof(passes), "Passes must be 1, 3 or 7.");

        var results = new List<ShredResult>();
        long total = plan.TotalBytes * passes;
        long done = 0;
        bool stopped = false;

        for (int i = 0; i < plan.Files.Count; i++)
        {
            var item = plan.Files[i];
            string name = Path.GetFileName(item.Path);
            if (stopped || cancel.IsCancellationRequested)
            {
                stopped = true;
                results.Add(new ShredResult(item.Path, ShredStatus.NotStarted, "Not started (stopped)."));
                continue;
            }

            long before = done;
            var result = ShredFile(item.Path, passes, bytes =>
            {
                progress?.Report(new ShredProgress(i + 1, plan.Files.Count, name, before + bytes, total));
            }, cancel);
            done = before + item.Size * passes;
            results.Add(result);
            if (result.Status == ShredStatus.Cancelled) stopped = true;
        }

        // Remove the chosen folders, deepest first, but only if they are now empty (a file in use keeps its folder).
        foreach (string folder in plan.Folders.OrderByDescending(f => f.Length))
        {
            if (!Directory.Exists(folder)) continue;
            try
            {
                if (Directory.EnumerateFileSystemEntries(folder).Any())
                {
                    results.Add(new ShredResult(folder, ShredStatus.FolderNotEmpty, "Folder kept: something in it was not shredded."));
                    continue;
                }
                var info = new DirectoryInfo(folder);
                if (info.Attributes.HasFlag(FileAttributes.ReadOnly)) info.Attributes &= ~FileAttributes.ReadOnly;
                info.Delete(recursive: false);
                results.Add(new ShredResult(folder, ShredStatus.FolderRemoved, "Empty folder removed."));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                results.Add(new ShredResult(folder, ShredStatus.FolderNotEmpty, "Folder could not be removed."));
            }
        }

        return results;
    }

    private ShredResult ShredFile(string path, int passes, Action<long> onBytes, CancellationToken cancel)
    {
        string current = path;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return new ShredResult(path, ShredStatus.Failed, "The file is no longer there.");
            if (IsLink(info)) return new ShredResult(path, ShredStatus.Denied, "Not shredded: it became a link.");
            if (info.IsReadOnly) info.IsReadOnly = false;

            long length = info.Length;
            byte[] buffer = new byte[(int)Math.Min(ChunkSize, Math.Max(length, 1))];
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 4096))
            {
                for (int pass = 1; pass <= passes; pass++)
                {
                    stream.Position = 0;
                    long written = 0;
                    while (written < length)
                    {
                        if (cancel.IsCancellationRequested)
                            return new ShredResult(path, ShredStatus.Cancelled,
                                "Stopped part way: this file was partly overwritten, so it is damaged, but it was not deleted.");
                        int n = (int)Math.Min(buffer.Length, length - written);
                        RandomNumberGenerator.Fill(buffer.AsSpan(0, n));
                        stream.Write(buffer, 0, n);
                        written += n;
                        onBytes((pass - 1) * length + written);
                    }
                    stream.Flush(flushToDisk: true);
                    if (AfterPass is not null)
                    {
                        long position = stream.Position;
                        AfterPass(stream, pass);
                        stream.Position = position;
                    }
                }
                stream.SetLength(0);
                stream.Flush(flushToDisk: true);
            }

            // Rename to a random name so the original name does not stay in the folder's records.
            string renamed = Path.Combine(Path.GetDirectoryName(path)!, Path.GetRandomFileName());
            File.Move(path, renamed);
            current = renamed;

            BeforeDelete?.Invoke(renamed);
            File.Delete(renamed);
            return new ShredResult(path, ShredStatus.Shredded, "Shredded.");
        }
        catch (UnauthorizedAccessException)
        {
            return new ShredResult(path, ShredStatus.Denied, "Windows did not allow this file to be changed.");
        }
        catch (IOException ex) when (IsInUse(ex))
        {
            return new ShredResult(path, ShredStatus.InUse, "The file is open in another program. Close it and try again.");
        }
        catch (IOException ex)
        {
            string note = current != path ? $" (it was overwritten and left as \"{Path.GetFileName(current)}\")" : "";
            return new ShredResult(path, ShredStatus.Failed, "Could not shred this file: " + ex.Message + note);
        }
    }

    private static bool IsInUse(IOException ex) =>
        ex.HResult is unchecked((int)0x80070020) or unchecked((int)0x80070021); // sharing / lock violation
}
