namespace AegisSDS.Core.Files;

/// <summary>One file found in a folder, with the subfolder it sits in (relative to the chosen folder, "" for the top).</summary>
public sealed record FolderFile(string Path, string RelativeFolder);

/// <summary>What was found in a chosen folder, and what was left out and why.</summary>
public sealed record FolderScanResult(
    string Folder,
    IReadOnlyList<FolderFile> Files,
    BatchKind Kind,
    int SkippedAlreadyEncrypted,
    int SkippedHiddenOrSystem,
    int SkippedLinks,
    int Unreadable,
    bool TooMany,
    string? Refused)
{
    public bool IsEmpty => Files.Count == 0;
}

/// <summary>
/// Turns a chosen folder into the list of files to encrypt or decrypt, including subfolders.
///
/// - If the folder has any normal files, only those are taken (to encrypt); .aegis files already in it are left alone.
///   If it has only .aegis files, they are taken (to decrypt). So a folder is never "mixed".
/// - Hidden and system files (desktop.ini, Thumbs.db) are skipped.
/// - Links and junctions are never followed, so a link can't pull in files from somewhere else.
/// - The same protected places as shredding are refused (Windows, Program Files, Aegis's own data, a whole drive,
///   the whole user folder).
/// - At most <see cref="MaxFiles"/> files, so a wrong choice (a whole Documents folder) is noticed before hours of work.
/// </summary>
public static class FolderScan
{
    public const int MaxFiles = 2000;

    public static FolderScanResult Expand(string folder, ShredGuard guard, int maxFiles = MaxFiles)
    {
        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        string? refused = guard.Refusal(root);
        if (refused is not null)
            return new(root, Array.Empty<FolderFile>(), BatchKind.Empty, 0, 0, 0, 0, false, $"This folder can't be used because {refused}.");

        var plain = new List<FolderFile>();
        var aegis = new List<FolderFile>();
        int hidden = 0, links = 0, unreadable = 0;
        bool tooMany = false;

        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0 && !tooMany)
        {
            string dir = pending.Pop();
            string relative = Path.GetRelativePath(root, dir);
            if (relative == ".") relative = "";

            IEnumerable<string> entries;
            try { entries = Directory.EnumerateFileSystemEntries(dir).Order(StringComparer.OrdinalIgnoreCase).ToList(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unreadable++; continue; }

            var subfolders = new List<string>();
            foreach (string entry in entries)
            {
                FileAttributes attributes;
                try { attributes = File.GetAttributes(entry); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unreadable++; continue; }

                if ((attributes & FileAttributes.ReparsePoint) != 0) { links++; continue; }
                if ((attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0 || IsHiddenByName(Path.GetFileName(entry)))
                {
                    hidden++;
                    continue;
                }

                if ((attributes & FileAttributes.Directory) != 0) { subfolders.Add(entry); continue; }

                var file = new FolderFile(entry, relative);
                if (FileEncryptionService.IsAegisFile(entry)) aegis.Add(file); else plain.Add(file);
                if (plain.Count + aegis.Count > maxFiles) { tooMany = true; break; }
            }
            for (int i = subfolders.Count - 1; i >= 0; i--) pending.Push(subfolders[i]);
        }

        if (tooMany)
            return new(root, Array.Empty<FolderFile>(), BatchKind.Empty, 0, hidden, links, unreadable, true,
                $"This folder has more than {maxFiles:N0} files. Choose a smaller folder, so nothing important is encrypted by mistake.");

        return plain.Count > 0
            ? new(root, plain, BatchKind.Encrypt, aegis.Count, hidden, links, unreadable, false, null)
            : new(root, aegis, aegis.Count > 0 ? BatchKind.Decrypt : BatchKind.Empty, 0, hidden, links, unreadable, false, null);
    }

    /// <summary>
    /// Where a file's result goes when an output folder is set: the same subfolders under a folder named after the one
    /// chosen, so "Invoices\2026\a.pdf" becomes "Output\Invoices\2026\a.pdf.aegis" and nothing is flattened together.
    /// </summary>
    public static string OutputFolderFor(string outputRoot, string chosenFolder, string relativeFolder)
    {
        string name = Path.GetFileName(Path.TrimEndingDirectorySeparator(chosenFolder));
        return relativeFolder.Length == 0 ? Path.Combine(outputRoot, name) : Path.Combine(outputRoot, name, relativeFolder);
    }

    /// <summary>Folder-view files Windows makes, which are usually hidden but are skipped even if someone un-hid them.</summary>
    private static bool IsHiddenByName(string name) =>
        name.StartsWith('.') ||
        name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Thumbs.db", StringComparison.OrdinalIgnoreCase);

    /// <summary>A plain summary of what was left out, or "" when nothing was.</summary>
    public static string SkippedText(FolderScanResult r)
    {
        var parts = new List<string>();
        if (r.SkippedAlreadyEncrypted > 0) parts.Add(Count(r.SkippedAlreadyEncrypted, "file already encrypted", "files already encrypted"));
        if (r.SkippedHiddenOrSystem > 0) parts.Add(Count(r.SkippedHiddenOrSystem, "hidden or system item", "hidden or system items"));
        if (r.SkippedLinks > 0) parts.Add(Count(r.SkippedLinks, "shortcut link (not followed)", "shortcut links (not followed)"));
        if (r.Unreadable > 0) parts.Add(Count(r.Unreadable, "item Windows would not let Aegis read", "items Windows would not let Aegis read"));
        return parts.Count == 0 ? "" : "Left out: " + string.Join(", ", parts) + ".";
    }

    private static string Count(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";
}
