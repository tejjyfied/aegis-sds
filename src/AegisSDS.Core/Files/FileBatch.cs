namespace AegisSDS.Core.Files;

public enum BatchKind
{
    Empty,
    /// <summary>No .aegis files: encrypt them all.</summary>
    Encrypt,
    /// <summary>Only .aegis files: decrypt them all.</summary>
    Decrypt,
    /// <summary>Both kinds: the person has to choose one or the other.</summary>
    Mixed,
}

/// <summary>Where a batch is: which file (1-based), how many, and how far through the current file (0 to 1).</summary>
public sealed record BatchProgress(int Index, int Count, string FileName, double FileFraction)
{
    public double Overall => Count == 0 ? 1 : Math.Clamp((Index - 1 + FileFraction) / Count, 0, 1);
}

/// <summary>
/// Runs one operation over several files with one password. A failure on one file does not stop the others.
/// Cancel stops after the current file's work is abandoned; files not started are reported as cancelled.
/// </summary>
public static class FileBatch
{
    public static BatchKind Classify(IReadOnlyCollection<string> files)
    {
        if (files.Count == 0) return BatchKind.Empty;
        int aegis = files.Count(FileEncryptionService.IsAegisFile);
        return aegis == 0 ? BatchKind.Encrypt : aegis == files.Count ? BatchKind.Decrypt : BatchKind.Mixed;
    }

    public static IReadOnlyList<FileOpResult> Run(
        IReadOnlyList<string> files,
        Func<string, IProgress<long>, CancellationToken, FileOpResult> operation,
        IProgress<BatchProgress>? progress = null,
        CancellationToken cancel = default)
    {
        var results = new List<FileOpResult>(files.Count);
        for (int i = 0; i < files.Count; i++)
        {
            string file = files[i] ?? ""; // a missing entry simply fails as "not found"
            if (cancel.IsCancellationRequested)
            {
                results.Add(new FileOpResult(file, null, FileOpStatus.Cancelled, "Not started (cancelled)."));
                continue;
            }

            long size = 1;
            try { size = Math.Max(1, new FileInfo(file).Length); } catch { /* size is only for the progress bar */ }

            int index = i + 1;
            string name = Path.GetFileName(file);
            progress?.Report(new BatchProgress(index, files.Count, name, 0));
            var fileProgress = new SyncProgress<long>(done => progress?.Report(new BatchProgress(index, files.Count, name, Math.Min(1.0, (double)done / size))));

            FileOpResult result;
            try
            {
                result = operation(file, fileProgress, cancel);
            }
            catch (OperationCanceledException)
            {
                result = new FileOpResult(file, null, FileOpStatus.Cancelled, "Cancelled. Nothing was written.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidDataException)
            {
                result = new FileOpResult(file, null, FileOpStatus.Failed, ex.Message);
            }
            results.Add(result);
            progress?.Report(new BatchProgress(index, files.Count, name, 1));
        }
        return results;
    }

    /// <summary>Reports straight away on the calling thread (Progress&lt;T&gt; would post to a UI thread that may be busy).</summary>
    private sealed class SyncProgress<T> : IProgress<T>
    {
        private readonly Action<T> _report;
        public SyncProgress(Action<T> report) => _report = report;
        public void Report(T value) => _report(value);
    }
}
