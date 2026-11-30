using System.Collections.ObjectModel;
using System.IO;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Files;
using AegisSDS.Core.Security;
using AegisSDS.Core.Settings;

namespace AegisSDS.App.ViewModels;

/// <summary>One file in the list, with its result after a run.</summary>
public sealed class FileRowViewModel : ViewModelBase
{
    private ResultRowViewModel? _result;

    public FileRowViewModel(string path, RelayCommand remove)
    {
        Path = path;
        RemoveCommand = remove;
        try { Size = new FileInfo(path).Length; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public string Path { get; }

    /// <summary>The folder this file came from when a whole folder was added; null for files added one by one.</summary>
    public string? FolderRoot { get; init; }

    /// <summary>Its subfolder inside <see cref="FolderRoot"/> ("" for the top).</summary>
    public string RelativeFolder { get; init; } = "";

    /// <summary>The file name, with its subfolder when it came from a folder ("2026\invoice.pdf").</summary>
    public string Name => RelativeFolder.Length == 0
        ? System.IO.Path.GetFileName(Path)
        : System.IO.Path.Combine(RelativeFolder, System.IO.Path.GetFileName(Path));
    public long Size { get; }
    public string SizeText => SizeFormat.Bytes(Size);
    public RelayCommand RemoveCommand { get; }

    public string? OutputPath { get; set; }

    public ResultRowViewModel? Result
    {
        get => _result;
        set { if (Set(ref _result, value)) Raise(nameof(HasResult)); }
    }
    public bool HasResult => _result is not null;
}

public static class SizeFormat
{
    public static string Bytes(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} bytes",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):0.#} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):0.##} GB",
    };
}

public enum AfterEncryptChoice { Keep, RecycleBin, Shred }

/// <summary>
/// File Encryption page: one or more files, one password. Files ending in .aegis are decrypted, anything else is
/// encrypted (no mode switch to get wrong). Every encrypted file is checked before anything happens to its original.
/// </summary>
public sealed class FilesViewModel : ViewModelBase
{
    private readonly AppServices _app;

    // Wrong passwords for .aegis files in a row. After a few, each try waits a little longer.
    // This only slows guessing through the app: a copied file can still be attacked offline,
    // which is why file passwords must be strong.
    private int _wrongFilePasswords;

    private string _errorMessage = "";
    private string _summary = "";
    private string _afterMessage = "";
    private string _folderMessage = "";
    private bool _busy;
    private bool _hideNames;
    private double _progress;
    private string _progressText = "";
    private CancellationTokenSource? _cts;

    public FilesViewModel(AppServices app)
    {
        _app = app;
        Shred = new ShredViewModel(app);
        _hideNames = app.Settings.Get<bool>(SettingIds.HideFileNames);
        app.Settings.Changed += (_, changes) =>
        {
            foreach (var c in changes)
            {
                if (c.Definition.Id == SettingIds.HideFileNames) HideNames = app.Settings.Get<bool>(SettingIds.HideFileNames);
                if (c.Definition.Id == SettingIds.OutputFolder) Raise(nameof(OutputText));
            }
        };

        ClearCommand = new RelayCommand(_ => ClearFiles(), _ => !_busy);
        CancelCommand = new RelayCommand(_ => _cts?.Cancel(), _ => _busy);
    }

    public ShredViewModel Shred { get; }

    // ----- The list -----

    public ObservableCollection<FileRowViewModel> Files { get; } = new();

    public bool HasFiles => Files.Count > 0;
    public BatchKind Kind => FileBatch.Classify(Files.Select(f => f.Path).ToList());
    public bool IsEncryptMode => Kind == BatchKind.Encrypt;
    public bool IsDecryptMode => Kind == BatchKind.Decrypt;
    public bool IsMixed => Kind == BatchKind.Mixed;
    public bool CanRun => (IsEncryptMode || IsDecryptMode) && !_busy;

    public string ActionText => (Kind, Files.Count) switch
    {
        (BatchKind.Decrypt, 1) => "Decrypt file",
        (BatchKind.Decrypt, int n) => $"Decrypt {n} files",
        (BatchKind.Encrypt, 1) => "Encrypt file",
        (BatchKind.Encrypt, int n) => $"Encrypt {n} files",
        _ => "Encrypt",
    };

    public string ListSummary => Files.Count switch
    {
        0 => "",
        1 => $"1 file, {SizeFormat.Bytes(Files[0].Size)}",
        int n => $"{n} files, {SizeFormat.Bytes(Files.Sum(f => f.Size))} in total",
    } + (IsMixed ? "" : IsDecryptMode ? ". They will be decrypted." : IsEncryptMode ? ". They will be encrypted." : "");

    public string OutputText
    {
        get
        {
            string folder = _app.Settings.Get<string>(SettingIds.OutputFolder);
            return folder.Length == 0 ? "New files are saved next to the files you chose." : $"New files are saved in {folder}.";
        }
    }

    /// <summary>For this run. Starts from the "Hide file names" setting.</summary>
    public bool HideNames { get => _hideNames; set => Set(ref _hideNames, value); }

    /// <summary>Live strength feedback while the encryption password is typed.</summary>
    public StrengthViewModel Strength { get; } = new();

    public void UpdateStrength(string password)
    {
        if (IsEncryptMode) Strength.Update(password, NameHints());
        else Strength.Reset();
    }

    private string[] NameHints() => Files.Select(f => System.IO.Path.GetFileNameWithoutExtension(f.Path)).ToArray();

    // ----- Messages and progress -----

    public bool IsBusy
    {
        get => _busy;
        private set
        {
            if (!Set(ref _busy, value)) return;
            Raise(nameof(IsNotBusy));
            Raise(nameof(CanRun));
            System.Windows.Input.CommandManager.InvalidateRequerySuggested(); // re-enable buttons straight away
        }
    }
    public bool IsNotBusy => !_busy;

    public double ProgressValue { get => _progress; private set => Set(ref _progress, value); }
    public string ProgressText { get => _progressText; private set => Set(ref _progressText, value); }
    public string ErrorMessage { get => _errorMessage; private set => Set(ref _errorMessage, value); }
    public string Summary { get => _summary; private set => Set(ref _summary, value); }
    public string AfterMessage { get => _afterMessage; private set => Set(ref _afterMessage, value); }

    /// <summary>"Added 14 files from Invoices (with subfolders). Left out: ..."</summary>
    public string FolderMessage { get => _folderMessage; private set => Set(ref _folderMessage, value); }

    /// <summary>The single output to show in Explorer, when there is exactly one.</summary>
    public string? ResultPath => Files.Select(f => f.OutputPath).Where(p => p is not null).ToList() is [var only] ? only : null;
    public bool HasResultPath => ResultPath is not null;

    public RelayCommand ClearCommand { get; }
    public RelayCommand CancelCommand { get; }

    // ----- Choosing files -----

    public void AddFiles(IEnumerable<string> paths)
    {
        if (_busy) return;
        ErrorMessage = "";
        ClearResults();

        FolderMessage = "";
        var folderNotes = new List<string>();
        foreach (string path in paths)
        {
            if (Directory.Exists(path))
            {
                AddFolder(path, folderNotes);
                continue;
            }
            AddRow(path, null, "");
        }

        FolderMessage = string.Join("\n", folderNotes);
        RaiseList();
    }

    /// <summary>Adds every file in a folder and its subfolders (see FolderScan for what is left out and why).</summary>
    private void AddFolder(string folder, List<string> notes)
    {
        var scan = FolderScan.Expand(folder, ShredGuard.ForThisPC(_app.Paths.DataFolder));
        string name = System.IO.Path.GetFileName(scan.Folder);
        if (scan.Refused is not null)
        {
            ErrorMessage = scan.Refused;
            return;
        }
        if (scan.IsEmpty)
        {
            notes.Add($"\"{name}\" has no files that can be encrypted or decrypted. " + FolderScan.SkippedText(scan));
            return;
        }

        int added = scan.Files.Count(f => AddRow(f.Path, scan.Folder, f.RelativeFolder));
        string verb = scan.Kind == BatchKind.Decrypt ? "encrypted files to decrypt" : "files";
        notes.Add($"Added {added} {verb} from \"{name}\" (with its subfolders). " + FolderScan.SkippedText(scan));
    }

    private bool AddRow(string path, string? folderRoot, string relativeFolder)
    {
        if (!File.Exists(path) || Files.Any(f => string.Equals(f.Path, path, StringComparison.OrdinalIgnoreCase))) return false;
        FileRowViewModel? row = null;
        row = new FileRowViewModel(path, new RelayCommand(_ => { if (!_busy && row is not null) { Files.Remove(row); RaiseList(); } }))
        {
            FolderRoot = folderRoot,
            RelativeFolder = relativeFolder,
        };
        Files.Add(row);
        return true;
    }

    public void ClearFiles()
    {
        Files.Clear();
        ErrorMessage = "";
        FolderMessage = "";
        ClearResults();
        Strength.Reset();
        RaiseList();
    }

    private void ClearResults()
    {
        foreach (var f in Files) { f.Result = null; f.OutputPath = null; }
        Summary = AfterMessage = "";
        Raise(nameof(ResultPath));
        Raise(nameof(HasResultPath));
    }

    private void RaiseList()
    {
        Raise(nameof(HasFiles));
        Raise(nameof(Kind));
        Raise(nameof(IsEncryptMode));
        Raise(nameof(IsDecryptMode));
        Raise(nameof(IsMixed));
        Raise(nameof(CanRun));
        Raise(nameof(ActionText));
        Raise(nameof(ListSummary));
        if (IsMixed)
            ErrorMessage = "This list has both .aegis files and normal files. Encrypt and decrypt them separately: remove one kind from the list.";
        else if (ErrorMessage.StartsWith("This list has both", StringComparison.Ordinal))
            ErrorMessage = "";
    }

    // ----- Running -----

    /// <summary>Encrypts or decrypts every file in the list with one password. Returns true if all succeeded.</summary>
    public async Task<bool> RunAsync(string password, string confirm)
    {
        ErrorMessage = "";
        ClearResults();

        if (!HasFiles) { ErrorMessage = "Choose one or more files first."; return false; }
        if (IsMixed) { RaiseList(); return false; }

        bool encrypt = IsEncryptMode;
        if (encrypt)
        {
            var strength = PasswordStrength.Evaluate(password, NameHints());
            if (!strength.IsAcceptable)
            {
                ErrorMessage = "That password is too easy to guess. " + strength.Message;
                return false;
            }
            if (password != confirm)
            {
                ErrorMessage = "The two passwords do not match. Check them carefully, because a typo here would lock the files for good.";
                return false;
            }
        }
        else if (string.IsNullOrEmpty(password))
        {
            ErrorMessage = "Enter the password.";
            return false;
        }

        var rows = Files.ToList();
        var service = new FileEncryptionService(_app.Settings.Get<int>(SettingIds.KdfIterations));
        string outputFolder = _app.Settings.Get<string>(SettingIds.OutputFolder);
        if (outputFolder.Length > 0 && !Directory.Exists(outputFolder))
        {
            ErrorMessage = $"The output folder chosen in Settings ({outputFolder}) does not exist. Choose another one in Settings → Files.";
            return false;
        }
        var options = new EncryptOptions { HideName = HideNames, OutputFolder = outputFolder.Length > 0 ? outputFolder : null };

        IsBusy = true;
        _cts = new CancellationTokenSource();
        try
        {
            if (!encrypt && _wrongFilePasswords >= 3)
            {
                int seconds = Math.Min(2 * (_wrongFilePasswords - 2), 10);
                ProgressText = $"Several wrong passwords in a row. Waiting {seconds} seconds before trying, to slow down guessing.";
                await Task.Delay(TimeSpan.FromSeconds(seconds));
            }

            var progress = new Progress<BatchProgress>(p =>
            {
                ProgressValue = p.Overall;
                ProgressText = $"{(encrypt ? "Encrypting and checking" : "Decrypting")} {p.Index} of {p.Count}: {p.FileName}";
            });
            var token = _cts.Token;
            var paths = rows.Select(r => r.Path).ToList();
            var rowFor = rows.ToDictionary(r => r.Path, StringComparer.OrdinalIgnoreCase);
            var results = await Task.Run(() => FileBatch.Run(paths,
                (file, fileProgress, t) =>
                {
                    var fileOptions = OptionsFor(rowFor[file], options);
                    return encrypt
                        ? service.EncryptOne(file, password, fileOptions, fileProgress, t)
                        : service.DecryptOne(file, password, fileOptions.OutputFolder, fileProgress, t);
                },
                progress, token));

            ShowResults(rows, results, encrypt);

            if (encrypt)
            {
                var encrypted = rows.Zip(results).Where(x => x.Second.Succeeded).Select(x => x.First.Path).ToList();
                if (encrypted.Count > 0) await HandleOriginalsAsync(encrypted);
            }
            return results.All(r => r.Succeeded);
        }
        finally
        {
            IsBusy = false;
            ProgressValue = 0;
            ProgressText = "";
            _cts.Dispose();
            _cts = null;
        }
    }

    /// <summary>
    /// With an output folder set in Settings, files that came from a folder keep their subfolders under it
    /// (Output\Invoices\2026\...), so two "invoice.pdf" files in different subfolders never end up side by side.
    /// </summary>
    private static EncryptOptions OptionsFor(FileRowViewModel row, EncryptOptions options)
    {
        if (options.OutputFolder is null || row.FolderRoot is null) return options;
        string folder = FolderScan.OutputFolderFor(options.OutputFolder, row.FolderRoot, row.RelativeFolder);
        Directory.CreateDirectory(folder);
        return options with { OutputFolder = folder };
    }

    private void ShowResults(List<FileRowViewModel> rows, IReadOnlyList<FileOpResult> results, bool encrypt)
    {
        bool anyWrong = false;
        for (int i = 0; i < rows.Count; i++)
        {
            var row = rows[i];
            var r = results[i];
            row.OutputPath = r.Output;
            row.Result = new ResultRowViewModel(row.Name, r.Message, r.Status switch
            {
                FileOpStatus.Done => ResultKind.Good,
                FileOpStatus.WrongPasswordOrChanged => ResultKind.Security,
                FileOpStatus.Cancelled => ResultKind.Neutral,
                _ => ResultKind.Bad,
            });
            if (r.Status == FileOpStatus.WrongPasswordOrChanged) anyWrong = true;
            Log(row.Path, r, encrypt);
        }

        if (!encrypt)
        {
            if (anyWrong) _wrongFilePasswords++;
            else if (results.Any(r => r.Succeeded)) _wrongFilePasswords = 0;
        }

        int ok = results.Count(r => r.Succeeded);
        int cancelled = results.Count(r => r.Status == FileOpStatus.Cancelled);
        int failed = results.Count - ok - cancelled;
        string verb = encrypt ? "encrypted and checked" : "decrypted";
        Summary = results.Count == 1
            ? results[0].Message
            : $"{ok} of {results.Count} files {verb}." + (failed > 0 ? $" {failed} had a problem (see the list)." : "")
              + (cancelled > 0 ? $" {cancelled} cancelled." : "");

        if (results.Count > 1)
            _app.Write(ActivityCategory.Files, encrypt ? "file.batch.encrypt" : "file.batch.decrypt",
                $"Batch of {results.Count} files: {ok} {verb}, {failed} failed, {cancelled} cancelled.",
                failed == 0 && cancelled == 0 ? ActivitySeverity.Success : ActivitySeverity.Warning);

        Raise(nameof(ResultPath));
        Raise(nameof(HasResultPath));
    }

    private void Log(string source, FileOpResult r, bool encrypt)
    {
        string name = _app.LogName(source);
        switch (r.Status)
        {
            case FileOpStatus.Done:
                _app.Write(ActivityCategory.Files, encrypt ? "file.encrypted" : "file.decrypted",
                    encrypt ? $"Encrypted and checked {name}" + (HideNames ? " (name hidden)." : ".") : $"Decrypted {name}.",
                    ActivitySeverity.Success);
                break;
            case FileOpStatus.WrongPasswordOrChanged:
                _app.Write(ActivityCategory.Files, "file.decrypt.wrongPassword",
                    $"Could not decrypt {name}: wrong password, or the file was changed after it was encrypted.", ActivitySeverity.Security);
                break;
            case FileOpStatus.NotAegisFile:
                _app.Write(ActivityCategory.Files, "file.decrypt.invalid", $"Could not decrypt {name}: not a valid Aegis file.", ActivitySeverity.Error);
                break;
            case FileOpStatus.VerifyFailed:
                _app.Write(ActivityCategory.Files, "file.encrypt.verifyFailed",
                    $"Encrypting {name} failed the check, so the encrypted copy was thrown away. The original was not touched.",
                    ActivitySeverity.Error);
                break;
            case FileOpStatus.Cancelled:
                _app.Write(ActivityCategory.Files, encrypt ? "file.encrypt.cancelled" : "file.decrypt.cancelled",
                    $"{(encrypt ? "Encrypting" : "Decrypting")} {name} was cancelled. Nothing was written.");
                break;
            default:
                _app.Write(ActivityCategory.Files, encrypt ? "file.encrypt.failed" : "file.decrypt.failed",
                    $"{(encrypt ? "Encrypting" : "Decrypting")} {name} failed.", ActivitySeverity.Error);
                break;
        }
    }

    // ----- The originals, after a verified encrypt -----

    private async Task HandleOriginalsAsync(IReadOnlyList<string> originals)
    {
        string setting = _app.Settings.Get<string>(SettingIds.AfterEncrypt);
        AfterEncryptChoice choice = setting switch
        {
            "keep" => AfterEncryptChoice.Keep,
            "recycle" => AfterEncryptChoice.RecycleBin,
            "shred" => AfterEncryptChoice.Shred,
            _ => Dialogs.AskAfterEncrypt(originals.Count),
        };

        switch (choice)
        {
            case AfterEncryptChoice.Keep:
                AfterMessage = originals.Count == 1
                    ? "The original file was kept. Anyone who can open this folder can still read it."
                    : "The original files were kept. Anyone who can open this folder can still read them.";
                _app.Write(ActivityCategory.Files, "file.original.kept",
                    $"Kept the readable original{(originals.Count == 1 ? "" : "s")} of {ActivityText.Count(originals.Count, "encrypted file", "encrypted files")}.");
                break;

            case AfterEncryptChoice.RecycleBin:
                int moved = 0;
                foreach (string path in originals)
                {
                    string? error = RecycleBin.Send(path);
                    if (error is null)
                    {
                        moved++;
                        _app.Write(ActivityCategory.Files, "file.original.recycled", $"Moved the original {_app.LogName(path)} to the Recycle Bin.");
                    }
                    else
                    {
                        _app.Write(ActivityCategory.Files, "file.original.recycleFailed",
                            $"Could not move the original {_app.LogName(path)} to the Recycle Bin.", ActivitySeverity.Error);
                    }
                }
                AfterMessage = $"{moved} of {originals.Count} original{(originals.Count == 1 ? "" : "s")} moved to the Recycle Bin. " +
                               "They can be restored from there until it is emptied.";
                break;

            case AfterEncryptChoice.Shred:
                var results = await Shred.ShredAsync(originals, "after encrypting");
                AfterMessage = results is null
                    ? "The originals were not shredded, so they are still there."
                    : $"{results.Count(r => r.Status == ShredStatus.Shredded)} of {originals.Count} original{(originals.Count == 1 ? "" : "s")} shredded. " +
                      "See the Shred files section below for details.";
                break;
        }
    }
}
