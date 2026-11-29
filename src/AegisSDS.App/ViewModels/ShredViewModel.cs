using System.Collections.ObjectModel;
using System.IO;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Files;
using AegisSDS.Core.Settings;

namespace AegisSDS.App.ViewModels;

/// <summary>One line in a result list: icon + words + colour, never colour alone.</summary>
public sealed class ResultRowViewModel
{
    public ResultRowViewModel(string name, string message, ResultKind kind)
    {
        Name = name;
        Message = message;
        Kind = kind;
    }

    public string Name { get; }
    public string Message { get; }
    public ResultKind Kind { get; }

    public string Glyph => Kind switch
    {
        ResultKind.Good => "",       // check
        ResultKind.Security => "",   // shield
        ResultKind.Bad => "",        // error
        _ => "",                     // info
    };

    public string Label => Kind switch
    {
        ResultKind.Good => "Done",
        ResultKind.Security => "Refused",
        ResultKind.Bad => "Problem",
        _ => "Note",
    };

    public string Color => SeverityDisplay.Color(Kind switch
    {
        ResultKind.Good => ActivitySeverity.Success,
        ResultKind.Security => ActivitySeverity.Security,
        ResultKind.Bad => ActivitySeverity.Error,
        _ => ActivitySeverity.Info,
    });
}

public enum ResultKind { Good, Neutral, Bad, Security }

/// <summary>
/// The "Shred files" area on the File Encryption page. Also used after encrypting, when the person chooses to shred
/// the originals. Every shred goes through the confirmation window, which cannot be turned off.
/// </summary>
public sealed class ShredViewModel : ViewModelBase
{
    private readonly AppServices _app;
    private readonly List<string> _chosen = new();
    private readonly List<string> _inUse = new();
    private CancellationTokenSource? _cts;
    private bool _busy;
    private double _progress;
    private string _progressText = "";
    private string _summary = "";
    private string _error = "";
    private string _storageNote = "";
    private bool _showWhy;

    public ShredViewModel(AppServices app)
    {
        _app = app;
        ShredCommand = new RelayCommand(async _ => await ShredChosenAsync(), _ => !_busy && _chosen.Count > 0);
        CancelCommand = new RelayCommand(_ => _cts?.Cancel(), _ => _busy);
        ClearCommand = new RelayCommand(_ => Clear(), _ => !_busy);
        RetryInUseCommand = new RelayCommand(async _ => await ShredAsync(_inUse.ToList(), "retry"), _ => !_busy && _inUse.Count > 0);
        ToggleWhyCommand = new RelayCommand(_ => ShowWhy = !ShowWhy);
    }

    public ObservableCollection<string> ChosenNames { get; } = new();
    public ObservableCollection<ResultRowViewModel> Results { get; } = new();

    public bool HasChosen => _chosen.Count > 0;
    public bool HasResults => Results.Count > 0;
    public bool HasInUse => _inUse.Count > 0;

    public bool IsBusy
    {
        get => _busy;
        private set
        {
            if (!Set(ref _busy, value)) return;
            Raise(nameof(IsNotBusy));
            System.Windows.Input.CommandManager.InvalidateRequerySuggested(); // re-enable buttons straight away
        }
    }
    public bool IsNotBusy => !_busy;

    public double Progress { get => _progress; private set => Set(ref _progress, value); }
    public string ProgressText { get => _progressText; private set => Set(ref _progressText, value); }
    public string Summary { get => _summary; private set => Set(ref _summary, value); }
    public string ErrorMessage { get => _error; private set => Set(ref _error, value); }

    /// <summary>The honest one-liner for the kind of drive the chosen files are on.</summary>
    public string StorageNote { get => _storageNote; private set => Set(ref _storageNote, value); }

    public bool ShowWhy { get => _showWhy; set => Set(ref _showWhy, value); }
    public string WhyText => StorageInfo.WhyBestEffort;

    public RelayCommand ShredCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand ClearCommand { get; }
    public RelayCommand RetryInUseCommand { get; }
    public RelayCommand ToggleWhyCommand { get; }

    public void AddPaths(IEnumerable<string> paths)
    {
        if (_busy) return;
        ErrorMessage = "";
        foreach (string p in paths)
        {
            if (string.IsNullOrWhiteSpace(p) || _chosen.Contains(p, StringComparer.OrdinalIgnoreCase)) continue;
            _chosen.Add(p);
            ChosenNames.Add(Directory.Exists(p) ? Path.GetFileName(Path.TrimEndingDirectorySeparator(p)) + " (folder)" : Path.GetFileName(p));
        }
        Raise(nameof(HasChosen));
        System.Windows.Input.CommandManager.InvalidateRequerySuggested();
        _ = UpdateStorageNoteAsync(_chosen.FirstOrDefault());
    }

    public void Clear()
    {
        _chosen.Clear();
        ChosenNames.Clear();
        Results.Clear();
        _inUse.Clear();
        Summary = ErrorMessage = StorageNote = "";
        Raise(nameof(HasChosen));
        Raise(nameof(HasResults));
        Raise(nameof(HasInUse));
    }

    private async Task UpdateStorageNoteAsync(string? path)
    {
        if (path is null) { StorageNote = ""; return; }
        var kind = await Task.Run(() => StorageInfo.Detect(path));
        StorageNote = StorageInfo.ShredNote(kind);
    }

    private async Task ShredChosenAsync()
    {
        var done = await ShredAsync(_chosen.ToList(), "shred page");
        if (done is not null)
        {
            _chosen.Clear();
            ChosenNames.Clear();
            Raise(nameof(HasChosen));
        }
    }

    /// <summary>
    /// Plans, asks for confirmation (always), shreds, shows and logs the results.
    /// Returns null if nothing was shredded because it was refused or cancelled.
    /// </summary>
    public async Task<IReadOnlyList<ShredResult>?> ShredAsync(IReadOnlyList<string> paths, string origin)
    {
        if (_busy || paths.Count == 0) return null;
        ErrorMessage = "";

        var shredder = new FileShredder(ShredGuard.ForThisPC(_app.Paths.DataFolder));
        var plan = await Task.Run(() => shredder.Plan(paths));

        if (plan.IsEmpty)
        {
            ErrorMessage = plan.Refused.Count > 0
                ? string.Join(" ", plan.Refused.Take(3).Select(r => $"\"{Path.GetFileName(r.Path)}\": {r.Reason}"))
                : "There is nothing to shred.";
            foreach (var (path, reason) in plan.Refused)
                _app.Write(ActivityCategory.Files, "file.shred.refused", $"Shredding {_app.LogName(path)} was refused. {reason}",
                    ActivitySeverity.Warning);
            return null;
        }

        int passes = _app.Settings.Get<int>(SettingIds.ShredPasses);
        string firstPath = plan.Files.FirstOrDefault()?.Path ?? plan.Folders[0];
        var storage = await Task.Run(() => StorageInfo.Detect(firstPath));

        if (!Dialogs.ConfirmShred(plan, passes, StorageInfo.ShredNote(storage)))
        {
            _app.Write(ActivityCategory.Files, "file.shred.cancelled", "Shredding was cancelled. Nothing was changed.");
            return null;
        }

        IsBusy = true;
        Results.Clear();
        _inUse.Clear();
        Summary = "";
        _cts = new CancellationTokenSource();
        var progress = new Progress<ShredProgress>(p =>
        {
            Progress = p.Overall;
            ProgressText = $"Shredding {p.FileIndex} of {p.FileCount}: {p.FileName}";
        });

        try
        {
            var token = _cts.Token;
            var results = await Task.Run(() => shredder.Execute(plan, passes, progress, token));
            Show(plan, results);
            return results;
        }
        finally
        {
            IsBusy = false;
            Progress = 0;
            ProgressText = "";
            _cts.Dispose();
            _cts = null;
            Raise(nameof(HasResults));
            Raise(nameof(HasInUse));
        }
    }

    private void Show(ShredPlan plan, IReadOnlyList<ShredResult> results)
    {
        foreach (var (path, reason) in plan.Refused)
        {
            Results.Add(new ResultRowViewModel(Path.GetFileName(path), reason, ResultKind.Security));
            _app.Write(ActivityCategory.Files, "file.shred.refused", $"Shredding {_app.LogName(path)} was refused. {reason}",
                ActivitySeverity.Warning);
        }
        if (plan.SkippedLinks.Count > 0)
            Results.Add(new ResultRowViewModel($"{plan.SkippedLinks.Count} link(s)",
                "Left alone: Aegis never follows links to other places.", ResultKind.Neutral));

        foreach (var r in results)
        {
            var kind = r.Status switch
            {
                ShredStatus.Shredded or ShredStatus.FolderRemoved => ResultKind.Good,
                ShredStatus.NotStarted or ShredStatus.FolderNotEmpty => ResultKind.Neutral,
                _ => ResultKind.Bad,
            };
            Results.Add(new ResultRowViewModel(Path.GetFileName(r.Path), r.Message, kind));
            if (r.Status == ShredStatus.InUse) _inUse.Add(r.Path);

            if (r.Status == ShredStatus.Shredded)
                _app.Write(ActivityCategory.Files, "file.shredded", $"Shredded {_app.LogName(r.Path)}.", ActivitySeverity.Success);
            else if (!r.IsFolder && r.Status != ShredStatus.NotStarted)
                _app.Write(ActivityCategory.Files, "file.shred.failed", $"Could not shred {_app.LogName(r.Path)}: {LogReason(r.Status)}",
                    r.Status == ShredStatus.Cancelled ? ActivitySeverity.Warning : ActivitySeverity.Error);
        }

        int shredded = results.Count(r => r.Status == ShredStatus.Shredded);
        int problems = results.Count(r => r.Status is ShredStatus.InUse or ShredStatus.Denied or ShredStatus.Failed or ShredStatus.Cancelled);
        int notStarted = results.Count(r => r.Status == ShredStatus.NotStarted);
        Summary = $"{Plural(shredded, "file")} shredded."
                  + (problems > 0 ? $" {Plural(problems, "file")} could not be shredded." : "")
                  + (notStarted > 0 ? $" {Plural(notStarted, "file")} not started because you stopped it." : "");
        _app.Write(ActivityCategory.Files, "file.shred.done", Summary,
            problems == 0 && notStarted == 0 ? ActivitySeverity.Success : ActivitySeverity.Warning);
    }

    private static string Plural(int n, string what) => n == 1 ? $"1 {what}" : $"{n} {what}s";

    /// <summary>
    /// A fixed reason for the log. The on-screen message can include Windows' own error text, which often contains
    /// the full path, so it never goes into the log.
    /// </summary>
    private static string LogReason(ShredStatus status) => status switch
    {
        ShredStatus.InUse => "it was open in another program.",
        ShredStatus.Denied => "Windows did not allow it.",
        ShredStatus.Cancelled => "stopped part way, so it is damaged but not deleted.",
        _ => "an error stopped it.",
    };
}
