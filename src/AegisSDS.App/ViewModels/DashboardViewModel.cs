using System.Diagnostics;
using System.Windows;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Dashboard;
using AegisSDS.Core.Scanning;

namespace AegisSDS.App.ViewModels;

public sealed class ActionViewModel
{
    public ActionViewModel(RecommendedAction action, IFindingHost host)
    {
        Title = action.Title;
        Items = action.Items;
        Help = new HelpViewModel(host, action.Id, action.Title, action.Guidance, canRecheck: true,
            canIgnore: action.Id != "vault" && host.CanIgnore(action.Id));
        Category = action.Category;
        Detail = action.Detail;
        Recommendation = action.Recommendation;
        PointsText = action.PointsGain > 0 ? $"+{action.PointsGain} points" : "";
        (StatusLabel, Glyph, Color) = StatusDisplay.For(action.Status);
    }

    public IReadOnlyList<string> Items { get; }
    public bool HasItems => Items.Count > 0;
    public HelpViewModel Help { get; }

    public string Title { get; }
    public string Category { get; }
    public string Detail { get; }
    public string Recommendation { get; }
    public string PointsText { get; }
    public string StatusLabel { get; }
    public string Glyph { get; }
    public string Color { get; }
}

/// <summary>
/// The Security Dashboard: it checks this PC's security settings, then shows one score, a "fix these first"
/// list and every check. It does not scan by itself on start-up. The person chooses when to run one.
/// </summary>
public sealed class DashboardViewModel : ViewModelBase, IFindingHost
{
    private const int TopActionCount = 5;

    private readonly VulnerabilityScanner _scanner = new(new WindowsProbe());
    private readonly VaultViewModel _vault;
    private readonly AppServices _app;

    private ScanResult? _scan;
    private SecurityPosture _posture;
    private bool _scanning;
    private double _progressFraction;
    private string _progressText = "";
    private string _errorMessage = "";
    private string _statusMessage = "";
    private readonly ScanHistory _history;
    private IReadOnlyList<ActionViewModel> _topActions = Array.Empty<ActionViewModel>();
    private IReadOnlyList<FindingGroupViewModel> _groups = Array.Empty<FindingGroupViewModel>();

    public DashboardViewModel(AppServices app, VaultViewModel vault)
    {
        _app = app;
        _vault = vault;
        _history = new ScanHistory(app.Paths.DashboardFile).Load();
        _posture = Build();
        RebuildRows();
        ScanCommand = new RelayCommand(async _ => await ScanAsync());

        _vault.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(VaultViewModel.State)) Refresh();
        };
        _vault.Entries.CollectionChanged += (_, _) => Raise(nameof(VaultStatus));
    }

    public RelayCommand ScanCommand { get; }

    /// <summary>The latest system scan, or null before the first one.</summary>
    public ScanResult? LatestResult => _scan;

    // ----- Scanning -----

    public bool IsScanning
    {
        get => _scanning;
        private set
        {
            if (!Set(ref _scanning, value)) return;
            Raise(nameof(IsNotScanning));
            Raise(nameof(RunLabel));
        }
    }
    public bool IsNotScanning => !_scanning;

    public double ProgressFraction { get => _progressFraction; private set => Set(ref _progressFraction, value); }
    public string ProgressText { get => _progressText; private set => Set(ref _progressText, value); }
    public string ErrorMessage { get => _errorMessage; private set => Set(ref _errorMessage, value); }
    public string StatusMessage { get => _statusMessage; private set => Set(ref _statusMessage, value); }
    bool IFindingHost.IsBusy => IsScanning;
    public string RunLabel => IsScanning ? "Scanning..." : HasScore ? "Scan again" : "Run scan";

    public async Task ScanAsync()
    {
        if (IsScanning) return;

        ErrorMessage = "";
        StatusMessage = "";
        ProgressFraction = 0;
        ProgressText = "Starting...";
        IsScanning = true;

        var progress = new Progress<ScanProgress>(p =>
        {
            ProgressFraction = p.Total == 0 ? 0 : (double)p.Completed / p.Total;
            ProgressText = p.Completed >= p.Total ? "Finishing..." : "Checking: " + p.CurrentTitle;
        });

        _app.Write(ActivityCategory.Dashboard, "dashboard.scan.started", "Security Dashboard scan started.");
        try
        {
            _scan = await _scanner.ScanAsync(progress);
            Refresh();
            _history.Record(_scan.StartedAt, _posture.Score);
            RaiseHistory();
            int problems = _posture.Findings.Count(f => f.Status is FindingStatus.Fail or FindingStatus.Warn);
            _app.Write(ActivityCategory.Dashboard, "dashboard.scan.finished",
                _posture.Score is int score
                    ? $"Security Dashboard scan finished: score {score} ({RatingText}), {problems} item{(problems == 1 ? "" : "s")} to fix."
                    : "Security Dashboard scan finished, but no setting could be read, so there is no score.",
                _posture.Rating switch
                {
                    SecurityRating.Good => ActivitySeverity.Success,
                    SecurityRating.NeedsAttention or SecurityRating.AtRisk => ActivitySeverity.Warning,
                    _ => ActivitySeverity.Info,
                });
        }
        catch (Exception ex)
        {
            ErrorMessage = "The scan could not finish: " + ex.Message;
            _app.Write(ActivityCategory.Dashboard, "dashboard.scan.failed",
                $"Security Dashboard scan could not finish ({ex.GetType().Name}).", ActivitySeverity.Error);
        }
        finally
        {
            IsScanning = false;
        }
    }

    // ----- The score -----

    public bool HasScore => _posture.Score is not null;
    public bool NoScoreYet => _posture.Score is null;
    public string ScoreText => _posture.Score?.ToString() ?? "–";
    public string RatingText => RatingDisplay.Text(_posture.Rating);
    public string RatingColor => RatingDisplay.Color(_posture.Rating);

    public string Headline => _posture.Rating switch
    {
        SecurityRating.Good => "This PC is in good shape. Keep updates on and scan again now and then.",
        SecurityRating.NeedsAttention => "A few things need fixing. Start with the list below, top first.",
        SecurityRating.AtRisk => "This PC has serious gaps. Work down the list below, top first.",
        _ => "Run a scan to check this PC's security settings and get a list of what to fix first.",
    };

    public string Summary
    {
        get
        {
            if (!HasScore) return "";
            int Count(FindingStatus s) => _posture.Findings.Count(f => f.Status == s);
            int pass = Count(FindingStatus.Pass), warn = Count(FindingStatus.Warn);
            int fail = Count(FindingStatus.Fail), unknown = Count(FindingStatus.Unknown);

            var parts = new List<string> { $"{pass} passed" };
            if (warn > 0) parts.Add(warn == 1 ? "1 warning" : $"{warn} warnings");
            if (fail > 0) parts.Add(fail == 1 ? "1 problem" : $"{fail} problems");
            if (unknown > 0) parts.Add($"{unknown} not checked");
            int info = Count(FindingStatus.Info);
            if (info > 0) parts.Add($"{info} for your information");
            if (_posture.IgnoredCount > 0) parts.Add($"{_posture.IgnoredCount} ignored");
            return string.Join("  ·  ", parts);
        }
    }

    public string ScannedAtText => _scan is null
        ? ""
        : $"Scanned at {_scan.StartedAt:HH:mm} on {_scan.StartedAt:d MMM yyyy} (took {_scan.Duration.TotalSeconds:0.0} seconds)";

    public bool HasUnchecked => HasScore && _posture.Findings.Any(f => f.Status == FindingStatus.Unknown);

    /// <summary>Always said next to the score, so an ignored problem is never hidden.</summary>
    public string IgnoredNote => _posture.IgnoredCount switch
    {
        0 => "",
        1 => "The score leaves out 1 item you chose to ignore. It is still listed below, marked \"ignored\".",
        int n => $"The score leaves out {n} items you chose to ignore. They are still listed below, marked \"ignored\".",
    };

    /// <summary>Before a scan in this session: when the last one was, from dashboard.json.</summary>
    public string LastScanText => _scan is null ? ScanReminder.LastScanText(_history.LastScan, _history.LastScore, DateTimeOffset.Now) : "";

    /// <summary>"It has been N days..." Worked out when the page is shown. There is no timer or background task.</summary>
    public string ReminderText => _scan is null ? ScanReminder.Text(_history.LastScan, DateTimeOffset.Now) : "";

    private void RaiseHistory()
    {
        Raise(nameof(LastScanText));
        Raise(nameof(ReminderText));
    }

    // ----- What to fix -----

    public IReadOnlyList<ActionViewModel> TopActions => _topActions;

    public bool HasActions => HasScore && _posture.Actions.Count > 0;
    public bool NothingToFix => HasScore && _posture.Actions.Count == 0;

    public bool HasMoreActions => _posture.Actions.Count > TopActionCount;
    public string MoreText
    {
        get
        {
            int more = _posture.Actions.Count - TopActionCount;
            return more <= 0 ? "" : $"{more} more {(more == 1 ? "item" : "items")} in the full list below.";
        }
    }

    /// <summary>Shown before any scan, when the only suggestion possible is the vault.</summary>
    public bool ShowVaultHintOnly => NoScoreYet && _posture.Actions.Count > 0;

    // ----- Every check, grouped -----

    /// <summary>Every check grouped by category, problems first in each group. Empty until the first scan.</summary>
    public IReadOnlyList<FindingGroupViewModel> Groups => _groups;

    private static int Severity(FindingStatus status) => status switch
    {
        FindingStatus.Fail => 0,
        FindingStatus.Warn => 1,
        FindingStatus.Unknown => 2,
        FindingStatus.Info => 3,
        _ => 4,
    };

    private static int Order(ScanFinding f) => f.Ignored ? 5 : Severity(f.Status);

    /// <summary>Rows are built once per change (not on every binding read) so an opened row stays open.</summary>
    private void RebuildRows()
    {
        var open = new HashSet<string>(
            _topActions.Where(a => a.Help.IsExpanded).Select(a => "a:" + a.Title)
                .Concat(_groups.SelectMany(g => g.Items).Where(f => f.Help.IsExpanded).Select(f => "f:" + f.Id)));

        _topActions = _posture.Actions.Take(TopActionCount).Select(a => new ActionViewModel(a, this)).ToList();
        foreach (var a in _topActions) a.Help.IsExpanded = open.Contains("a:" + a.Title);

        _groups = _posture.Score is null
            ? Array.Empty<FindingGroupViewModel>()
            : _posture.Findings
                .GroupBy(f => f.Category)
                .Select(g => new FindingGroupViewModel(
                    g.Key,
                    g.OrderBy(Order).Select(f => new FindingViewModel(f, this)).ToList()))
                .ToList();
        foreach (var f in _groups.SelectMany(g => g.Items)) f.Help.IsExpanded = open.Contains("f:" + f.Id);
    }

    // ----- Row actions. None of them change Windows: they read a setting again, open a Windows page, or copy text. -----

    public async Task RecheckAsync(string id)
    {
        if (_scan is null || IsScanning) return;
        ErrorMessage = "";
        try
        {
            var updated = await Task.Run(() => _scanner.RunOne(id));
            if (updated is null) return;
            var before = _scan.Findings.FirstOrDefault(f => f.Id == id)?.Status;
            _scan = _scan.WithFinding(updated);
            Refresh();
            _history.Record(DateTimeOffset.Now, _posture.Score);
            string now = StatusDisplay.For(updated.Status).Label.ToLowerInvariant();
            StatusMessage = before == updated.Status
                ? $"Checked \"{updated.Title}\" again: no change ({now})."
                : $"Checked \"{updated.Title}\" again: now {now}.";
            _app.Write(ActivityCategory.Dashboard, "dashboard.recheck", $"Re-checked \"{updated.Title}\": {now}.");
        }
        catch (Exception ex)
        {
            ErrorMessage = "That check could not run again (" + ex.GetType().Name + ").";
        }
    }

    public void OpenLink(string title, string link)
    {
        ErrorMessage = "";
        // Checked again right before launching, so nothing outside the allowlist can ever be started.
        if (!GuidanceLinks.IsAllowed(link))
        {
            ErrorMessage = "That page is not on the list Aegis SDS is allowed to open.";
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo(link) { UseShellExecute = true })?.Dispose();
            _app.Write(ActivityCategory.Dashboard, "dashboard.link.opened", $"Opened the Windows page for \"{title}\".");
            StatusMessage = "Opened in Windows. Come back and choose \"Re-check this\" when you are done.";
        }
        catch (Exception ex)
        {
            ErrorMessage = "Windows could not open that page (" + ex.GetType().Name + "). Follow the steps instead.";
        }
    }

    /// <summary>Copies only. Aegis SDS never runs the command; the person reads it and runs it themselves if they want.</summary>
    public void CopyCommand(string title, string command)
    {
        ErrorMessage = "";
        try
        {
            Clipboard.SetText(command);
            StatusMessage = "Command copied. Aegis SDS does not run it. Paste it into PowerShell (as administrator) only if you are happy with what it does.";
            _app.Write(ActivityCategory.Dashboard, "dashboard.command.copied", $"Copied the PowerShell command for \"{title}\".");
        }
        catch (Exception ex)
        {
            ErrorMessage = "Could not copy to the clipboard (" + ex.GetType().Name + ").";
        }
    }

    // ----- Modules -----

    public string VaultStatus => _vault.State switch
    {
        VaultState.Setup => "Not set up yet",
        VaultState.Locked => "Locked and ready",
        _ => _vault.Entries.Count == 1 ? "Unlocked, 1 saved login" : $"Unlocked, {_vault.Entries.Count} saved logins",
    };

    public string FilesStatus => "Ready. Lock or open one or more files, or shred files you no longer need.";

    public string ScannerStatus => _app.ApiKeys.HasKey
        ? "Ready. Check any file for malware."
        : "Needs a free VirusTotal key before the first check.";

    public string ActivityStatus
    {
        get
        {
            var today = _app.Log.Query(new ActivityQuery { FromUtc = DateTime.Today.ToUniversalTime(), Limit = 10_000 });
            int alerts = today.Count(e => e.Severity == ActivitySeverity.Security);
            string text = today.Count == 1 ? "Recording. 1 event today" : $"Recording. {today.Count} events today";
            return alerts == 0 ? text + "." : text + $", {alerts} security alert{(alerts == 1 ? "" : "s")}.";
        }
    }

    public string SettingsStatus
    {
        get
        {
            int changed = AegisSDS.Core.Settings.SettingCatalog.All.Count(d => !d.Hidden && _app.Settings.IsModified(d.Id));
            return changed == 0 ? "Using the recommended settings."
                : changed == 1 ? "1 setting changed from the recommended value." : $"{changed} settings changed from the recommended values.";
        }
    }

    /// <summary>Called when the page is shown, so the module lines are current.</summary>
    public void RefreshModules()
    {
        Raise(nameof(VaultStatus));
        Raise(nameof(ScannerStatus));
        Raise(nameof(ActivityStatus));
        Raise(nameof(SettingsStatus));
        RaiseHistory();
    }

    // ----- Refresh -----

    private SecurityPosture Build() =>
        SecurityPosture.Build(_scan, vaultCreated: _vault.State != VaultState.Setup, _history.Ignored);

    bool IFindingHost.CanIgnore(string id) => _posture.Findings.FirstOrDefault(f => f.Id == id) is { } f && SecurityPosture.CanIgnore(f);

    /// <summary>"I know about this" / "Stop ignoring". Only changes what Aegis counts; Windows is not touched.</summary>
    public void SetIgnored(string id, string title, bool ignore)
    {
        ErrorMessage = "";
        if (ignore)
        {
            if (_posture.Findings.FirstOrDefault(f => f.Id == id) is not { } finding || !SecurityPosture.CanIgnore(finding)) return;
            if (!Dialogs.Ask($"Ignore \"{title}\"?\n\nUse this only if you need it this way (for example, you use Remote Desktop on purpose). " +
                             "It will still be shown, but it will no longer lower your score or appear in \"Fix these first\". " +
                             "You can stop ignoring it at any time.", "Ignore this item?"))
                return;
        }

        bool saved = ignore ? _history.Ignore(id) : _history.StopIgnoring(id);
        if (!saved) { ErrorMessage = "That choice could not be saved. Check that Aegis SDS can write to its data folder."; return; }

        Refresh();
        StatusMessage = ignore ? $"\"{title}\" is now ignored." : $"\"{title}\" counts again.";
        _app.Write(ActivityCategory.Dashboard, ignore ? "dashboard.ignored" : "dashboard.unignored",
            ignore ? $"Chose to ignore \"{title}\" on the Security Dashboard." : $"Stopped ignoring \"{title}\" on the Security Dashboard.",
            ignore ? ActivitySeverity.Warning : ActivitySeverity.Info);
    }

    private void Refresh()
    {
        _posture = Build();
        RebuildRows();
        Raise(nameof(LatestResult));
        Raise(nameof(HasScore));
        Raise(nameof(NoScoreYet));
        Raise(nameof(ScoreText));
        Raise(nameof(RatingText));
        Raise(nameof(RatingColor));
        Raise(nameof(Headline));
        Raise(nameof(Summary));
        Raise(nameof(ScannedAtText));
        Raise(nameof(HasUnchecked));
        Raise(nameof(IgnoredNote));
        Raise(nameof(RunLabel));
        Raise(nameof(TopActions));
        Raise(nameof(HasActions));
        Raise(nameof(NothingToFix));
        Raise(nameof(HasMoreActions));
        Raise(nameof(MoreText));
        Raise(nameof(ShowVaultHintOnly));
        Raise(nameof(Groups));
        Raise(nameof(VaultStatus));
        RaiseHistory();
    }
}
