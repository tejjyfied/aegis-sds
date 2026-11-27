using AegisSDS.Core.Dashboard;
using AegisSDS.Core.Scanning;

namespace AegisSDS.App.ViewModels;

public sealed class ActionViewModel
{
    public ActionViewModel(RecommendedAction action)
    {
        Title = action.Title;
        Category = action.Category;
        Detail = action.Detail;
        Recommendation = action.Recommendation;
        PointsText = action.PointsGain > 0 ? $"+{action.PointsGain} points" : "";
        (StatusLabel, Glyph, Color) = action.Status == FindingStatus.Fail
            ? ("Problem", "", "#F2616B")
            : ("Warning", "", "#F2B84B");
    }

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
public sealed class DashboardViewModel : ViewModelBase
{
    private const int TopActionCount = 5;

    private readonly VulnerabilityScanner _scanner = new(new WindowsProbe());
    private readonly VaultViewModel _vault;

    private ScanResult? _scan;
    private SecurityPosture _posture;
    private bool _scanning;
    private double _progressFraction;
    private string _progressText = "";
    private string _errorMessage = "";

    public DashboardViewModel(VaultViewModel vault)
    {
        _vault = vault;
        _posture = Build();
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
    public string RunLabel => IsScanning ? "Scanning..." : HasScore ? "Scan again" : "Run scan";

    public async Task ScanAsync()
    {
        if (IsScanning) return;

        ErrorMessage = "";
        ProgressFraction = 0;
        ProgressText = "Starting...";
        IsScanning = true;

        var progress = new Progress<ScanProgress>(p =>
        {
            ProgressFraction = p.Total == 0 ? 0 : (double)p.Completed / p.Total;
            ProgressText = p.Completed >= p.Total ? "Finishing..." : "Checking: " + p.CurrentTitle;
        });

        try
        {
            _scan = await _scanner.ScanAsync(progress);
            Refresh();
        }
        catch (Exception ex)
        {
            ErrorMessage = "The scan could not finish: " + ex.Message;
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
            return string.Join("  ·  ", parts);
        }
    }

    public string ScannedAtText => _scan is null
        ? ""
        : $"Scanned at {_scan.StartedAt:HH:mm} on {_scan.StartedAt:d MMM yyyy} (took {_scan.Duration.TotalSeconds:0.0} seconds)";

    public bool HasUnchecked => HasScore && _posture.Findings.Any(f => f.Status == FindingStatus.Unknown);

    // ----- What to fix -----

    public IReadOnlyList<ActionViewModel> TopActions =>
        _posture.Actions.Take(TopActionCount).Select(a => new ActionViewModel(a)).ToList();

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
    public IReadOnlyList<FindingGroupViewModel> Groups => !HasScore
        ? Array.Empty<FindingGroupViewModel>()
        : _posture.Findings
            .GroupBy(f => f.Category)
            .Select(g => new FindingGroupViewModel(
                g.Key,
                g.OrderBy(f => Severity(f.Status)).Select(f => new FindingViewModel(f)).ToList()))
            .ToList();

    private static int Severity(FindingStatus status) => status switch
    {
        FindingStatus.Fail => 0,
        FindingStatus.Warn => 1,
        FindingStatus.Unknown => 2,
        _ => 3,
    };

    // ----- Modules -----

    public string VaultStatus => _vault.State switch
    {
        VaultState.Setup => "Not set up yet",
        VaultState.Locked => "Locked and ready",
        _ => _vault.Entries.Count == 1 ? "Unlocked, 1 saved login" : $"Unlocked, {_vault.Entries.Count} saved logins",
    };

    public string FilesStatus => "Ready. Choose any file to lock or open it.";

    public string ScannerStatus => "Ready. Check any file for malware.";

    // ----- Refresh -----

    private SecurityPosture Build() =>
        SecurityPosture.Build(_scan, vaultCreated: _vault.State != VaultState.Setup);

    private void Refresh()
    {
        _posture = Build();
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
        Raise(nameof(RunLabel));
        Raise(nameof(TopActions));
        Raise(nameof(HasActions));
        Raise(nameof(NothingToFix));
        Raise(nameof(HasMoreActions));
        Raise(nameof(MoreText));
        Raise(nameof(ShowVaultHintOnly));
        Raise(nameof(Groups));
        Raise(nameof(VaultStatus));
    }
}
