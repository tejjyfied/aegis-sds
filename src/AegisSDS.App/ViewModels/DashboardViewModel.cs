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
/// The Security Dashboard: one score and one to-do list built from the latest scan and the state of the vault.
/// It does not scan by itself on start-up. The person chooses when to run one.
/// </summary>
public sealed class DashboardViewModel : ViewModelBase
{
    private const int TopActionCount = 5;

    private readonly ScannerViewModel _scanner;
    private readonly VaultViewModel _vault;
    private SecurityPosture _posture;

    public DashboardViewModel(ScannerViewModel scanner, VaultViewModel vault)
    {
        _scanner = scanner;
        _vault = vault;
        _posture = Build();

        _scanner.ScanCompleted += (_, _) => Refresh();
        _scanner.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(ScannerViewModel.IsScanning))
            {
                Raise(nameof(IsScanning));
                Raise(nameof(IsNotScanning));
                Raise(nameof(RunLabel));
            }
            else if (e.PropertyName is nameof(ScannerViewModel.ProgressFraction)) Raise(nameof(ProgressFraction));
            else if (e.PropertyName is nameof(ScannerViewModel.ProgressText)) Raise(nameof(ProgressText));
        };
        _vault.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(VaultViewModel.State)) Refresh();
        };
        _vault.Entries.CollectionChanged += (_, _) => Raise(nameof(VaultStatus));
    }

    public RelayCommand ScanCommand => _scanner.ScanCommand;

    // ----- Scanning -----

    public bool IsScanning => _scanner.IsScanning;
    public bool IsNotScanning => _scanner.IsNotScanning;
    public double ProgressFraction => _scanner.ProgressFraction;
    public string ProgressText => _scanner.ProgressText;
    public string RunLabel => IsScanning ? "Scanning..." : HasScore ? "Scan again" : "Run scan";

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
        _ => "Run a scan to get your score and a list of what to fix first.",
    };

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
            return more <= 0 ? "" : $"{more} more {(more == 1 ? "item" : "items")} in the Vulnerability Scanner.";
        }
    }

    /// <summary>Shown before any scan, when the only suggestion possible is the vault.</summary>
    public bool ShowVaultHintOnly => NoScoreYet && _posture.Actions.Count > 0;

    // ----- Modules -----

    public string VaultStatus => _vault.State switch
    {
        VaultState.Setup => "Not set up yet",
        VaultState.Locked => "Locked and ready",
        _ => _vault.Entries.Count == 1 ? "Unlocked, 1 saved login" : $"Unlocked, {_vault.Entries.Count} saved logins",
    };

    public string FilesStatus => "Ready. Choose any file to lock or open it.";

    public string ScannerStatus => _scanner.LatestResult is { } r
        ? $"Last scan at {r.StartedAt:HH:mm} on {r.StartedAt:d MMM yyyy}"
        : "No scan yet";

    // ----- Refresh -----

    private SecurityPosture Build() =>
        SecurityPosture.Build(_scanner.LatestResult, vaultCreated: _vault.State != VaultState.Setup);

    private void Refresh()
    {
        _posture = Build();
        Raise(nameof(HasScore));
        Raise(nameof(NoScoreYet));
        Raise(nameof(ScoreText));
        Raise(nameof(RatingText));
        Raise(nameof(RatingColor));
        Raise(nameof(Headline));
        Raise(nameof(RunLabel));
        Raise(nameof(TopActions));
        Raise(nameof(HasActions));
        Raise(nameof(NothingToFix));
        Raise(nameof(HasMoreActions));
        Raise(nameof(MoreText));
        Raise(nameof(ShowVaultHintOnly));
        Raise(nameof(VaultStatus));
        Raise(nameof(ScannerStatus));
    }
}
