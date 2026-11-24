using AegisSDS.Core.Scanning;

namespace AegisSDS.App.ViewModels;

public sealed class FindingViewModel
{
    public FindingViewModel(ScanFinding finding)
    {
        Title = finding.Title;
        Detail = finding.Detail;
        Recommendation = finding.Recommendation ?? "";
        (StatusLabel, Glyph, Color) = finding.Status switch
        {
            FindingStatus.Pass => ("Passed", "", "#22C58B"),
            FindingStatus.Warn => ("Warning", "", "#F2B84B"),
            FindingStatus.Fail => ("Problem", "", "#F2616B"),
            _ => ("Not checked", "", "#8B93A5"),
        };
    }

    public string Title { get; }
    public string Detail { get; }
    public string Recommendation { get; }
    public bool HasRecommendation => Recommendation.Length > 0;
    public string StatusLabel { get; }
    public string Glyph { get; }
    public string Color { get; }
}

public sealed class FindingGroupViewModel
{
    public FindingGroupViewModel(string category, IReadOnlyList<FindingViewModel> items)
    {
        Category = category;
        Items = items;
    }

    public string Category { get; }
    public IReadOnlyList<FindingViewModel> Items { get; }
}

public sealed class ScannerViewModel : ViewModelBase
{
    private readonly VulnerabilityScanner _scanner = new(new WindowsProbe());

    private bool _scanning;
    private double _progressFraction;
    private string _progressText = "";
    private string _errorMessage = "";
    private ScanResult? _result;
    private IReadOnlyList<FindingGroupViewModel> _groups = Array.Empty<FindingGroupViewModel>();

    public ScannerViewModel()
    {
        ScanCommand = new RelayCommand(async _ => await ScanAsync());
    }

    public RelayCommand ScanCommand { get; }

    /// <summary>Raised on the UI thread after every finished scan. The Security Dashboard listens to this.</summary>
    public event EventHandler<ScanResult>? ScanCompleted;

    public ScanResult? LatestResult => _result;

    // ----- Progress -----

    public bool IsScanning
    {
        get => _scanning;
        private set { if (Set(ref _scanning, value)) Raise(nameof(IsNotScanning)); }
    }
    public bool IsNotScanning => !_scanning;

    public double ProgressFraction { get => _progressFraction; private set => Set(ref _progressFraction, value); }
    public string ProgressText { get => _progressText; private set => Set(ref _progressText, value); }
    public string ErrorMessage { get => _errorMessage; private set => Set(ref _errorMessage, value); }

    // ----- Results -----

    public bool HasResult => _result is not null;
    public bool NoResultYet => _result is null;
    public IReadOnlyList<FindingGroupViewModel> Groups { get => _groups; private set => Set(ref _groups, value); }

    public string ScoreText => _result?.Score?.ToString() ?? "–";

    public string RatingText => RatingDisplay.Text(_result?.Rating);

    public string RatingColor => RatingDisplay.Color(_result?.Rating);

    public string Summary
    {
        get
        {
            if (_result is null) return "";
            int pass = _result.Count(FindingStatus.Pass);
            int warn = _result.Count(FindingStatus.Warn);
            int fail = _result.Count(FindingStatus.Fail);
            int unknown = _result.Count(FindingStatus.Unknown);

            var parts = new List<string> { $"{pass} passed" };
            if (warn > 0) parts.Add(warn == 1 ? "1 warning" : $"{warn} warnings");
            if (fail > 0) parts.Add(fail == 1 ? "1 problem" : $"{fail} problems");
            if (unknown > 0) parts.Add($"{unknown} not checked");
            return string.Join("  ·  ", parts);
        }
    }

    public bool HasUnchecked => _result is not null && _result.Count(FindingStatus.Unknown) > 0;

    public string ScannedAtText => _result is null
        ? ""
        : $"Scanned at {_result.StartedAt:HH:mm} on {_result.StartedAt:d MMM yyyy} (took {_result.Duration.TotalSeconds:0.0} seconds)";

    // ----- Running a scan -----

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
            var result = await _scanner.ScanAsync(progress);
            Apply(result);
            ScanCompleted?.Invoke(this, result);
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

    private void Apply(ScanResult result)
    {
        _result = result;

        // Problems first inside each group, so the thing to fix is never at the bottom.
        Groups = result.Findings
            .GroupBy(f => f.Category)
            .Select(g => new FindingGroupViewModel(
                g.Key,
                g.OrderBy(f => Severity(f.Status)).Select(f => new FindingViewModel(f)).ToList()))
            .ToList();

        Raise(nameof(LatestResult));
        Raise(nameof(HasResult));
        Raise(nameof(NoResultYet));
        Raise(nameof(ScoreText));
        Raise(nameof(RatingText));
        Raise(nameof(RatingColor));
        Raise(nameof(Summary));
        Raise(nameof(HasUnchecked));
        Raise(nameof(ScannedAtText));
    }

    private static int Severity(FindingStatus status) => status switch
    {
        FindingStatus.Fail => 0,
        FindingStatus.Warn => 1,
        FindingStatus.Unknown => 2,
        _ => 3,
    };
}
