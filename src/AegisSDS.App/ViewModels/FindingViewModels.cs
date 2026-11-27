using AegisSDS.Core.Scanning;

namespace AegisSDS.App.ViewModels;

/// <summary>One row of the "All checks" list on the Security Dashboard.</summary>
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
