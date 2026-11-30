using AegisSDS.Core.Scanning;

namespace AegisSDS.App.ViewModels;

/// <summary>What the Dashboard rows can ask the page to do. All of them only read or open a Windows page.</summary>
public interface IFindingHost
{
    void OpenLink(string title, string link);
    void CopyCommand(string title, string command);
    Task RecheckAsync(string id);
    void SetIgnored(string id, string title, bool ignore);
    bool CanIgnore(string id);
    bool IsBusy { get; }
}

/// <summary>Colour, icon and label for a status. Colour is never the only signal: there is always a word and an icon.</summary>
public static class StatusDisplay
{
    public static (string Label, string Glyph, string Color) For(FindingStatus status) => status switch
    {
        FindingStatus.Pass => ("Passed", "", "#22C58B"),
        FindingStatus.Warn => ("Warning", "", "#F2B84B"),
        FindingStatus.Fail => ("Problem", "", "#F2616B"),
        FindingStatus.Info => ("Info", "", "#5B9BF2"),
        _ => ("Not checked", "", "#8B93A5"),
    };
}

/// <summary>The "Why it matters / How to fix it" part of a row, shown when the person opens it.</summary>
public sealed class HelpViewModel : ViewModelBase
{
    private readonly IFindingHost _host;
    private readonly string _title;
    private readonly string _id;
    private bool _expanded;
    private bool _rechecking;

    public HelpViewModel(IFindingHost host, string id, string title, Guidance? guidance, bool canRecheck,
        bool canIgnore = false, bool isIgnored = false)
    {
        _host = host;
        _id = id;
        _title = title;
        CanIgnore = canIgnore && !isIgnored;
        IsIgnored = isIgnored;
        IgnoreCommand = new RelayCommand(_ => _host.SetIgnored(_id, _title, true), _ => !_host.IsBusy);
        StopIgnoringCommand = new RelayCommand(_ => _host.SetIgnored(_id, _title, false), _ => !_host.IsBusy);
        WhyItMatters = guidance?.WhyItMatters ?? "";
        Steps = (guidance?.Steps ?? Array.Empty<string>()).Select((s, i) => $"{i + 1}.  {s}").ToList();
        // A link is offered only if it is on the allowlist, so a bad entry can never launch anything else.
        Link = guidance?.Link is string l && GuidanceLinks.IsAllowed(l) ? l : "";
        LinkLabel = string.IsNullOrWhiteSpace(guidance?.LinkLabel) ? "Open the Windows page" : guidance!.LinkLabel!;
        PowerShell = guidance?.PowerShell ?? "";
        CanRecheck = canRecheck && id != "vault";

        ToggleCommand = new RelayCommand(_ => IsExpanded = !IsExpanded);
        OpenLinkCommand = new RelayCommand(_ => _host.OpenLink(_title, Link), _ => HasLink);
        CopyCommand = new RelayCommand(_ => _host.CopyCommand(_title, PowerShell), _ => HasPowerShell);
        RecheckCommand = new RelayCommand(async _ =>
        {
            Rechecking = true;
            try { await _host.RecheckAsync(_id); }
            finally { Rechecking = false; }
        }, _ => CanRecheck && !_rechecking && !_host.IsBusy);
    }

    public string WhyItMatters { get; }
    public bool HasWhy => WhyItMatters.Length > 0;
    public IReadOnlyList<string> Steps { get; }
    public bool HasSteps => Steps.Count > 0;
    public bool HasHelp => HasWhy || HasSteps;

    public string Link { get; }
    public bool HasLink => Link.Length > 0;
    public string LinkLabel { get; }

    public string PowerShell { get; }
    public bool HasPowerShell => PowerShell.Length > 0;

    public bool CanRecheck { get; }

    /// <summary>"I know about this" is offered (a warning or problem that is not one of the most important protections).</summary>
    public bool CanIgnore { get; }
    public bool IsIgnored { get; }
    public RelayCommand IgnoreCommand { get; }
    public RelayCommand StopIgnoringCommand { get; }

    public bool IsExpanded
    {
        get => _expanded;
        set { if (Set(ref _expanded, value)) Raise(nameof(ToggleText)); }
    }
    public string ToggleText => IsExpanded ? "Hide details" : "Why and how to fix";

    public bool Rechecking
    {
        get => _rechecking;
        private set { if (Set(ref _rechecking, value)) Raise(nameof(RecheckText)); }
    }
    public string RecheckText => Rechecking ? "Checking..." : "Re-check this";

    public RelayCommand ToggleCommand { get; }
    public RelayCommand OpenLinkCommand { get; }
    public RelayCommand CopyCommand { get; }
    public RelayCommand RecheckCommand { get; }
}

/// <summary>One row of the "All checks" list on the Security Dashboard.</summary>
public sealed class FindingViewModel
{
    public FindingViewModel(ScanFinding finding, IFindingHost host)
    {
        Id = finding.Id;
        Title = finding.Title;
        Detail = finding.Detail;
        Recommendation = finding.Recommendation ?? "";
        Items = finding.Items;
        (StatusLabel, Glyph, Color) = StatusDisplay.For(finding.Status);
        if (finding.Ignored)
        {
            // The real status stays in the words; the colour goes grey so it does not shout.
            StatusLabel += " (ignored)";
            Color = "#8B93A5";
        }
        Help = new HelpViewModel(host, finding.Id, finding.Title, finding.Guidance, canRecheck: true,
            canIgnore: AegisSDS.Core.Dashboard.SecurityPosture.CanIgnore(finding), isIgnored: finding.Ignored);
    }

    public string Id { get; }
    public string Title { get; }
    public string Detail { get; }
    public string Recommendation { get; }
    public bool HasRecommendation => Recommendation.Length > 0;
    public IReadOnlyList<string> Items { get; }
    public bool HasItems => Items.Count > 0;
    public string StatusLabel { get; private set; }
    public string Glyph { get; }
    public string Color { get; private set; }
    public HelpViewModel Help { get; }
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
