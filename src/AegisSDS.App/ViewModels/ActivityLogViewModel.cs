using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Windows;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using Microsoft.Win32;

namespace AegisSDS.App.ViewModels;

/// <summary>Words, icon and colour for each severity. Colour is never the only signal: there is always an icon and a label.</summary>
public static class SeverityDisplay
{
    public static string Label(ActivitySeverity s) => s switch
    {
        ActivitySeverity.Success => "Success",
        ActivitySeverity.Warning => "Warning",
        ActivitySeverity.Error => "Error",
        ActivitySeverity.Security => "Security",
        _ => "Info",
    };

    // Segoe MDL2 Assets: check mark, info, warning, error badge, shield.
    public static string Glyph(ActivitySeverity s) => s switch
    {
        ActivitySeverity.Success => "",
        ActivitySeverity.Warning => "",
        ActivitySeverity.Error => "",
        ActivitySeverity.Security => "",
        _ => "",
    };

    /// <summary>Darker shades on the light theme keep the text readable on white.</summary>
    public static string Color(ActivitySeverity s) => (s, ThemeService.IsLight) switch
    {
        (ActivitySeverity.Success, false) => "#22C58B",
        (ActivitySeverity.Success, true) => "#0F7F58",
        (ActivitySeverity.Warning, false) => "#F2B84B",
        (ActivitySeverity.Warning, true) => "#9A6500",
        (ActivitySeverity.Error, false) => "#F2616B",
        (ActivitySeverity.Error, true) => "#C9303A",
        (ActivitySeverity.Security, false) => "#FF4D5E",
        (ActivitySeverity.Security, true) => "#A8001A",
        (_, false) => "#7FA7D9",
        (_, true) => "#2F5E9E",
    };

    public static string Meaning(ActivitySeverity s) => s switch
    {
        ActivitySeverity.Success => "Something finished as planned.",
        ActivitySeverity.Warning => "Worth a look, for example a setting made less safe.",
        ActivitySeverity.Error => "Something did not work.",
        ActivitySeverity.Security => "Possible attempt to get in, for example a wrong master password.",
        _ => "Normal activity.",
    };
}

public sealed class SeverityLegendItem
{
    public SeverityLegendItem(ActivitySeverity s)
    {
        Label = SeverityDisplay.Label(s);
        Glyph = SeverityDisplay.Glyph(s);
        Color = SeverityDisplay.Color(s);
        Meaning = SeverityDisplay.Meaning(s);
    }

    public string Label { get; }
    public string Glyph { get; }
    public string Color { get; }
    public string Meaning { get; }
}

public sealed class ActivityItemViewModel
{
    public ActivityItemViewModel(ActivityEvent e)
    {
        Event = e;
        DateTime local = e.LocalTime;
        TimeText = local.ToString("HH:mm:ss");
        DayText = local.Date == DateTime.Today ? "Today"
            : local.Date == DateTime.Today.AddDays(-1) ? "Yesterday"
            : local.ToString("d MMM yyyy");
        SeverityLabel = SeverityDisplay.Label(e.Severity);
        Glyph = SeverityDisplay.Glyph(e.Severity);
        Color = SeverityDisplay.Color(e.Severity);
    }

    public ActivityEvent Event { get; }
    public string TimeText { get; }
    public string DayText { get; }
    public string SeverityLabel { get; }
    public string Glyph { get; }
    public string Color { get; }
    public string Category => Event.Category.ToString();
    public string Action => Event.Action;
    public string Message => Event.Message;
    public bool IsSecurity => Event.Severity == ActivitySeverity.Security;
}

/// <summary>A filter button. One per row is selected.</summary>
public sealed class FilterChipViewModel : ViewModelBase
{
    private bool _selected;

    public FilterChipViewModel(string label, object? value, Action<FilterChipViewModel> select)
    {
        Label = label;
        Value = value;
        SelectCommand = new RelayCommand(_ => select(this));
    }

    public string Label { get; }
    public object? Value { get; }
    public bool IsSelected { get => _selected; set => Set(ref _selected, value); }
    public string Hint => IsSelected ? "Selected" : "";
    public RelayCommand SelectCommand { get; }
}

/// <summary>
/// The Activity Log page: everything Aegis SDS did, newest first, with filters. It updates live while open.
/// It never holds passwords, vault entry details, file contents or full folder paths.
/// </summary>
public sealed class ActivityLogViewModel : ViewModelBase
{
    private const int PageLimit = 500; // the page is not virtualised, so keep it light; export gets everything

    private readonly AppServices _app;
    private string _search = "";
    private string _status = "";

    public ActivityLogViewModel(AppServices app)
    {
        _app = app;

        Periods = MakeRow(new (string, object?)[]
        {
            ("Today", 0), ("Last 7 days", 7), ("Last 30 days", 30), ("All time", null),
        }, defaultIndex: 2);
        Categories = MakeRow(new (string, object?)[] { ("All", null) }
            .Concat(Enum.GetValues<ActivityCategory>().Select(c => (c.ToString(), (object?)c))).ToArray(), 0);
        Severities = MakeRow(new (string, object?)[] { ("All", null) }
            .Concat(Enum.GetValues<ActivitySeverity>().Select(s => (SeverityDisplay.Label(s), (object?)s))).ToArray(), 0);

        Legend = new[] { ActivitySeverity.Success, ActivitySeverity.Info, ActivitySeverity.Warning, ActivitySeverity.Error, ActivitySeverity.Security }
            .Select(s => new SeverityLegendItem(s)).ToList();

        RefreshCommand = new RelayCommand(_ => Reload());
        ExportCommand = new RelayCommand(_ => Export());
        ClearCommand = new RelayCommand(_ => Clear());

        _app.Log.Written += (_, e) => OnUi(() => AddLive(e));
        _app.Log.Cleared += (_, _) => OnUi(Reload);

        Reload();
    }

    public ObservableCollection<ActivityItemViewModel> Entries { get; } = new();

    public IReadOnlyList<FilterChipViewModel> Periods { get; }
    public IReadOnlyList<FilterChipViewModel> Categories { get; }
    public IReadOnlyList<FilterChipViewModel> Severities { get; }
    public IReadOnlyList<SeverityLegendItem> Legend { get; }

    public string SearchText
    {
        get => _search;
        set { if (Set(ref _search, value)) Reload(); }
    }

    public string StatusMessage { get => _status; private set => Set(ref _status, value); }

    public string CountText => Entries.Count switch
    {
        0 => "",
        >= PageLimit => $"Showing the newest {PageLimit:N0} entries. Use the filters to narrow it down.",
        1 => "1 entry",
        int n => $"{n:N0} entries",
    };

    public bool IsEmpty => Entries.Count == 0;

    public RelayCommand RefreshCommand { get; }
    public RelayCommand ExportCommand { get; }
    public RelayCommand ClearCommand { get; }

    // ----- Loading -----

    public void Reload()
    {
        var events = _app.Log.Query(BuildQuery(PageLimit));
        Entries.Clear();
        foreach (var e in events) Entries.Add(new ActivityItemViewModel(e));
        Raise(nameof(CountText));
        Raise(nameof(IsEmpty));
    }

    private ActivityQuery BuildQuery(int limit)
    {
        int? days = Selected(Periods) as int?;
        return new ActivityQuery
        {
            // "Last 7 days" means today and the 6 days before it.
            FromUtc = days is int d ? DateTime.Today.AddDays(-Math.Max(0, d - 1)).ToUniversalTime() : null,
            Categories = Selected(Categories) is ActivityCategory c ? new HashSet<ActivityCategory> { c } : null,
            Severities = Selected(Severities) is ActivitySeverity s ? new HashSet<ActivitySeverity> { s } : null,
            Search = _search,
            Limit = limit,
        };
    }

    /// <summary>A new entry arrived while the page is open: show it if it fits the filters.</summary>
    private void AddLive(ActivityEvent e)
    {
        var q = BuildQuery(PageLimit);
        if (q.FromUtc is DateTime from && e.TimestampUtc < from) return;
        if (q.Categories is not null && !q.Categories.Contains(e.Category)) return;
        if (q.Severities is not null && !q.Severities.Contains(e.Severity)) return;
        if (!string.IsNullOrWhiteSpace(q.Search)
            && !e.Message.Contains(q.Search.Trim(), StringComparison.OrdinalIgnoreCase)
            && !e.Action.Contains(q.Search.Trim(), StringComparison.OrdinalIgnoreCase)) return;
        if (Entries.Any(x => x.Event.Id == e.Id)) return;

        Entries.Insert(0, new ActivityItemViewModel(e));
        while (Entries.Count > PageLimit) Entries.RemoveAt(Entries.Count - 1);
        Raise(nameof(CountText));
        Raise(nameof(IsEmpty));
    }

    // ----- Actions -----

    private void Export()
    {
        var dialog = new SaveFileDialog
        {
            Title = "Export the Activity Log",
            Filter = "CSV file (*.csv)|*.csv",
            FileName = $"AegisSDS-activity-{DateTime.Now:yyyy-MM-dd}.csv",
        };
        if (dialog.ShowDialog() != true) return;

        try
        {
            var events = _app.Log.Query(BuildQuery(1_000_000));
            using (var writer = new StreamWriter(dialog.FileName, false, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true)))
                ActivityLog.ExportCsv(events, writer);
            StatusMessage = $"Saved {events.Count:N0} entries to {Path.GetFileName(dialog.FileName)}.";
            _app.Write(ActivityCategory.App, "log.exported", $"The Activity Log was exported ({events.Count:N0} entries).");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusMessage = "The file could not be saved: " + ex.Message;
        }
    }

    private void Clear()
    {
        if (!Dialogs.Ask("Delete every entry in the Activity Log? This cannot be undone. A note that the log was cleared will be kept.",
                "Clear the Activity Log", MessageBoxImage.Warning)) return;
        _app.Log.Clear();
        StatusMessage = "The Activity Log was cleared.";
    }

    // ----- Helpers -----

    private IReadOnlyList<FilterChipViewModel> MakeRow((string Label, object? Value)[] items, int defaultIndex)
    {
        var chips = new List<FilterChipViewModel>();
        void Select(FilterChipViewModel chosen)
        {
            foreach (var c in chips) c.IsSelected = ReferenceEquals(c, chosen);
            Reload();
        }
        foreach (var (label, value) in items) chips.Add(new FilterChipViewModel(label, value, Select));
        chips[defaultIndex].IsSelected = true;
        return chips;
    }

    private static object? Selected(IReadOnlyList<FilterChipViewModel> row) => row.FirstOrDefault(c => c.IsSelected)?.Value;

    private static void OnUi(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null) return;
        if (dispatcher.CheckAccess()) action();
        else dispatcher.BeginInvoke(action);
    }
}
