using System.IO;
using System.Net.Http;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Malware;

namespace AegisSDS.App.ViewModels;

/// <summary>One line of the engine list: icon + word + colour, never colour alone.</summary>
public sealed class VendorRowViewModel
{
    public VendorRowViewModel(VendorResult vendor)
    {
        Engine = vendor.Engine;
        Detection = vendor.Detection ?? "";
        StatusText = ScanAdvice.CategoryWord(vendor.Category);
        (Glyph, Color) = vendor.Category switch
        {
            VendorCategory.Malicious => ("\uEA39", SeverityDisplay.Color(ActivitySeverity.Error)),
            VendorCategory.Suspicious => ("\uE7BA", SeverityDisplay.Color(ActivitySeverity.Warning)),
            VendorCategory.Harmless or VendorCategory.Undetected => ("\uE73E", SeverityDisplay.Color(ActivitySeverity.Success)),
            _ => ("\uE711", SeverityDisplay.Color(ActivitySeverity.Info)),
        };
        Version = vendor.EngineVersion ?? "";
        Updated = vendor.EngineUpdated?.ToString("d MMM yyyy") ?? "";
        IsFlagged = vendor.IsFlagged;
        HasDetection = Detection.Length > 0;
    }

    public string Engine { get; }
    public string StatusText { get; }
    public string Glyph { get; }
    public string Color { get; }
    public string Detection { get; }
    public string Version { get; }
    public string Updated { get; }
    public bool IsFlagged { get; }
    public bool HasDetection { get; }
}

/// <summary>A label and a value, for the file facts.</summary>
public sealed record FactRow(string Label, string Value);

/// <summary>
/// "Check a file": fingerprints a file on this PC and asks VirusTotal about the fingerprint.
/// The file itself is never uploaded.
/// </summary>
public sealed class FileCheckViewModel : ViewModelBase
{
    // One shared connection helper for the life of the app, as Microsoft recommends.
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };
    private readonly AppServices _app;
    private readonly FileCheckService _service;

    private bool _keyConfigured;
    private string _filePath = "";
    private bool _busy;
    private CancellationTokenSource? _cts;
    private double _progressFraction;
    private string _progressText = "";
    private string _errorMessage = "";
    private string _keyMessage = "";
    private FileCheckResult? _result;
    private DateTime _checkedAt;
    private bool _showDetailed;
    private string _vendorSearch = "";
    private VendorSort _vendorSort = VendorSort.WorstFirst;
    private string _exportMessage = "";

    public FileCheckViewModel(AppServices app)
    {
        _app = app;
        _service = new FileCheckService(new VirusTotalClient(Http), () => _app.ApiKeys.Load());
        _keyConfigured = _app.ApiKeys.HasKey;

        // The key can also be added or removed on the Settings page.
        _app.ApiKeys.Changed += (_, _) =>
        {
            KeyConfigured = _app.ApiKeys.HasKey;
            if (!KeyConfigured) ClearFile();
        };
    }

    /// <summary>Set by the main window so the page can link to Settings.</summary>
    public Action? OpenSettings { get; set; }

    // ----- The VirusTotal key -----

    public bool KeyConfigured
    {
        get => _keyConfigured;
        private set { if (Set(ref _keyConfigured, value)) Raise(nameof(NeedsKey)); }
    }
    public bool NeedsKey => !_keyConfigured;

    public string KeyMessage { get => _keyMessage; private set => Set(ref _keyMessage, value); }

    public void SaveKey(string key)
    {
        KeyMessage = _app.ApiKeys.Save(key) ?? "";
    }

    public void RemoveKey() => _app.ApiKeys.Remove();

    // ----- The file -----

    public bool HasFile => _filePath.Length > 0;
    public string FileName => Path.GetFileName(_filePath);
    public string FilePath => _filePath;

    public string SizeText
    {
        get
        {
            if (!HasFile || !File.Exists(_filePath)) return "";
            return FormatSize(new FileInfo(_filePath).Length);
        }
    }

    public void SetFile(string path)
    {
        ErrorMessage = "";
        ClearResult();

        if (!File.Exists(path))
        {
            ErrorMessage = "Please choose a file, not a folder.";
            return;
        }

        _filePath = path;
        RaiseFileChanged();
    }

    public void ClearFile()
    {
        _filePath = "";
        ErrorMessage = "";
        ClearResult();
        RaiseFileChanged();
    }

    // ----- Running a check -----

    public bool IsBusy
    {
        get => _busy;
        private set { if (Set(ref _busy, value)) Raise(nameof(IsNotBusy)); }
    }
    public bool IsNotBusy => !_busy;

    /// <summary>Stops a check, including the wait for the free limit. Nothing is sent after it.</summary>
    public RelayCommand CancelCommand => _cancel ??= new RelayCommand(_ => _cts?.Cancel(), _ => _busy);
    private RelayCommand? _cancel;

    public double ProgressFraction { get => _progressFraction; private set => Set(ref _progressFraction, value); }
    public string ProgressText { get => _progressText; private set => Set(ref _progressText, value); }
    public string ErrorMessage { get => _errorMessage; private set => Set(ref _errorMessage, value); }

    public async Task CheckAsync()
    {
        if (IsBusy) return;

        ErrorMessage = "";
        ClearResult();

        if (!HasFile)
        {
            ErrorMessage = "Choose a file first.";
            return;
        }

        IsBusy = true;
        System.Windows.Input.CommandManager.InvalidateRequerySuggested();
        _cts = new CancellationTokenSource();
        ProgressFraction = 0;
        ProgressText = "Reading the file on this PC...";

        var progress = new Progress<FileCheckProgress>(p =>
        {
            if (p.Stage == FileCheckStage.ReadingFile)
            {
                ProgressFraction = p.Fraction;
                ProgressText = "Reading the file on this PC...";
            }
            else if (p.Stage == FileCheckStage.WaitingForLimit)
            {
                ProgressFraction = p.Fraction;
                ProgressText = $"The free VirusTotal key allows 4 checks a minute, and that limit was reached. " +
                               $"Trying again in {p.SecondsLeft} s (wait {p.Attempt} of {RateLimitPolicy.MaxWaits}). You can cancel.";
            }
            else
            {
                ProgressFraction = 1;
                ProgressText = "Asking VirusTotal about the file's fingerprint...";
            }
        });

        try
        {
            _result = await _service.CheckAsync(_filePath, progress, _cts.Token);
            _checkedAt = DateTime.Now;
            BuildChips();
            RaiseResultChanged();

            var r = _result.Reputation;
            (string verdict, ActivitySeverity severity) = r.Verdict switch
            {
                Verdict.Clean => ("no security vendor flagged it", ActivitySeverity.Success),
                Verdict.Suspicious => ($"{r.Flagged} of {r.EnginesChecked} vendors flagged it (suspicious)", ActivitySeverity.Warning),
                Verdict.Malicious => ($"{r.Flagged} of {r.EnginesChecked} vendors flagged it as malware", ActivitySeverity.Security),
                _ => ("VirusTotal has never seen it (not the same as safe)", ActivitySeverity.Info),
            };
            _app.Write(ActivityCategory.Scanner, "scanner.check.done",
                $"Checked {_app.LogName(_filePath)}: {verdict}. Only the fingerprint was sent.", severity);
        }
        catch (VirusTotalException ex)
        {
            _app.Write(ActivityCategory.Scanner, "scanner.check.error." + ex.Kind.ToString().ToLowerInvariant(),
                $"File check could not finish: {ex.Kind switch
                {
                    VirusTotalError.InvalidKey => "VirusTotal did not accept the key",
                    VirusTotalError.RateLimited => "the free VirusTotal limit was reached",
                    VirusTotalError.Offline => "no internet connection",
                    VirusTotalError.Timeout => "VirusTotal did not answer in time",
                    _ => "VirusTotal returned an error",
                }}.", ActivitySeverity.Error);
            ErrorMessage = ex.Kind switch
            {
                VirusTotalError.InvalidKey => "VirusTotal did not accept your key. Check that it was copied in full, or remove it and add it again.",
                VirusTotalError.RateLimited when ex.DailyLimitLikely =>
                    "VirusTotal still says the limit is used up after waiting, so the daily limit (500 checks a day on a free key) is probably reached. Try again tomorrow.",
                VirusTotalError.RateLimited => "You have used up the free VirusTotal limit (4 checks a minute, 500 a day). Wait a minute and try again.",
                VirusTotalError.Offline => "Could not reach VirusTotal. Check your internet connection and try again.",
                VirusTotalError.Timeout => "VirusTotal took too long to answer. Try again in a moment.",
                _ => ex.Message,
            };
        }
        catch (OperationCanceledException)
        {
            ErrorMessage = "Check cancelled. Nothing more was sent to VirusTotal.";
            _app.Write(ActivityCategory.Scanner, "scanner.check.cancelled", "A file check was cancelled.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = "The file could not be read: " + ex.Message;
            _app.Write(ActivityCategory.Scanner, "scanner.check.failed",
                $"File check of {_app.LogName(_filePath)} failed: the file could not be read.", ActivitySeverity.Error);
        }
        catch (Exception ex)
        {
            ErrorMessage = "The check could not finish: " + ex.Message;
            _app.Write(ActivityCategory.Scanner, "scanner.check.failed",
                $"File check failed ({ex.GetType().Name}).", ActivitySeverity.Error);
        }
        finally
        {
            IsBusy = false;
            _cts?.Dispose();
            _cts = null;
            System.Windows.Input.CommandManager.InvalidateRequerySuggested();
        }
    }

    // ----- Simple view: the answer, in plain language -----

    public bool HasResult => _result is not null;
    private FileReputation? Rep => _result?.Reputation;

    public string Fingerprint => _result?.Sha256 ?? "";
    public string Headline => Rep is { } r ? ScanAdvice.Headline(r.Verdict) : "";
    public string CountLine => Rep is { } r ? ScanAdvice.CountLine(r) : "";
    public string Meaning => Rep is { } r ? ScanAdvice.Meaning(r) : "";
    public IReadOnlyList<string> WhatToDo => Rep is { } r ? ScanAdvice.WhatToDo(r.Verdict) : Array.Empty<string>();
    public string ThreatText => Rep is { } r ? ScanAdvice.MainThreat(r) ?? "" : "";

    public string VerdictLabel => Rep?.Verdict switch
    {
        Verdict.Clean => "Clean",
        Verdict.Suspicious => "Suspicious",
        Verdict.Malicious => "Harmful",
        Verdict.NotKnown => "Not known (not the same as safe)",
        _ => "",
    };

    public string VerdictColor => Rep?.Verdict switch
    {
        Verdict.Clean => SeverityDisplay.Color(ActivitySeverity.Success),
        Verdict.Suspicious => SeverityDisplay.Color(ActivitySeverity.Warning),
        Verdict.Malicious => SeverityDisplay.Color(ActivitySeverity.Error),
        _ => SeverityDisplay.Color(ActivitySeverity.Info),
    };

    public string VerdictGlyph => Rep?.Verdict switch
    {
        Verdict.Clean => "\uE73E",
        Verdict.Suspicious => "\uE7BA",
        Verdict.Malicious => "\uEA39",
        _ => "\uE9CE",
    };

    // The stacked bar: harmful / suspicious / clean / could not check. Widths are proportional.
    public bool HasBar => Rep is { } r && r.EnginesChecked + r.NotChecked > 0;
    public System.Windows.GridLength BarMalicious => Star(Rep?.Malicious);
    public System.Windows.GridLength BarSuspicious => Star(Rep?.Suspicious);
    public System.Windows.GridLength BarClean => Star(Rep is { } r ? r.Harmless + r.Undetected : 0);
    public System.Windows.GridLength BarNotChecked => Star(Rep?.NotChecked);
    public string BarLegend => Rep is { } r
        ? $"{r.Malicious} harmful  ·  {r.Suspicious} suspicious  ·  {r.Harmless + r.Undetected} clean  ·  {r.NotChecked} could not check"
        : "";
    public string ColorMalicious => SeverityDisplay.Color(ActivitySeverity.Error);
    public string ColorSuspicious => SeverityDisplay.Color(ActivitySeverity.Warning);
    public string ColorClean => SeverityDisplay.Color(ActivitySeverity.Success);

    private static System.Windows.GridLength Star(int? n) =>
        new(Math.Max(0, n ?? 0), System.Windows.GridUnitType.Star);

    /// <summary>The first few engines that flagged it, with their name for the threat.</summary>
    public IReadOnlyList<VendorRowViewModel> TopFlagged => (Rep?.Vendors ?? Array.Empty<VendorResult>())
        .Where(v => v.IsFlagged).OrderBy(v => v.Category).Take(5).Select(v => new VendorRowViewModel(v)).ToList();
    public bool HasTopFlagged => TopFlagged.Count > 0;

    /// <summary>Simple view: type, size, first seen, times sent in.</summary>
    public IReadOnlyList<FactRow> SimpleFacts
    {
        get
        {
            if (_result is null) return Array.Empty<FactRow>();
            var list = new List<FactRow> { new("Size", FormatSize(_result.SizeBytes)) };
            foreach (var (label, value) in ScanReport.Facts(_result.Reputation))
                if (label is "Type" or "First seen by VirusTotal" or "Times sent to VirusTotal")
                    list.Add(new FactRow(label, value));
            return list;
        }
    }

    // ----- Detailed view -----

    public bool ShowDetailed
    {
        get => _showDetailed;
        set { if (Set(ref _showDetailed, value)) Raise(nameof(DetailedToggleText)); }
    }
    public string DetailedToggleText => _showDetailed ? "Hide the detailed view" : "Show the detailed view (every engine)";
    public void ToggleDetailed() => ShowDetailed = !ShowDetailed;

    public bool HasVendors => (Rep?.Vendors?.Count ?? 0) > 0;
    public string EngineListNote => ScanAdvice.EngineListNote;

    public IReadOnlyList<FilterChipViewModel> FilterChips { get; private set; } = Array.Empty<FilterChipViewModel>();
    public IReadOnlyList<FilterChipViewModel> SortChips { get; private set; } = Array.Empty<FilterChipViewModel>();

    public string VendorSearch
    {
        get => _vendorSearch;
        set { if (Set(ref _vendorSearch, value)) RaiseVendors(); }
    }

    public IReadOnlyList<VendorRowViewModel> VendorRows
    {
        get
        {
            var filter = FilterChips.FirstOrDefault(c => c.IsSelected)?.Value as VendorFilter? ?? VendorFilter.All;
            return VendorList.Apply(Rep?.Vendors ?? Array.Empty<VendorResult>(), filter, _vendorSearch, _vendorSort)
                .Select(v => new VendorRowViewModel(v)).ToList();
        }
    }
    public bool NoVendorMatch => HasVendors && VendorRows.Count == 0;

    /// <summary>Everything else VirusTotal said: categories, families, tags, signature, names, votes.</summary>
    public IReadOnlyList<FactRow> AllFacts => Rep is { } r
        ? ScanReport.Facts(r).Select(f => new FactRow(f.Label, f.Value)).ToList()
        : Array.Empty<FactRow>();

    private void BuildChips()
    {
        var vendors = Rep?.Vendors ?? Array.Empty<VendorResult>();
        var filters = new List<FilterChipViewModel>();
        void PickFilter(FilterChipViewModel chosen) { foreach (var c in filters) c.IsSelected = ReferenceEquals(c, chosen); RaiseVendors(); }
        foreach (var (label, f) in new[] { ("All", VendorFilter.All), ("Flagged", VendorFilter.Flagged), ("Suspicious", VendorFilter.Suspicious),
                                           ("Clean", VendorFilter.Clean), ("Could not check", VendorFilter.DidNotCheck) })
            filters.Add(new FilterChipViewModel($"{label} ({VendorList.Count(vendors, f)})", f, PickFilter));
        filters[0].IsSelected = true;
        FilterChips = filters;

        var sorts = new List<FilterChipViewModel>();
        void PickSort(FilterChipViewModel chosen)
        {
            foreach (var c in sorts) c.IsSelected = ReferenceEquals(c, chosen);
            _vendorSort = (VendorSort)chosen.Value!;
            RaiseVendors();
        }
        sorts.Add(new FilterChipViewModel("Worst first", VendorSort.WorstFirst, PickSort) { IsSelected = true });
        sorts.Add(new FilterChipViewModel("Engine name A-Z", VendorSort.EngineName, PickSort));
        SortChips = sorts;
        _vendorSort = VendorSort.WorstFirst;
        _vendorSearch = "";
    }

    private void RaiseVendors()
    {
        Raise(nameof(VendorRows));
        Raise(nameof(NoVendorMatch));
    }

    // ----- Links and exports -----

    public string ReportUrl => Rep?.ReportUrl ?? "";
    public bool CanOpenReport => Rep is { Verdict: not Verdict.NotKnown };
    public string Attribution => ScanAdvice.Attribution;

    public string ExportMessage { get => _exportMessage; private set => Set(ref _exportMessage, value); }

    public string? SummaryText => _result is null ? null : ScanReport.ToText(_result, _checkedAt);

    public void CopyFingerprint()
    {
        if (Fingerprint.Length == 0) return;
        ExportMessage = TrySetClipboard(Fingerprint) ? "Fingerprint copied." : "Could not copy: another program is using the clipboard.";
    }

    public void CopySummary()
    {
        if (SummaryText is not string text) return;
        ExportMessage = TrySetClipboard(text) ? "Summary copied. You can paste it into an email or a chat." : "Could not copy: another program is using the clipboard.";
    }

    /// <summary>Saves the report. The format follows the file extension: .txt, .html or .json.</summary>
    public void SaveReport(string path)
    {
        if (_result is null) return;
        string ext = Path.GetExtension(path).ToLowerInvariant();
        string content = ext switch
        {
            ".html" or ".htm" => ScanReport.ToHtml(_result, _checkedAt),
            ".json" => ScanReport.ToJson(_result),
            _ => ScanReport.ToText(_result, _checkedAt),
        };
        try
        {
            File.WriteAllText(path, content, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: ext is ".txt"));
            ExportMessage = $"Report saved as {Path.GetFileName(path)}.";
            _app.Write(ActivityCategory.Scanner, "scanner.report.saved",
                $"File check report for {_app.LogName(_filePath)} saved ({ext.TrimStart('.').ToUpperInvariant()}).");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ExportMessage = "The report could not be saved: " + ex.Message;
        }
    }

    public string SuggestedReportName => $"File check - {Path.GetFileNameWithoutExtension(_filePath)} - {_checkedAt:yyyy-MM-dd}";

    private static bool TrySetClipboard(string text)
    {
        try
        {
            System.Windows.Clipboard.SetText(text);
            return true;
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            return false;
        }
    }

    // ----- Helpers -----

    private void ClearResult()
    {
        _result = null;
        _showDetailed = false;
        ExportMessage = "";
        FilterChips = Array.Empty<FilterChipViewModel>();
        SortChips = Array.Empty<FilterChipViewModel>();
        RaiseResultChanged();
    }

    private void RaiseFileChanged()
    {
        Raise(nameof(FilePath));
        Raise(nameof(FileName));
        Raise(nameof(HasFile));
        Raise(nameof(SizeText));
    }

    private void RaiseResultChanged()
    {
        foreach (string name in new[]
        {
            nameof(HasResult), nameof(Fingerprint), nameof(Headline), nameof(CountLine), nameof(Meaning), nameof(WhatToDo),
            nameof(ThreatText), nameof(VerdictLabel), nameof(VerdictColor), nameof(VerdictGlyph), nameof(HasBar),
            nameof(BarMalicious), nameof(BarSuspicious), nameof(BarClean), nameof(BarNotChecked), nameof(BarLegend),
            nameof(TopFlagged), nameof(HasTopFlagged), nameof(SimpleFacts), nameof(ShowDetailed), nameof(DetailedToggleText),
            nameof(HasVendors), nameof(FilterChips), nameof(SortChips), nameof(VendorSearch), nameof(VendorRows),
            nameof(NoVendorMatch), nameof(AllFacts), nameof(ReportUrl), nameof(CanOpenReport), nameof(SummaryText),
        })
            Raise(name);
    }

    private static string FormatSize(long bytes)
    {
        string[] units = { "bytes", "KB", "MB", "GB", "TB" };
        double size = bytes;
        int unit = 0;
        while (size >= 1024 && unit < units.Length - 1)
        {
            size /= 1024;
            unit++;
        }
        return unit == 0 ? $"{bytes} bytes" : $"{size:0.#} {units[unit]}";
    }
}
