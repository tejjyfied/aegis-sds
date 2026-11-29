using System.IO;
using System.Net.Http;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Malware;

namespace AegisSDS.App.ViewModels;

/// <summary>One line of the full report: a security vendor and what it said.</summary>
public sealed class VendorRowViewModel
{
    public VendorRowViewModel(VendorResult vendor)
    {
        Engine = vendor.Engine;
        Detection = vendor.Detection ?? "";
        (StatusText, Color) = vendor.Category switch
        {
            VendorCategory.Malicious => ("Malware", "#F2616B"),
            VendorCategory.Suspicious => ("Suspicious", "#F2B84B"),
            VendorCategory.Harmless or VendorCategory.Undetected => ("Clean", "#8B93A5"),
            VendorCategory.Unsupported => ("Cannot scan this type", "#8B93A5"),
            _ => ("No answer", "#8B93A5"),
        };
        IsFlagged = vendor.Category is VendorCategory.Malicious or VendorCategory.Suspicious;
        HasDetection = IsFlagged && Detection.Length > 0;
    }

    public string Engine { get; }
    public string StatusText { get; }
    public string Color { get; }
    public string Detection { get; }
    public bool IsFlagged { get; }
    public bool HasDetection { get; }
}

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
    private double _progressFraction;
    private string _progressText = "";
    private string _errorMessage = "";
    private string _keyMessage = "";
    private FileCheckResult? _result;
    private bool _showAllVendors;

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
        ProgressFraction = 0;
        ProgressText = "Reading the file on this PC...";

        var progress = new Progress<FileCheckProgress>(p =>
        {
            if (p.Stage == FileCheckStage.ReadingFile)
            {
                ProgressFraction = p.Fraction;
                ProgressText = "Reading the file on this PC...";
            }
            else
            {
                ProgressFraction = 1;
                ProgressText = "Asking VirusTotal about the file's fingerprint...";
            }
        });

        try
        {
            _result = await _service.CheckAsync(_filePath, progress);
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
                VirusTotalError.RateLimited => "You have used up the free VirusTotal limit (4 checks a minute, 500 a day). Wait a minute and try again.",
                VirusTotalError.Offline => "Could not reach VirusTotal. Check your internet connection and try again.",
                VirusTotalError.Timeout => "VirusTotal took too long to answer. Try again in a moment.",
                _ => ex.Message,
            };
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
        }
    }

    // ----- The answer, in plain language -----

    public bool HasResult => _result is not null;
    public string Fingerprint => _result?.Sha256 ?? "";

    // ----- The full report, in the app -----

    private IReadOnlyList<VendorResult> AllVendors => _result?.Reputation.Vendors ?? Array.Empty<VendorResult>();
    private bool AnyFlagged => AllVendors.Any(v => v.Category is VendorCategory.Malicious or VendorCategory.Suspicious);

    public bool HasVendors => AllVendors.Count > 0;

    /// <summary>By default only the vendors that flagged the file. The person can open the full list.</summary>
    public IReadOnlyList<VendorRowViewModel> VisibleVendors => AllVendors
        .Select(v => new VendorRowViewModel(v))
        .Where(r => _showAllVendors || r.IsFlagged)
        .ToList();

    public bool NoneFlaggedNote => HasVendors && !AnyFlagged && !_showAllVendors;

    public string VendorsToggleText => _showAllVendors
        ? (AnyFlagged ? "Show only the vendors that flagged it" : "Hide the list")
        : $"Show all {AllVendors.Count} vendors";

    public void ToggleVendors()
    {
        _showAllVendors = !_showAllVendors;
        Raise(nameof(VisibleVendors));
        Raise(nameof(NoneFlaggedNote));
        Raise(nameof(VendorsToggleText));
    }

    /// <summary>File type, when VirusTotal first saw it and how often it has been sent in.</summary>
    public string DetailsText
    {
        get
        {
            var r = _result?.Reputation;
            if (r is null) return "";

            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(r.FileType)) parts.Add("Type: " + r.FileType);
            if (r.FirstSeen is { } first) parts.Add($"First seen by VirusTotal: {first.LocalDateTime:d MMM yyyy}");
            if (r.TimesSubmitted is { } times) parts.Add(times == 1 ? "Sent in once" : $"Sent in {times:N0} times");
            return string.Join("  ·  ", parts);
        }
    }

    /// <summary>Other names this same file has been seen under.</summary>
    public string NamesText
    {
        get
        {
            var names = _result?.Reputation.KnownNames;
            return names is { Count: > 0 } ? "Also seen as: " + string.Join(", ", names) : "";
        }
    }
    public string ReportUrl => _result?.Reputation.ReportUrl ?? "";
    public bool CanOpenReport => _result is { Reputation.Verdict: not Verdict.NotKnown };

    public string Headline => _result?.Reputation.Verdict switch
    {
        Verdict.Clean => "No security vendor flagged this file",
        Verdict.Suspicious => "A few security vendors flagged this file",
        Verdict.Malicious => "This file is very likely malware",
        Verdict.NotKnown => "VirusTotal has never seen this file",
        _ => "",
    };

    public string Detail
    {
        get
        {
            var r = _result?.Reputation;
            if (r is null) return "";
            return r.Verdict switch
            {
                Verdict.Clean => $"{r.EnginesChecked} security vendors checked it and none found a problem.",
                Verdict.Suspicious => $"{r.Flagged} of {r.EnginesChecked} vendors flagged it. This can be a false alarm, but do not open it unless you trust where it came from.",
                Verdict.Malicious => $"{r.Flagged} of {r.EnginesChecked} vendors flagged it. Do not open it. Delete it, and if you already ran it, run a full antivirus scan.",
                _ => "That does not mean it is safe. If you did not expect this file, or you do not trust who sent it, do not open it.",
            };
        }
    }

    public string Caveat => _result?.Reputation.Verdict switch
    {
        Verdict.Clean => "No detections is a good sign, not a guarantee. Brand-new malware can go unnoticed for days.",
        Verdict.NotKnown => "You can upload the file yourself on the VirusTotal website, but be careful: files uploaded there are shared with security companies. Never upload anything private.",
        _ => "",
    };

    public string ThreatText => string.IsNullOrWhiteSpace(_result?.Reputation.ThreatLabel)
        ? ""
        : "Most likely type: " + _result!.Reputation.ThreatLabel;

    public string LastAnalysedText => _result?.Reputation.LastAnalysed is { } analysed
        ? $"VirusTotal last checked this file on {analysed.LocalDateTime:d MMM yyyy}."
        : "";

    public string VerdictColor => _result?.Reputation.Verdict switch
    {
        Verdict.Clean => "#22C58B",
        Verdict.Suspicious => "#F2B84B",
        Verdict.Malicious => "#F2616B",
        _ => "#8B93A5",
    };

    public string VerdictGlyph => _result?.Reputation.Verdict switch
    {
        Verdict.Clean => "",
        Verdict.Suspicious => "",
        Verdict.Malicious => "",
        _ => "",
    };

    // ----- Helpers -----

    private void ClearResult()
    {
        _result = null;
        _showAllVendors = false;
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
        Raise(nameof(HasResult));
        Raise(nameof(Fingerprint));
        Raise(nameof(HasVendors));
        Raise(nameof(VisibleVendors));
        Raise(nameof(NoneFlaggedNote));
        Raise(nameof(VendorsToggleText));
        Raise(nameof(DetailsText));
        Raise(nameof(NamesText));
        Raise(nameof(ReportUrl));
        Raise(nameof(CanOpenReport));
        Raise(nameof(Headline));
        Raise(nameof(Detail));
        Raise(nameof(Caveat));
        Raise(nameof(ThreatText));
        Raise(nameof(LastAnalysedText));
        Raise(nameof(VerdictColor));
        Raise(nameof(VerdictGlyph));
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
