namespace AegisSDS.Core.Scanning;

/// <summary>
/// Pass earns the full weight, Warn half, Fail nothing. Unknown ("Not checked": could not be read) and
/// Info (worth knowing, not scored) are left out of the score entirely.
/// </summary>
public enum FindingStatus { Pass, Warn, Fail, Unknown, Info }

/// <summary>What one check found, in plain language. <see cref="Items"/> lists specifics, such as open ports.</summary>
public sealed record CheckOutcome(FindingStatus Status, string Detail, string? Recommendation = null)
{
    public IReadOnlyList<string> Items { get; init; } = Array.Empty<string>();

    public static CheckOutcome Pass(string detail) => new(FindingStatus.Pass, detail);
    public static CheckOutcome Warn(string detail, string recommendation) => new(FindingStatus.Warn, detail, recommendation);
    public static CheckOutcome Fail(string detail, string recommendation) => new(FindingStatus.Fail, detail, recommendation);
    public static CheckOutcome Unknown(string detail) => new(FindingStatus.Unknown, detail);
    public static CheckOutcome Info(string detail, string? recommendation = null) => new(FindingStatus.Info, detail, recommendation);

    public CheckOutcome WithItems(IEnumerable<string> items) => this with { Items = items.ToList() };
}

/// <summary>
/// How to understand and fix a finding: why it matters (one or two sentences), numbered steps,
/// optionally a Windows page to open, and optionally a PowerShell command for advanced users.
/// The PowerShell command is only ever copied, never run by Aegis SDS.
/// </summary>
public sealed record Guidance(
    string WhyItMatters,
    IReadOnlyList<string> Steps,
    string? Link = null,
    string? LinkLabel = null,
    string? PowerShell = null);

/// <summary>One security check: what it is called, how much it matters, how to run it and how to fix it.</summary>
public sealed record SecurityCheck(
    string Id,
    string Category,
    string Title,
    int Weight,
    Func<ISystemProbe, CheckOutcome> Run,
    Guidance? Guidance = null);

/// <summary>A check together with its outcome.</summary>
public sealed record ScanFinding(
    string Id,
    string Category,
    string Title,
    int Weight,
    FindingStatus Status,
    string Detail,
    string? Recommendation,
    Guidance? Guidance = null)
{
    public IReadOnlyList<string> Items { get; init; } = Array.Empty<string>();

    /// <summary>The person chose "I know about this" for it. Shown, but left out of the score and the to-do list.</summary>
    public bool Ignored { get; init; }

    /// <summary>True when it counts towards the score.</summary>
    public bool IsScored => (Status is FindingStatus.Pass or FindingStatus.Warn or FindingStatus.Fail) && Weight > 0 && !Ignored;
}

public enum SecurityRating { Good, NeedsAttention, AtRisk }

public sealed record ScanProgress(int Completed, int Total, string CurrentTitle);

public sealed record ScanResult(IReadOnlyList<ScanFinding> Findings, DateTimeOffset StartedAt, TimeSpan Duration)
{
    /// <summary>The same scan with one finding replaced (after "Re-check this").</summary>
    public ScanResult WithFinding(ScanFinding updated) =>
        this with { Findings = Findings.Select(f => f.Id == updated.Id ? updated : f).ToList() };

    public int Count(FindingStatus status) => Findings.Count(f => f.Status == status);

    /// <summary>Weighted score from 0 to 100, or null when nothing could be checked. See <see cref="SecurityScoring"/>.</summary>
    public int? Score => SecurityScoring.Calculate(Findings);

    /// <summary>85 and above is good, 60 to 84 needs attention, below 60 is at risk. Null when there is no score.</summary>
    public SecurityRating? Rating => SecurityScoring.RatingFor(Score);
}

/// <summary>The one place the score and rating rules live, so the scanner and the dashboard always agree.</summary>
public static class SecurityScoring
{
    /// <summary>
    /// A pass earns the full weight, a warning half, a failure nothing. Checks that could not be read are
    /// left out rather than counted against the user. Null when nothing could be checked at all.
    /// </summary>
    public static int? Calculate(IEnumerable<ScanFinding> findings)
    {
        double possible = 0, earned = 0;
        foreach (var f in findings)
        {
            if (!f.IsScored) continue;
            possible += f.Weight;
            earned += f.Weight * (f.Status == FindingStatus.Pass ? 1.0 : f.Status == FindingStatus.Warn ? 0.5 : 0.0);
        }
        if (possible <= 0) return null;
        return (int)Math.Round(100.0 * earned / possible, MidpointRounding.AwayFromZero);
    }

    public static SecurityRating? RatingFor(int? score) => score switch
    {
        null => null,
        >= 85 => SecurityRating.Good,
        >= 60 => SecurityRating.NeedsAttention,
        _ => SecurityRating.AtRisk,
    };
}
