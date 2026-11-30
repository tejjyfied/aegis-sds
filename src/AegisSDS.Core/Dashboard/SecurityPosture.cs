using AegisSDS.Core.Scanning;

namespace AegisSDS.Core.Dashboard;

/// <summary>One thing to fix, with how many score points fixing it would earn.</summary>
public sealed record RecommendedAction(
    string Title,
    string Category,
    FindingStatus Status,
    string Detail,
    string Recommendation,
    int PointsGain,
    string Id = "",
    Guidance? Guidance = null)
{
    public IReadOnlyList<string> Items { get; init; } = Array.Empty<string>();
}

/// <summary>The overall picture the Security Dashboard shows.</summary>
public sealed record SecurityPosture(
    int? Score,
    SecurityRating? Rating,
    IReadOnlyList<ScanFinding> Findings,
    IReadOnlyList<RecommendedAction> Actions)
{
    /// <summary>How many problems the person has chosen to ignore. Shown next to the score so it is never hidden.</summary>
    public int IgnoredCount => Findings.Count(f => f.Ignored && f.Status is FindingStatus.Warn or FindingStatus.Fail);

    /// <summary>
    /// Whether "I know about this" is offered. Only for warnings and problems, never for the vault, and never for the
    /// most important protections (weight 3: antivirus, firewall, automatic sign-in, updates, open ports), because
    /// there is no everyday reason to live without those.
    /// </summary>
    public static bool CanIgnore(ScanFinding f) =>
        f.Id != "vault" && f.Weight is > 0 and < 3 && f.Status is FindingStatus.Warn or FindingStatus.Fail;

    /// <summary>
    /// Pulls the latest scan and the state of the Credential Vault into one score and one ordered to-do list.
    /// With no scan yet there is no score, because a number built from a single item would mislead.
    /// </summary>
    public static SecurityPosture Build(ScanResult? scan, bool vaultCreated, IReadOnlyCollection<string>? ignored = null)
    {
        var findings = new List<ScanFinding>();
        if (scan is not null)
            findings.AddRange(scan.Findings.Select(f =>
                ignored is not null && ignored.Contains(f.Id) && CanIgnore(f) ? f with { Ignored = true } : f));
        findings.Add(VaultFinding(vaultCreated));

        // No scan, or a scan where nothing could be read, means no score: the vault alone would give a false 100.
        int? score = scan?.Score is null ? null : SecurityScoring.Calculate(findings);

        var actions = new List<(RecommendedAction Action, int Order)>();
        for (int i = 0; i < findings.Count; i++)
        {
            var f = findings[i];
            if (f.Status is not (FindingStatus.Warn or FindingStatus.Fail) || f.Ignored) continue;

            int gain = 0;
            if (score is int current)
            {
                // What the score would be if this one item were fixed.
                var fixedList = findings.Select(x => ReferenceEquals(x, f) ? x with { Status = FindingStatus.Pass } : x);
                gain = Math.Max(0, (SecurityScoring.Calculate(fixedList) ?? current) - current);
            }

            actions.Add((new RecommendedAction(f.Title, f.Category, f.Status, f.Detail,
                f.Recommendation ?? "", gain, f.Id, f.Guidance) { Items = f.Items }, i));
        }

        var ordered = actions
            .OrderByDescending(a => a.Action.PointsGain)
            .ThenBy(a => a.Action.Status == FindingStatus.Fail ? 0 : 1)
            .ThenBy(a => a.Order)
            .Select(a => a.Action)
            .ToList();

        return new SecurityPosture(score, SecurityScoring.RatingFor(score), findings, ordered);
    }

    private static ScanFinding VaultFinding(bool vaultCreated) => vaultCreated
        ? new ScanFinding("vault", "Passwords", "Password vault", 2, FindingStatus.Pass,
            "Your logins are kept in an encrypted vault on this PC.", null)
        : new ScanFinding("vault", "Passwords", "Password vault", 2, FindingStatus.Warn,
            "No password vault has been created yet, so passwords may be kept in browsers, notes or spreadsheets.",
            "Open Credential Vault and create one, then move your important logins into it.", VaultHelp);

    private static readonly Guidance VaultHelp = new(
        "Reused or written-down passwords are the most common way small shops lose accounts. One strong master password protecting the rest is much easier to keep safe.",
        new[]
        {
            "Open Credential Vault from the menu on the left.",
            "Choose a long master password you will remember. There is no way to reset it, so write it down and keep it somewhere safe offline.",
            "Add your most important logins first: email, banking and your shop's payment or stock systems.",
        });
}
