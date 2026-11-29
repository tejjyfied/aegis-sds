namespace AegisSDS.Core.Settings;

/// <summary>Stable setting ids. They are written to settings.json, so never rename one.</summary>
public static class SettingIds
{
    public const string Theme = "general.theme";
    public const string ShowAdvanced = "general.showAdvanced";
    public const string FirstRunDone = "general.firstRunDone";

    public const string AutoLockMinutes = "security.autoLockMinutes";
    public const string LockWithWindows = "security.lockWithWindows";
    public const string ClipboardClearSeconds = "security.clipboardClearSeconds";
    public const string KdfIterations = "security.kdfIterations";

    public const string GeneratorLength = "vault.generatorLength";
    public const string LockoutWaitsAfter = "vault.lockoutWaitsAfter";
    public const string LockoutBlockAfter = "vault.lockoutBlockAfter";
    public const string LockoutWaits = "vault.lockoutWaits";

    public const string AfterEncrypt = "files.afterEncrypt";
    public const string HideFileNames = "files.hideNames";
    public const string OutputFolder = "files.outputFolder";
    public const string ShredPasses = "files.shredPasses";

    public const string LogRetentionDays = "log.retentionDays";
    public const string LogMaxRows = "log.maxRows";
    public const string LogShowFileNames = "log.showFileNames";
}

public static class SettingSections
{
    public const string General = "General";
    public const string Security = "Security";
    public const string Vault = "Vault";
    public const string Files = "Files";
    public const string Scanner = "Scanner";
    public const string Dashboard = "Dashboard";
    public const string ActivityLog = "Activity Log";
    public const string DataPrivacy = "Data and privacy";
    public const string About = "About";

    /// <summary>The order the Settings page shows them in.</summary>
    public static readonly IReadOnlyList<string> Order = new[]
    {
        General, Security, Vault, Files, Scanner, Dashboard, ActivityLog, DataPrivacy, About,
    };
}

public enum PresetKind { Recommended, Stricter, Relaxed }

/// <summary>
/// Every setting Aegis SDS has. Hard limits are built in: a value that is not listed here cannot be stored,
/// so for example the key-derivation cost can never be set below 600,000 rounds.
/// </summary>
public static class SettingCatalog
{
    /// <summary>The lowest key-derivation cost allowed for anything new. A hard limit, not a recommendation.</summary>
    public const int MinimumIterations = 600_000;

    public static IReadOnlyList<SettingDefinition> All { get; } = new[]
    {
        // ---------- General ----------
        new SettingDefinition
        {
            Id = SettingIds.Theme, Section = SettingSections.General, Title = "Colour theme",
            Description = "Dark or light colours. \"Match Windows\" follows your Windows setting.",
            Kind = SettingKind.Choice, Default = "Dark",
            Options = new[]
            {
                new SettingOption("Dark", "Dark"),
                new SettingOption("Light", "Light"),
                new SettingOption("System", "Match Windows"),
            },
            Note = "Applies the next time you open Aegis SDS.",
        },
        new SettingDefinition
        {
            Id = SettingIds.ShowAdvanced, Section = SettingSections.General, Title = "Show advanced settings",
            Description = "Shows extra settings and wider choices for people who want to fine-tune things. Most people never need this.",
            Kind = SettingKind.Toggle, Default = false,
        },
        new SettingDefinition
        {
            Id = SettingIds.FirstRunDone, Section = SettingSections.General, Title = "Welcome screen shown",
            Description = "Remembers that the welcome screen has been shown.",
            Kind = SettingKind.Toggle, Default = false, Hidden = true,
        },

        // ---------- Security ----------
        new SettingDefinition
        {
            Id = SettingIds.AutoLockMinutes, Section = SettingSections.Security, Title = "Lock the vault after",
            Description = "If nobody uses Aegis SDS for this long, the vault locks itself so a passer-by cannot read your passwords.",
            Kind = SettingKind.Choice, Default = 5,
            Options = new[]
            {
                new SettingOption(1, "1 minute"),
                new SettingOption(2, "2 minutes"),
                new SettingOption(5, "5 minutes"),
                new SettingOption(10, "10 minutes"),
                new SettingOption(15, "15 minutes"),
                new SettingOption(30, "30 minutes", OptionTier.Extended,
                    "Your passwords stay open for half an hour after you walk away. Anyone at this PC could read or copy them."),
                new SettingOption(60, "1 hour", OptionTier.Extended,
                    "Your passwords stay open for an hour after you walk away. Anyone at this PC could read or copy them."),
            },
        },
        new SettingDefinition
        {
            Id = SettingIds.LockWithWindows, Section = SettingSections.Security, Title = "Lock the vault when Windows locks",
            Description = "When you lock the PC (Windows key + L) or it goes to sleep, the vault locks too.",
            Kind = SettingKind.Toggle, Default = true,
            UnsafeToggleValue = false,
            UnsafeToggleWarning = "The vault would stay open while the PC is locked or asleep. Someone who unlocks Windows gets your passwords too.",
        },
        new SettingDefinition
        {
            Id = SettingIds.ClipboardClearSeconds, Section = SettingSections.Security, Title = "Clear copied passwords after",
            Description = "A copied password is wiped from the clipboard after this time, so it cannot be pasted somewhere by accident later.",
            Kind = SettingKind.Choice, Default = 30,
            Options = new[]
            {
                new SettingOption(10, "10 seconds"),
                new SettingOption(20, "20 seconds"),
                new SettingOption(30, "30 seconds"),
                new SettingOption(45, "45 seconds"),
                new SettingOption(60, "1 minute"),
                new SettingOption(120, "2 minutes", OptionTier.Extended,
                    "A copied password stays on the clipboard for 2 minutes, where other programs or a wrong paste could pick it up."),
                new SettingOption(300, "5 minutes", OptionTier.Extended,
                    "A copied password stays on the clipboard for 5 minutes, where other programs or a wrong paste could pick it up."),
            },
        },
        new SettingDefinition
        {
            Id = SettingIds.KdfIterations, Section = SettingSections.Security, Title = "Password hashing strength",
            Description = "How much work it takes to turn a password into a key (PBKDF2 rounds). Higher makes guessing slower for an attacker, " +
                          "but unlocking and encrypting also take a little longer.",
            Kind = SettingKind.Choice, Default = MinimumIterations,
            Options = new[]
            {
                new SettingOption(MinimumIterations, "Standard (600,000 rounds)"),
                new SettingOption(1_000_000, "Strong (1,000,000 rounds)"),
                new SettingOption(2_000_000, "Very strong (2,000,000 rounds, slower)", OptionTier.Extended),
            },
            AdvancedOnly = true,
            Note = "Used for new vaults and newly encrypted files. Existing ones keep the strength they were made with. " +
                   "It can never go below 600,000.",
        },

        // ---------- Vault ----------
        new SettingDefinition
        {
            Id = SettingIds.GeneratorLength, Section = SettingSections.Vault, Title = "Generated password length",
            Description = "How many characters the \"Generate\" button uses. Longer is harder to guess.",
            Kind = SettingKind.Choice, Default = 20,
            Options = new[]
            {
                new SettingOption(12, "12 characters", OptionTier.Extended,
                    "Shorter passwords are easier to guess. Only use this if a website will not accept longer ones."),
                new SettingOption(14, "14 characters", OptionTier.Extended,
                    "Shorter passwords are easier to guess. Only use this if a website will not accept longer ones."),
                new SettingOption(16, "16 characters"),
                new SettingOption(20, "20 characters"),
                new SettingOption(24, "24 characters"),
                new SettingOption(32, "32 characters"),
                new SettingOption(48, "48 characters", OptionTier.Extended),
                new SettingOption(64, "64 characters", OptionTier.Extended),
            },
        },

        new SettingDefinition
        {
            Id = SettingIds.LockoutWaitsAfter, Section = SettingSections.Vault, Title = "Wrong master passwords before waiting",
            Description = "After this many wrong tries in a row, each further wrong try makes you wait before trying again. " +
                          "This slows down someone guessing at this PC.",
            Kind = SettingKind.Choice, Default = 5,
            Options = new[]
            {
                new SettingOption(3, "3 tries"),
                new SettingOption(5, "5 tries"),
                new SettingOption(7, "7 tries", OptionTier.Extended,
                    "Someone at this PC gets more free guesses before having to wait."),
            },
            AdvancedOnly = true,
        },
        new SettingDefinition
        {
            Id = SettingIds.LockoutWaits, Section = SettingSections.Vault, Title = "How long to wait after wrong tries",
            Description = "The wait grows with each wrong try and never goes over one hour.",
            Kind = SettingKind.Choice, Default = "standard",
            Options = new[]
            {
                new SettingOption("standard", "30 s, 1 min, 5 min, 15 min, then 1 hour"),
                new SettingOption("longer", "1 min, 5 min, 15 min, 30 min, then 1 hour"),
                new SettingOption("shorter", "10 s, 30 s, 1 min, 5 min, then 15 min", OptionTier.Extended,
                    "Shorter waits let someone at this PC try more passwords in the same time."),
            },
            AdvancedOnly = true,
        },
        new SettingDefinition
        {
            Id = SettingIds.LockoutBlockAfter, Section = SettingSections.Vault, Title = "Block the vault after",
            Description = "After this many wrong tries in a row the vault is blocked for good. The only way forward is " +
                          "\"Erase vault and start over\", which deletes every saved password.",
            Kind = SettingKind.Choice, Default = 10,
            Options = new[]
            {
                new SettingOption(8, "8 wrong tries"),
                new SettingOption(10, "10 wrong tries"),
                new SettingOption(15, "15 wrong tries", OptionTier.Extended,
                    "Someone at this PC can try more passwords before the vault is blocked."),
                new SettingOption(20, "20 wrong tries", OptionTier.Extended,
                    "Someone at this PC can try more passwords before the vault is blocked."),
            },
            AdvancedOnly = true,
            Note = "Note: anyone at this PC can also type wrong passwords on purpose to block the vault. Keep the PC locked when you are away.",
        },

        // ---------- Files ----------
        new SettingDefinition
        {
            Id = SettingIds.AfterEncrypt, Section = SettingSections.Files, Title = "After encrypting, the original file",
            Description = "Encrypting makes a locked copy. While the readable original is still next to it, anyone can open that. " +
                          "Aegis always checks the encrypted copy first, and only then does this.",
            Kind = SettingKind.Choice, Default = "ask",
            Options = new[]
            {
                new SettingOption("ask", "Ask me each time"),
                new SettingOption("keep", "Keep it"),
                new SettingOption("recycle", "Move it to the Recycle Bin"),
                new SettingOption("shred", "Shred it (you still confirm)"),
            },
            Note = "The Recycle Bin can be emptied later, but until then the file can be restored from it. Shredding overwrites it first.",
        },
        new SettingDefinition
        {
            Id = SettingIds.HideFileNames, Section = SettingSections.Files, Title = "Hide file names",
            Description = "Name encrypted files neutrally, for example \"Encrypted file 2026-11-28 1.aegis\", so the name does not " +
                          "give away what is inside. The real name is stored inside, encrypted, and comes back when you decrypt.",
            Kind = SettingKind.Toggle, Default = false,
        },
        new SettingDefinition
        {
            Id = SettingIds.OutputFolder, Section = SettingSections.Files, Title = "Save encrypted and decrypted files in",
            Description = "Where new files go. Normally right next to the file you chose.",
            Kind = SettingKind.Text, Default = "", IsFolder = true, EmptyText = "Next to each file",
            Validate = v => v.Length == 0 || (Path.IsPathFullyQualified(v) && v.IndexOfAny(Path.GetInvalidPathChars()) < 0)
                ? null : "Choose a full folder path.",
            AdvancedOnly = true,
        },
        new SettingDefinition
        {
            Id = SettingIds.ShredPasses, Section = SettingSections.Files, Title = "Shredding passes",
            Description = "How many times each file is overwritten with random data before it is deleted. On modern drives one pass " +
                          "is enough; more passes take longer but add little safety.",
            Kind = SettingKind.Choice, Default = 1,
            Options = new[]
            {
                new SettingOption(1, "1 pass"),
                new SettingOption(3, "3 passes (slower)", OptionTier.Extended),
                new SettingOption(7, "7 passes (much slower)", OptionTier.Extended),
            },
            AdvancedOnly = true,
        },

        // ---------- Activity Log ----------
        new SettingDefinition
        {
            Id = SettingIds.LogRetentionDays, Section = SettingSections.ActivityLog, Title = "Keep activity for",
            Description = "Older entries are deleted automatically.",
            Kind = SettingKind.Choice, Default = 90,
            Options = new[]
            {
                new SettingOption(7, "7 days", OptionTier.Extended,
                    "You lose the history sooner, so you may not be able to see what happened if something goes wrong."),
                new SettingOption(30, "30 days"),
                new SettingOption(90, "90 days"),
                new SettingOption(180, "6 months"),
                new SettingOption(365, "1 year"),
            },
        },
        new SettingDefinition
        {
            Id = SettingIds.LogMaxRows, Section = SettingSections.ActivityLog, Title = "Most entries to keep",
            Description = "When the log gets this big, the oldest entries are deleted first.",
            Kind = SettingKind.Choice, Default = 50_000,
            Options = new[]
            {
                new SettingOption(1_000, "1,000", OptionTier.Extended,
                    "Busy days could push out older entries quickly, so you may lose history you need."),
                new SettingOption(10_000, "10,000"),
                new SettingOption(50_000, "50,000"),
                new SettingOption(100_000, "100,000"),
            },
            AdvancedOnly = true,
        },
        new SettingDefinition
        {
            Id = SettingIds.LogShowFileNames, Section = SettingSections.ActivityLog, Title = "Show file names in the log",
            Description = "When off, the log says \"a file\" instead of the file's name. Full folder paths are never recorded.",
            Kind = SettingKind.Toggle, Default = true,
        },
    };

    private static readonly Dictionary<string, SettingDefinition> ById =
        All.ToDictionary(d => d.Id, StringComparer.Ordinal);

    public static SettingDefinition? Find(string id) => ById.GetValueOrDefault(id);

    public static SettingDefinition Get(string id) =>
        Find(id) ?? throw new KeyNotFoundException($"Unknown setting '{id}'.");

    // ---------- Presets ----------

    private static readonly IReadOnlyDictionary<string, object> StricterValues = new Dictionary<string, object>
    {
        [SettingIds.AutoLockMinutes] = 2,
        [SettingIds.LockWithWindows] = true,
        [SettingIds.ClipboardClearSeconds] = 10,
        [SettingIds.KdfIterations] = 1_000_000,
        [SettingIds.GeneratorLength] = 24,
        [SettingIds.LogRetentionDays] = 365,
        [SettingIds.LockoutWaitsAfter] = 3,
        [SettingIds.LockoutWaits] = "longer",
        [SettingIds.LockoutBlockAfter] = 8,
    };

    private static readonly IReadOnlyDictionary<string, object> RelaxedValues = new Dictionary<string, object>
    {
        [SettingIds.AutoLockMinutes] = 15,
        [SettingIds.LockWithWindows] = true,
        [SettingIds.ClipboardClearSeconds] = 60,
        [SettingIds.KdfIterations] = MinimumIterations,
        [SettingIds.GeneratorLength] = 16,
        [SettingIds.LogRetentionDays] = 30,
        [SettingIds.LockoutWaitsAfter] = 5,
        [SettingIds.LockoutWaits] = "standard",
        [SettingIds.LockoutBlockAfter] = 10,
    };

    /// <summary>
    /// The values a preset sets. Every preset stays inside the recommended range, so none of them needs a "less safe" confirmation.
    /// "Recommended" is simply the defaults for the same settings.
    /// </summary>
    public static IReadOnlyDictionary<string, object> PresetValues(PresetKind preset) => preset switch
    {
        PresetKind.Stricter => StricterValues,
        PresetKind.Relaxed => RelaxedValues,
        _ => StricterValues.Keys.ToDictionary(id => id, id => Get(id).Default),
    };

    public static string PresetDescription(PresetKind preset) => preset switch
    {
        PresetKind.Stricter => "Locks sooner, clears the clipboard faster, uses longer passwords, allows fewer wrong passwords and keeps a year of history.",
        PresetKind.Relaxed => "Fewer interruptions: locks after 15 minutes and keeps copied passwords for a minute. Still safe.",
        _ => "The settings we recommend for most people.",
    };
}

public static class SettingsServiceExtensions
{
    /// <summary>The wrong-password rules from the current settings.</summary>
    public static AegisSDS.Core.Vault.LockoutPolicy LockoutPolicy(this ISettingsService settings) => new(
        settings.Get<int>(SettingIds.LockoutWaitsAfter),
        settings.Get<int>(SettingIds.LockoutBlockAfter),
        AegisSDS.Core.Vault.LockoutPolicy.WaitsByName(settings.Get<string>(SettingIds.LockoutWaits)));
}
