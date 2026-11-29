using System.IO;
using System.Reflection;
using AegisSDS.Core;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Settings;
using AegisSDS.Core.Vault;

namespace AegisSDS.App.Services;

/// <summary>
/// The shared pieces every page uses: where data lives, the settings and the Activity Log.
/// Created once at start-up in <see cref="App"/>.
/// </summary>
public sealed class AppServices : IDisposable
{
    private static AppServices? _current;

    public AppServices(AppPaths paths)
    {
        Paths = paths;
        try { paths.EnsureDataFolder(); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        Settings = new SettingsService(paths.SettingsFile);
        Log = new ActivityLog(paths.ActivityLogFile);
        ApiKeys = new ApiKeyService();

        Vault = new VaultService(paths.VaultFile, Settings.Get<int>(SettingIds.KdfIterations));
        Lockout = new LockoutService(
            new ILockoutStore[] { new FileLockoutStore(paths.LockoutFile), new VaultFileLockoutStore(Vault) },
            () => Settings.LockoutPolicy());
        Purger = new VaultPurger(paths.VaultFile, Lockout);

        // An erase that was interrupted (crash, power cut) is finished before anything else looks at the vault.
        try
        {
            if (Purger.ResumeIfInterrupted() is PurgeResult resumed)
                Log.Write(ActivityCategory.Vault, "vault.erase.resumed",
                    resumed.Completed
                        ? "An unfinished vault erase was completed."
                        : "An unfinished vault erase could not be completed: some files are in use. It will be tried again.",
                    resumed.Completed ? ActivitySeverity.Warning : ActivitySeverity.Error);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Write(ActivityCategory.Vault, "vault.erase.resumeFailed",
                $"An unfinished vault erase could not be completed ({ex.GetType().Name}).", ActivitySeverity.Error);
        }

        Log.SetRetention(Settings.Get<int>(SettingIds.LogRetentionDays), Settings.Get<int>(SettingIds.LogMaxRows));
        Settings.Changed += OnSettingsChanged;

        if (Settings.RecoveredFromCorruption)
            Log.Write(ActivityCategory.Settings, "settings.recovered",
                "The settings file could not be read, so the recommended settings are being used. The old file was kept as a backup.",
                ActivitySeverity.Warning);
        foreach (string id in Settings.RejectedOnLoad)
            Log.Write(ActivityCategory.Settings, "settings.rejected",
                $"A saved value for \"{SettingCatalog.Find(id)?.Title ?? id}\" was outside the allowed range, so the default is used.",
                ActivitySeverity.Warning);
    }

    /// <summary>The instance the app is using.</summary>
    public static AppServices Current
    {
        get => _current ?? throw new InvalidOperationException("AppServices has not been created yet.");
        set => _current = value;
    }

    public AppPaths Paths { get; }
    public SettingsService Settings { get; }
    public ActivityLog Log { get; }
    public ApiKeyService ApiKeys { get; }
    public VaultService Vault { get; }
    public LockoutService Lockout { get; }
    public VaultPurger Purger { get; }

    public static string Version =>
        Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0]
        ?? Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "unknown";

    /// <summary>How a file is named in the log, following the "Show file names in the log" setting. Never a full path.</summary>
    public string LogName(string? path) => ActivityText.FileName(path, Settings.Get<bool>(SettingIds.LogShowFileNames));

    public void Write(ActivityCategory category, string action, string message,
        ActivitySeverity severity = ActivitySeverity.Info, ActivityTone? tone = null)
        => Log.Write(category, action, message, severity, tone);

    private void OnSettingsChanged(object? sender, IReadOnlyList<SettingChange> changes)
    {
        foreach (var c in changes)
        {
            // Folder paths can contain the Windows user name, so the log only says that the folder changed.
            string from = c.Definition.IsFolder ? "previous folder" : c.Definition.Describe(c.OldValue);
            string to = c.Definition.IsFolder ? (string.IsNullOrEmpty(c.NewValue as string) ? "default" : "a new folder")
                                              : c.Definition.Describe(c.NewValue);
            string source = c.Source == "Settings page" ? "" : $" ({c.Source})";
            if (c.WeakensSecurity)
                Log.Write(ActivityCategory.Settings, "settings.changed.lessSafe",
                    $"{c.Definition.Title}: {from} → {to}{source}. This is less safe than recommended and was confirmed.",
                    ActivitySeverity.Warning);
            else if (!c.Definition.Hidden)
                Log.Write(ActivityCategory.Settings, "settings.changed", $"{c.Definition.Title}: {from} → {to}{source}.");

            if (c.Definition.Id is SettingIds.LogRetentionDays or SettingIds.LogMaxRows)
                Log.SetRetention(Settings.Get<int>(SettingIds.LogRetentionDays), Settings.Get<int>(SettingIds.LogMaxRows));
        }
    }

    public void Dispose()
    {
        Settings.Changed -= OnSettingsChanged;
        Log.FlushAsync().Wait(TimeSpan.FromSeconds(2));
        Log.Dispose();
    }
}
