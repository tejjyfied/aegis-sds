namespace AegisSDS.Core;

/// <summary>
/// Where Aegis SDS keeps its files. Everything lives in one local folder so "Open data folder" shows it all.
/// Tests pass a temp folder so they never touch the real one.
/// </summary>
public sealed class AppPaths
{
    public AppPaths(string dataFolder)
    {
        ArgumentException.ThrowIfNullOrEmpty(dataFolder);
        DataFolder = Path.GetFullPath(dataFolder);
    }

    /// <summary>
    /// %LOCALAPPDATA%\AegisSDS. Local rather than roaming, so nothing is copied to a network profile server.
    /// The vault has always lived here.
    /// </summary>
    public static AppPaths Default { get; } = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AegisSDS"));

    public string DataFolder { get; }

    public string VaultFile => Path.Combine(DataFolder, "vault.db");
    public string SettingsFile => Path.Combine(DataFolder, "settings.json");
    public string ActivityLogFile => Path.Combine(DataFolder, "activity.db");
    public string LockoutFile => Path.Combine(DataFolder, "lockout.dat");
    public string DashboardFile => Path.Combine(DataFolder, "dashboard.json");

    public void EnsureDataFolder() => Directory.CreateDirectory(DataFolder);
}
