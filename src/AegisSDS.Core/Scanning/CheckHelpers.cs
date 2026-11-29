using System.Globalization;

namespace AegisSDS.Core.Scanning;

/// <summary>
/// Which "open this Windows page" links the Dashboard may launch. Only Settings pages, Windows Security pages and
/// a few named Windows tools: nothing that could run something unexpected.
/// </summary>
public static class GuidanceLinks
{
    private static readonly string[] Tools =
    {
        "optionalfeatures.exe", "UserAccountControlSettings.exe", "SystemPropertiesRemote.exe",
        "services.msc", "taskmgr.exe", "netplwiz.exe",
    };

    public static bool IsAllowed(string? link)
    {
        if (string.IsNullOrWhiteSpace(link)) return false;
        if (link.Any(c => char.IsWhiteSpace(c) || c is '&' or '|' or '"' or '\'' or ';')) return false;
        return link.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase)
            || link.StartsWith("windowsdefender://", StringComparison.OrdinalIgnoreCase)
            || Tools.Contains(link, StringComparer.OrdinalIgnoreCase);
    }
}

public static partial class BuiltInChecks
{
    internal static string Str(IReadOnlyDictionary<string, object?> row, string name) =>
        Convert.ToString(row.GetValueOrDefault(name), CultureInfo.InvariantCulture) ?? "";

    internal static bool? Bool(IReadOnlyDictionary<string, object?> row, string name) => row.GetValueOrDefault(name) switch
    {
        bool b => b,
        string s when bool.TryParse(s, out bool parsed) => parsed,
        null => null,
        var other => ToLong(other) != 0,
    };

    internal static long? Long(IReadOnlyDictionary<string, object?> row, string name) =>
        row.GetValueOrDefault(name) is null ? null : ToLong(row.GetValueOrDefault(name));

    /// <summary>True when <paramref name="path"/> is inside <paramref name="folder"/>.</summary>
    internal static bool IsInside(string? path, string? folder)
    {
        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(folder)) return false;
        string f = folder.TrimEnd('\\', '/') + "\\";
        return path.Replace('/', '\\').StartsWith(f, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The program path at the start of a command line such as "\"C:\\x\\app.exe\" /min".</summary>
    internal static string ProgramPath(string command)
    {
        command = Environment.ExpandEnvironmentVariables(command.Trim());
        if (command.StartsWith('"'))
        {
            int end = command.IndexOf('"', 1);
            return end > 1 ? command[1..end] : command.Trim('"');
        }
        int exe = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return exe > 0 ? command[..(exe + 4)] : command.Split(' ')[0];
    }

    /// <summary>"Downloads" or "Temp" etc. when the path is in one of the places programs do not normally run from.</summary>
    internal static string? UnusualPlace(ISystemProbe probe, string? path)
    {
        foreach (var (folder, label) in new[] { (KnownFolder.Temp, "the Temp folder"), (KnownFolder.Downloads, "Downloads"), (KnownFolder.Public, "the Public folder") })
            if (IsInside(path, probe.GetKnownFolder(folder))) return label;
        return null;
    }

    internal static string Plural(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";
}
