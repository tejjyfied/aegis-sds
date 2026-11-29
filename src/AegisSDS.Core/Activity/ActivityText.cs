namespace AegisSDS.Core.Activity;

/// <summary>Helpers that keep private details out of the Activity Log.</summary>
public static class ActivityText
{
    /// <summary>
    /// How a file is named in the log: only its name, never the folder it is in. When
    /// <paramref name="showNames"/> is off, just "a file".
    /// </summary>
    public static string FileName(string? path, bool showNames)
    {
        if (!showNames || string.IsNullOrWhiteSpace(path)) return "a file";
        string name = Path.GetFileName(path.TrimEnd('\\', '/'));
        if (name.Length == 0) return "a file";
        if (name.Length > 120) name = name[..117] + "...";
        return "\"" + name + "\"";
    }

    /// <summary>"3 files" style counts.</summary>
    public static string Count(int n, string singular, string plural) => n == 1 ? $"1 {singular}" : $"{n} {plural}";
}
