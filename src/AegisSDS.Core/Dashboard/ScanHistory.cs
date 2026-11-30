using System.Text.Json;

namespace AegisSDS.Core.Dashboard;

/// <summary>
/// Remembers when the Security Dashboard last scanned, what it scored, and which checks the person chose to ignore,
/// in dashboard.json. Only a time, a number and check ids such as "rdp". No finding details, names or paths.
/// </summary>
public sealed class ScanHistory
{
    private readonly string _file;

    public ScanHistory(string file) => _file = file;

    public DateTimeOffset? LastScan { get; private set; }
    public int? LastScore { get; private set; }

    private readonly SortedSet<string> _ignored = new(StringComparer.Ordinal);

    /// <summary>Ids of the checks marked "I know about this".</summary>
    public IReadOnlyCollection<string> Ignored => _ignored;

    /// <summary>Reads the file. A missing or damaged file just means "no scan yet". It never throws.</summary>
    public ScanHistory Load()
    {
        LastScan = null;
        LastScore = null;
        _ignored.Clear();
        try
        {
            if (!File.Exists(_file)) return this;
            using var doc = JsonDocument.Parse(File.ReadAllText(_file));
            var root = doc.RootElement;
            if (root.TryGetProperty("lastScanUtc", out var t) && t.ValueKind == JsonValueKind.String
                && DateTimeOffset.TryParse(t.GetString(), out var when))
                LastScan = when;
            if (root.TryGetProperty("lastScore", out var s) && s.ValueKind == JsonValueKind.Number
                && s.TryGetInt32(out int score) && score is >= 0 and <= 100)
                LastScore = score;
            if (root.TryGetProperty("ignored", out var ig) && ig.ValueKind == JsonValueKind.Array)
                foreach (var id in ig.EnumerateArray())
                    if (id.ValueKind == JsonValueKind.String && IsCheckId(id.GetString()!)) _ignored.Add(id.GetString()!);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // Treat as no history. The next scan rewrites the file.
        }
        return this;
    }

    /// <summary>Saves the time and score of a finished scan. Written to a temp file first, then moved in.</summary>
    public bool Record(DateTimeOffset when, int? score)
    {
        LastScan = when;
        LastScore = score;
        return Save();
    }

    /// <summary>Marks a check as "I know about this". Returns false if it could not be saved.</summary>
    public bool Ignore(string checkId)
    {
        if (!IsCheckId(checkId)) return false;
        _ignored.Add(checkId);
        return Save();
    }

    /// <summary>Stops ignoring a check, so it counts again.</summary>
    public bool StopIgnoring(string checkId)
    {
        _ignored.Remove(checkId);
        return Save();
    }

    /// <summary>Check ids are short lowercase words with dashes. Anything else in the file is dropped.</summary>
    private static bool IsCheckId(string id) =>
        id.Length is > 0 and <= 40 && id.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-');

    private bool Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
            string json = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["schemaVersion"] = 1,
                ["lastScanUtc"] = LastScan?.ToUniversalTime().ToString("o"),
                ["lastScore"] = LastScore,
                ["ignored"] = _ignored.ToArray(),
            }, new JsonSerializerOptions { WriteIndented = true });
            string temp = _file + ".tmp";
            File.WriteAllText(temp, json);
            File.Move(temp, _file, overwrite: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}

/// <summary>The gentle "time to scan again" line. Worked out only when the Dashboard is shown, never on a timer.</summary>
public static class ScanReminder
{
    public const int RemindAfterDays = 7;

    public static string Text(DateTimeOffset? lastScan, DateTimeOffset now)
    {
        if (lastScan is null) return "";
        int days = (int)Math.Floor((now - lastScan.Value).TotalDays);
        if (days < RemindAfterDays) return "";
        return $"It has been {days} days since your last scan. Settings can change after updates or new programs, so it is worth scanning again.";
    }

    public static string LastScanText(DateTimeOffset? lastScan, int? lastScore, DateTimeOffset now)
    {
        if (lastScan is null) return "";
        var local = lastScan.Value.ToLocalTime();
        int days = (int)Math.Floor((now - lastScan.Value).TotalDays);
        string when = days <= 0 ? $"today at {local:HH:mm}" : days == 1 ? "yesterday" : $"{days} days ago ({local:d MMM yyyy})";
        return lastScore is int s ? $"Last scan {when}, score {s}." : $"Last scan {when}.";
    }
}
