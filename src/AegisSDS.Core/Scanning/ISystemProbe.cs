namespace AegisSDS.Core.Scanning;

public enum RegHive { LocalMachine, CurrentUser }

/// <summary>
/// The scanner's only way to look at the computer. Every method is read-only.
/// Keeping it behind an interface lets the checks be tested with made-up computers.
/// </summary>
public interface ISystemProbe
{
    /// <summary>Current time, so "updated in the last 45 days" can be tested.</summary>
    DateTimeOffset Now { get; }

    /// <summary>Drive letter Windows is installed on, for example "C:".</summary>
    string SystemDrive { get; }

    /// <summary>Reads a registry number. Null when the key or value does not exist.</summary>
    int? GetDword(RegHive hive, string subKey, string name);

    /// <summary>Reads a registry text value. Null when the key or value does not exist.</summary>
    string? GetString(RegHive hive, string subKey, string name);

    /// <summary>Runs a read-only WMI query. Throws <see cref="ProbeUnavailableException"/> if it cannot be read.</summary>
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string scope, string query);
}

/// <summary>Something could not be read, for example because it needs administrator rights.</summary>
public sealed class ProbeUnavailableException : Exception
{
    public bool AccessDenied { get; }

    public ProbeUnavailableException(string message, bool accessDenied = false, Exception? inner = null)
        : base(message, inner)
    {
        AccessDenied = accessDenied;
    }
}
