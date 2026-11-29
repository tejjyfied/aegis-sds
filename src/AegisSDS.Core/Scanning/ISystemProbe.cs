namespace AegisSDS.Core.Scanning;

public enum RegHive { LocalMachine, CurrentUser }

/// <summary>Folders the checks need to know about, so they can say "this program runs from your Downloads folder".</summary>
public enum KnownFolder { Temp, Downloads, RoamingAppData, LocalAppData, Public, UserStartup, CommonStartup, Windows, ProgramFiles, ProgramFilesX86 }

/// <summary>Whether the signed-in Windows account is an administrator.</summary>
public enum AdminStatus { Unknown, Standard, Administrator }

/// <summary>A port this PC is listening on. ProcessName is null when Windows does not say who owns it.</summary>
public sealed record ListeningPort(string Protocol, int Port, string Address, int? ProcessId, string? ProcessName)
{
    /// <summary>Listening on every network (0.0.0.0 or ::), not only on this PC itself (127.0.0.1 / ::1).</summary>
    public bool OpenToNetwork => Address is not ("127.0.0.1" or "::1") && !Address.StartsWith("127.", StringComparison.Ordinal);
}

/// <summary>A running program. Path is null when Windows does not show it to this account.</summary>
public sealed record RunningProcess(int Id, string Name, string? Path);

/// <summary>Local password rules. Lockout threshold 0 means "never lock out".</summary>
public sealed record PasswordPolicyInfo(int MinimumLength, int LockoutThreshold);

/// <summary>
/// The scanner's only way to look at the computer. Every method is read-only.
/// Keeping it behind an interface lets the checks be tested with made-up computers (FakeProbe).
/// Methods return empty lists or null when something cannot be read; only <see cref="Query"/> throws
/// <see cref="ProbeUnavailableException"/>, so a check can tell "not there" from "not allowed".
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

    /// <summary>True if the value exists, without reading it. Used for values that may hold secrets (a stored password).</summary>
    bool ValueExists(RegHive hive, string subKey, string name);

    /// <summary>The names of the values in a registry key (for example the Run key). Empty if the key does not exist.</summary>
    IReadOnlyList<string> GetValueNames(RegHive hive, string subKey);

    /// <summary>The names of the sub-keys of a registry key. Empty if the key does not exist.</summary>
    IReadOnlyList<string> GetSubKeyNames(RegHive hive, string subKey);

    /// <summary>Runs a read-only WMI query. Throws <see cref="ProbeUnavailableException"/> if it cannot be read.</summary>
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string scope, string query);

    /// <summary>TCP and UDP ports this PC is listening on, with the owning program where Windows allows.</summary>
    IReadOnlyList<ListeningPort> GetListeningPorts();

    /// <summary>Running programs, with their file path where Windows shows it.</summary>
    IReadOnlyList<RunningProcess> GetProcesses();

    string? GetKnownFolder(KnownFolder folder);

    /// <summary>File names (not paths) directly inside a folder. Empty if it cannot be read.</summary>
    IReadOnlyList<string> ListFiles(string folder);

    /// <summary>Reads a small text file (for example the hosts file). Null if missing, unreadable or larger than the limit.</summary>
    string? ReadSmallTextFile(string path, int maxBytes = 1_000_000);

    AdminStatus GetCurrentUserAdminStatus();

    /// <summary>Names of the members of the local Administrators group. Null if it cannot be read.</summary>
    IReadOnlyList<string>? GetLocalAdministrators();

    /// <summary>Local password and lockout rules. Null if they cannot be read.</summary>
    PasswordPolicyInfo? GetPasswordPolicy();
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
