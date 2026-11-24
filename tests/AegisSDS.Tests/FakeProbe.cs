using AegisSDS.Core.Scanning;

namespace AegisSDS.Tests;

/// <summary>A made-up computer for testing the scanner: you decide what its settings say.</summary>
internal sealed class FakeProbe : ISystemProbe
{
    private readonly Dictionary<string, object?> _values = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<IReadOnlyDictionary<string, object?>>> _rows = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ProbeUnavailableException> _errors = new(StringComparer.OrdinalIgnoreCase);

    public DateTimeOffset Now { get; set; } = new(2026, 11, 20, 12, 0, 0, TimeSpan.Zero);
    public string SystemDrive { get; set; } = "C:";

    public FakeProbe Dword(RegHive hive, string subKey, string name, int value)
    {
        _values[Key(hive, subKey, name)] = value;
        return this;
    }

    public FakeProbe Text(RegHive hive, string subKey, string name, string value)
    {
        _values[Key(hive, subKey, name)] = value;
        return this;
    }

    /// <summary>Sets the rows returned for any query that mentions this WMI class name.</summary>
    public FakeProbe Rows(string className, params (string Name, object? Value)[][] rows)
    {
        _rows[className] = rows
            .Select(r => (IReadOnlyDictionary<string, object?>)r.ToDictionary(p => p.Name, p => p.Value, StringComparer.OrdinalIgnoreCase))
            .ToList();
        return this;
    }

    public FakeProbe Fails(string className, bool accessDenied = false)
    {
        _errors[className] = new ProbeUnavailableException("test failure", accessDenied);
        return this;
    }

    public int? GetDword(RegHive hive, string subKey, string name)
        => _values.TryGetValue(Key(hive, subKey, name), out var v) && v is int i ? i : null;

    public string? GetString(RegHive hive, string subKey, string name)
        => _values.TryGetValue(Key(hive, subKey, name), out var v) ? v?.ToString() : null;

    public IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string scope, string query)
    {
        foreach (var (className, error) in _errors)
            if (query.Contains(className, StringComparison.OrdinalIgnoreCase)) throw error;

        foreach (var (className, rows) in _rows)
            if (query.Contains(className, StringComparison.OrdinalIgnoreCase)) return rows;

        return Array.Empty<IReadOnlyDictionary<string, object?>>();
    }

    private static string Key(RegHive hive, string subKey, string name) => $"{hive}|{subKey}|{name}";

    /// <summary>A computer where every one of the twelve checks should pass.</summary>
    public static FakeProbe Healthy()
    {
        var probe = new FakeProbe();
        foreach (var profile in new[] { "DomainProfile", "StandardProfile", "PublicProfile" })
            probe.Dword(RegHive.LocalMachine, Paths.Firewall(profile), "EnableFirewall", 1);

        return probe
            .Dword(RegHive.LocalMachine, Paths.Smb, "SMB1", 0)
            .Dword(RegHive.LocalMachine, Paths.TerminalServer, "fDenyTSConnections", 1)
            .Rows("AntiVirusProduct", new (string, object?)[] { ("displayName", "Windows Defender"), ("productState", 397568u) })
            .Dword(RegHive.LocalMachine, Paths.WindowsUpdateAu, "NoAutoUpdate", 0)
            .Rows("Win32_QuickFixEngineering", new (string, object?)[] { ("HotFixID", "KB1"), ("InstalledOn", "11/10/2026") })
            .Rows("Win32_OperatingSystem", new (string, object?)[] { ("Caption", "Microsoft Windows 11 Pro"), ("BuildNumber", "26100") })
            .Rows("Win32_EncryptableVolume", new (string, object?)[] { ("DriveLetter", "C:"), ("ProtectionStatus", 1u) })
            .Dword(RegHive.LocalMachine, Paths.SecureBoot, "UEFISecureBootEnabled", 1)
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", 1)
            .Rows("Win32_UserAccount", new (string, object?)[] { ("Name", "Guest"), ("SID", "S-1-5-21-1-2-3-501"), ("Disabled", true) })
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "InactivityTimeoutSecs", 600);
    }
}

internal static class Paths
{
    public static string Firewall(string profile) =>
        $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}";

    public const string Smb = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    public const string TerminalServer = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    public const string WindowsUpdateAu = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    public const string SecureBoot = @"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
    public const string PoliciesSystem = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    public const string Desktop = @"Control Panel\Desktop";
}
