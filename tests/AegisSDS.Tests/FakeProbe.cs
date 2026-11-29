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

    public List<ListeningPort> Ports { get; set; } = new();
    public List<RunningProcess> Processes { get; set; } = new();
    public Dictionary<KnownFolder, string> Folders { get; } = new()
    {
        [KnownFolder.Temp] = @"C:\Users\Ali\AppData\Local\Temp",
        [KnownFolder.Downloads] = @"C:\Users\Ali\Downloads",
        [KnownFolder.RoamingAppData] = @"C:\Users\Ali\AppData\Roaming",
        [KnownFolder.LocalAppData] = @"C:\Users\Ali\AppData\Local",
        [KnownFolder.Public] = @"C:\Users\Public",
        [KnownFolder.UserStartup] = @"C:\Users\Ali\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        [KnownFolder.CommonStartup] = @"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        [KnownFolder.Windows] = @"C:\Windows",
        [KnownFolder.ProgramFiles] = @"C:\Program Files",
        [KnownFolder.ProgramFilesX86] = @"C:\Program Files (x86)",
    };
    public Dictionary<string, List<string>> FolderFiles { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> TextFiles { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, List<string>> SubKeys { get; } = new(StringComparer.OrdinalIgnoreCase);
    public AdminStatus Admin { get; set; } = AdminStatus.Standard;
    public List<string>? Administrators { get; set; } = new() { "Administrator", "Ali" };
    public PasswordPolicyInfo? Policy { get; set; } = new(8, 10);

    /// <summary>Records every registry value name read with GetString, so tests can prove secrets are never read.</summary>
    public List<string> StringsRead { get; } = new();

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
    {
        StringsRead.Add(name);
        return _values.TryGetValue(Key(hive, subKey, name), out var v) ? v?.ToString() : null;
    }

    public bool ValueExists(RegHive hive, string subKey, string name) => _values.ContainsKey(Key(hive, subKey, name));

    public IReadOnlyList<string> GetValueNames(RegHive hive, string subKey)
    {
        string prefix = $"{hive}|{subKey}|";
        return _values.Keys.Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).Select(k => k[prefix.Length..]).ToList();
    }

    public IReadOnlyList<string> GetSubKeyNames(RegHive hive, string subKey)
        => SubKeys.TryGetValue($"{hive}|{subKey}", out var list) ? list : Array.Empty<string>();

    public IReadOnlyList<ListeningPort> GetListeningPorts() => Ports;
    public IReadOnlyList<RunningProcess> GetProcesses() => Processes;
    public string? GetKnownFolder(KnownFolder folder) => Folders.GetValueOrDefault(folder);
    public IReadOnlyList<string> ListFiles(string folder) => FolderFiles.TryGetValue(folder, out var f) ? f : Array.Empty<string>();
    public string? ReadSmallTextFile(string path, int maxBytes = 1_000_000) => TextFiles.GetValueOrDefault(path);
    public AdminStatus GetCurrentUserAdminStatus() => Admin;
    public IReadOnlyList<string>? GetLocalAdministrators() => Administrators;
    public PasswordPolicyInfo? GetPasswordPolicy() => Policy;

    public IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string scope, string query)
    {
        foreach (var (className, error) in _errors)
            if (query.Contains(className, StringComparison.OrdinalIgnoreCase)) throw error;

        foreach (var (className, rows) in _rows)
            if (query.Contains(className, StringComparison.OrdinalIgnoreCase)) return rows;

        return Array.Empty<IReadOnlyDictionary<string, object?>>();
    }

    private static string Key(RegHive hive, string subKey, string name) => $"{hive}|{subKey}|{name}";

    /// <summary>A computer where every scored check passes (informational ones report "Info").</summary>
    public static FakeProbe Healthy()
    {
        var probe = new FakeProbe
        {
            Ports = new()
            {
                new("TCP", 135, "0.0.0.0", 1000, "svchost"),
                new("TCP", 445, "0.0.0.0", 4, "System"),
                new("TCP", 49664, "0.0.0.0", 800, "lsass"),
                new("TCP", 5939, "127.0.0.1", 2000, "localhelper"),
                new("UDP", 5353, "0.0.0.0", 1200, "svchost"),
            },
            Processes = new()
            {
                new(1, "explorer", @"C:\Windows\explorer.exe"),
                new(2, "OneDrive", @"C:\Program Files\Microsoft OneDrive\OneDrive.exe"),
                new(3, "System", null),
            },
        };
        probe.TextFiles[@"C:\Windows\System32\drivers\etc\hosts"] = "# Copyright (c) Microsoft\r\n# 127.0.0.1 localhost\r\n";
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
            .Rows("Win32_UserAccount",
                new (string, object?)[] { ("Name", "Guest"), ("SID", "S-1-5-21-1-2-3-501"), ("Disabled", true) },
                new (string, object?)[] { ("Name", "Administrator"), ("SID", "S-1-5-21-1-2-3-500"), ("Disabled", true) })
            .Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "InactivityTimeoutSecs", 600)
            .Rows("MSFT_MpComputerStatus", new (string, object?)[]
            {
                ("AMRunningMode", "Normal"), ("AntivirusEnabled", true), ("RealTimeProtectionEnabled", true), ("IsTamperProtected", true),
                ("AntivirusSignatureAge", 0u), ("QuickScanAge", 2u), ("FullScanAge", 4294967295u),
            })
            .Rows("MSFT_MpPreference", new (string, object?)[] { ("MAPSReporting", (byte)2), ("EnableControlledFolderAccess", (byte)0) })
            .Rows("Win32_Share",
                new (string, object?)[] { ("Name", "ADMIN$"), ("Type", 2147483648u) },
                new (string, object?)[] { ("Name", "C$"), ("Type", 2147483648u) },
                new (string, object?)[] { ("Name", "IPC$"), ("Type", 2147483651u) })
            .Rows("Win32_Service",
                new (string, object?)[] { ("Name", "WinRM"), ("State", "Stopped") },
                new (string, object?)[] { ("Name", "Spooler"), ("State", "Running") })
            .Dword(RegHive.LocalMachine, Paths.RemoteAssistance, "fAllowToGetHelp", 0)
            .Text(RegHive.LocalMachine, Paths.Winlogon, "AutoAdminLogon", "0")
            .Text(RegHive.CurrentUser, Paths.RunUser, "OneDrive", "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background");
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
    public const string RemoteAssistance = @"SYSTEM\CurrentControlSet\Control\Remote Assistance";
    public const string Winlogon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    public const string RunUser = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string RunMachine = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    public const string RdpTcp = @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
    public const string Explorer = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer";
    public const string InternetSettings = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
}
