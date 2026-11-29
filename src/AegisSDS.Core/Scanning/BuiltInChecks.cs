using System.Globalization;

namespace AegisSDS.Core.Scanning;

/// <summary>
/// The read-only checks. Each one only reads a setting and explains what it found.
///
/// Weights (how much a check counts in the score):
///   3 = a direct, common way in, or total loss if it goes wrong: firewall off, no antivirus or real-time protection,
///       no recent updates, a risky port open to the network, automatic sign-in with a stored password.
///   2 = makes an attack easier or the damage bigger: SMBv1, Remote Desktop and its sign-in protection, update policy,
///       Windows version, tamper protection, old virus definitions, remote-control services, day-to-day administrator,
///       built-in Administrator or Guest on, UAC off, drive encryption off where Windows offers it.
///   1 = good habits: Secure Boot, screen lock, recent scan, cloud protection, SmartScreen, shared folders,
///       Remote Assistance, programs or start-up items in unusual places, number of administrators, password rules.
///   0 = information only, never scored: ransomware protection (optional, can block programs), LLMNR/NetBIOS,
///       proxy, hosts file, remote-control programs, and drive encryption where this edition of Windows has none.
/// Pass earns the full weight, Warn half, Fail none; "Not checked" and "Info" are left out (see SecurityScoring).
/// </summary>
public static partial class BuiltInChecks
{
    private const string Network = "Network";
    private const string Protection = "Malware protection";
    private const string Programs = "Programs and startup";
    private const string Updates = "Updates";
    private const string Device = "This device";
    private const string Accounts = "Accounts";

    /// <summary>
    /// Built on first use, so the guidance texts (static fields spread over several files) are all set up first.
    /// A plain initializer here could run before them and leave every guidance empty.
    /// </summary>
    public static IReadOnlyList<SecurityCheck> All => AllChecks.Value;

    private static readonly Lazy<IReadOnlyList<SecurityCheck>> AllChecks = new(() => new[]
    {
        // Malware protection
        new SecurityCheck("antivirus", Protection, "Antivirus", 3, Antivirus, AntivirusHelp),
        new SecurityCheck("defender-realtime", Protection, "Real-time protection", 3, DefenderRealTime, DefenderRealTimeHelp),
        new SecurityCheck("defender-tamper", Protection, "Tamper protection", 2, DefenderTamper, DefenderTamperHelp),
        new SecurityCheck("defender-signatures", Protection, "Virus definitions up to date", 2, DefenderSignatures, DefenderSignaturesHelp),
        new SecurityCheck("defender-lastscan", Protection, "Recent virus scan", 1, DefenderLastScan, DefenderLastScanHelp),
        new SecurityCheck("defender-cloud", Protection, "Cloud-delivered protection", 1, DefenderCloud, DefenderCloudHelp),
        new SecurityCheck("smartscreen", Protection, "SmartScreen for downloaded programs", 1, SmartScreen, SmartScreenHelp),
        new SecurityCheck("ransomware", Protection, "Ransomware protection (optional)", 0, ControlledFolderAccess, ControlledFolderHelp),

        // Network
        new SecurityCheck("firewall", Network, "Windows Firewall", 3, Firewall, FirewallHelp),
        new SecurityCheck("open-ports", Network, "Open network ports", 3, OpenPorts, OpenPortsHelp),
        new SecurityCheck("smb1", Network, "Old file-sharing protocol (SMBv1)", 2, Smb1, Smb1Help),
        new SecurityCheck("rdp", Network, "Remote Desktop", 2, RemoteDesktop, RdpHelp),
        new SecurityCheck("rdp-nla", Network, "Remote Desktop sign-in protection", 2, RdpNla, RdpNlaHelp),
        new SecurityCheck("remote-services", Network, "Remote-control services", 2, RemoteServices, RemoteServicesHelp),
        new SecurityCheck("shares", Network, "Shared folders", 1, SharedFolders, SharedFoldersHelp),
        new SecurityCheck("remote-assistance", Network, "Remote Assistance", 1, RemoteAssistance, RemoteAssistanceHelp),
        new SecurityCheck("name-resolution", Network, "LLMNR and NetBIOS name lookups", 0, NameResolution, NameResolutionHelp),
        new SecurityCheck("proxy", Network, "Web proxy", 0, Proxy, ProxyHelp),
        new SecurityCheck("hosts", Network, "Hosts file", 0, HostsFile, HostsFileHelp),

        // Programs and startup
        new SecurityCheck("unusual-processes", Programs, "Programs running from unusual places", 1, UnusualProcesses, UnusualProcessesHelp),
        new SecurityCheck("startup-items", Programs, "Programs that start automatically", 1, StartupItems, StartupItemsHelp),
        new SecurityCheck("remote-tools", Programs, "Remote-control programs", 0, RemoteAccessTools, RemoteToolsHelp),

        // Accounts
        new SecurityCheck("autologon", Accounts, "Automatic sign-in", 3, AutoLogon, AutoLogonHelp),
        new SecurityCheck("admin-user", Accounts, "Everyday account type", 2, AdminUser, AdminUserHelp),
        new SecurityCheck("builtin-admin", Accounts, "Built-in Administrator account", 2, BuiltInAdministrator, BuiltInAdminHelp),
        new SecurityCheck("uac", Accounts, "User Account Control", 2, UserAccountControl, UacHelp),
        new SecurityCheck("guest", Accounts, "Guest account", 2, GuestAccount, GuestHelp),
        new SecurityCheck("admin-count", Accounts, "Number of administrators", 1, AdminCount, AdminCountHelp),
        new SecurityCheck("password-policy", Accounts, "Password rules", 1, PasswordPolicy, PasswordPolicyHelp),
        new SecurityCheck("screen-lock", Accounts, "Automatic screen lock", 1, ScreenLock, ScreenLockHelp),

        // Updates
        new SecurityCheck("recent-updates", Updates, "Recent security updates", 3, RecentUpdates, UpdatesHelp),
        new SecurityCheck("update-policy", Updates, "Automatic updates", 2, UpdatePolicy, UpdatePolicyHelp),
        new SecurityCheck("os-support", Updates, "Windows version", 2, OsSupport, OsSupportHelp),

        // This device
        new SecurityCheck("bitlocker", Device, "Drive encryption", 2, BitLocker, BitLockerHelp),
        new SecurityCheck("secure-boot", Device, "Secure Boot", 1, SecureBoot, SecureBootHelp),
    });

    private const string CimV2 = @"root\CIMV2";

    // ---------- Network ----------

    internal static CheckOutcome Firewall(ISystemProbe probe)
    {
        (string Key, string Label)[] profiles =
        {
            ("DomainProfile", "Domain"),
            ("StandardProfile", "Private"),
            ("PublicProfile", "Public"),
        };

        var off = new List<string>();
        int known = 0;
        foreach (var (key, label) in profiles)
        {
            int? enabled = probe.GetDword(RegHive.LocalMachine,
                $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{key}", "EnableFirewall");
            if (enabled is null) continue;
            known++;
            if (enabled == 0) off.Add(label);
        }

        if (known == 0) return CheckOutcome.Unknown("The firewall setting could not be read.");
        if (off.Count == 0) return CheckOutcome.Pass("Windows Firewall is on for every network type.");
        return CheckOutcome.Fail(
            $"Windows Firewall is off for: {string.Join(", ", off)}.",
            "Open Windows Security, choose Firewall & network protection, and turn the firewall on for every network type.");
    }

    internal static CheckOutcome Smb1(ISystemProbe probe)
    {
        int? smb1 = probe.GetDword(RegHive.LocalMachine,
            @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");

        return smb1 switch
        {
            1 => CheckOutcome.Fail(
                "The old SMBv1 file-sharing protocol is switched on. Ransomware such as WannaCry spread through it.",
                "Open Windows Features, untick SMB 1.0/CIFS File Sharing Support, then restart."),
            0 => CheckOutcome.Pass("The old SMBv1 file-sharing protocol is switched off."),
            _ => CheckOutcome.Pass("SMBv1 has not been switched on. Current versions of Windows leave it off by default."),
        };
    }

    internal static CheckOutcome RemoteDesktop(ISystemProbe probe)
    {
        int? deny = probe.GetDword(RegHive.LocalMachine,
            @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");

        return deny switch
        {
            1 => CheckOutcome.Pass("Remote Desktop is off, so nobody can sign in to this PC from the network."),
            0 => CheckOutcome.Warn(
                "Remote Desktop is on. Attackers often try to guess passwords on it.",
                "If you do not use it, open Settings, System, Remote Desktop and turn it off."),
            _ => CheckOutcome.Unknown("The Remote Desktop setting could not be read."),
        };
    }

    // ---------- Malware protection ----------

    internal static CheckOutcome Antivirus(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> products;
        try
        {
            products = probe.Query(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Unknown("Windows did not report the antivirus status. This is normal on Windows Server.");
        }

        if (products.Count == 0)
        {
            return CheckOutcome.Fail(
                "No antivirus program is registered with Windows.",
                "Turn on Microsoft Defender Antivirus in Windows Security, or install a trusted antivirus product.");
        }

        string? bestName = null;
        int bestScore = -1;
        foreach (var product in products)
        {
            string name = Convert.ToString(product.GetValueOrDefault("displayName"), CultureInfo.InvariantCulture) ?? "Antivirus";
            long state = ToLong(product.GetValueOrDefault("productState"));
            bool on = (state & 0xF000) == 0x1000;
            bool upToDate = (state & 0x00F0) == 0;
            int score = on ? (upToDate ? 2 : 1) : 0;
            if (score > bestScore) { bestScore = score; bestName = name; }
        }

        return bestScore switch
        {
            2 => CheckOutcome.Pass($"{bestName} is on and up to date."),
            1 => CheckOutcome.Warn(
                $"{bestName} is on but its virus definitions are out of date.",
                "Open your antivirus program and update it, then check that Windows Update is running."),
            _ => CheckOutcome.Fail(
                $"{bestName} is installed but switched off.",
                "Open your antivirus program or Windows Security and turn real-time protection on."),
        };
    }

    // ---------- Updates ----------

    internal static CheckOutcome UpdatePolicy(ISystemProbe probe)
    {
        int? off = probe.GetDword(RegHive.LocalMachine,
            @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate");

        return off == 1
            ? CheckOutcome.Fail(
                "Automatic Windows updates have been switched off by a policy setting.",
                "Ask whoever manages this PC to allow automatic updates, or remove the policy in the Local Group Policy Editor.")
            : CheckOutcome.Pass("Nothing is blocking automatic Windows updates.");
    }

    internal static CheckOutcome RecentUpdates(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> hotfixes;
        try
        {
            hotfixes = probe.Query(CimV2, "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Unknown("The list of installed updates could not be read.");
        }

        DateTimeOffset? latest = null;
        foreach (var hotfix in hotfixes)
        {
            DateTimeOffset? installed = ToDate(hotfix.GetValueOrDefault("InstalledOn"));
            if (installed is not null && (latest is null || installed > latest)) latest = installed;
        }

        if (latest is null) return CheckOutcome.Unknown("Windows did not report when updates were last installed.");

        int days = (int)Math.Floor((probe.Now - latest.Value).TotalDays);
        if (days < 0) days = 0;

        if (days <= 45) return CheckOutcome.Pass($"The latest update was installed {DaysAgo(days)}.");
        if (days <= 90)
        {
            return CheckOutcome.Warn(
                $"The latest update was installed {DaysAgo(days)}.",
                "Open Settings, Windows Update and install any waiting updates.");
        }
        return CheckOutcome.Fail(
            $"The latest update was installed {DaysAgo(days)}. Known security holes may still be open.",
            "Open Settings, Windows Update, install all updates and restart.");
    }

    internal static CheckOutcome OsSupport(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows;
        try
        {
            rows = probe.Query(CimV2, "SELECT Caption, BuildNumber FROM Win32_OperatingSystem");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Unknown("The Windows version could not be read.");
        }

        if (rows.Count == 0) return CheckOutcome.Unknown("The Windows version could not be read.");

        string caption = Convert.ToString(rows[0].GetValueOrDefault("Caption"), CultureInfo.InvariantCulture)?.Trim() ?? "Windows";
        long build = ToLong(rows[0].GetValueOrDefault("BuildNumber"));

        if (build >= 22000) return CheckOutcome.Pass($"{caption} is a current version of Windows.");
        if (build >= 19041)
        {
            return CheckOutcome.Warn(
                $"{caption} is Windows 10, which stopped getting free security updates on 14 October 2025.",
                "Upgrade to Windows 11 if this PC supports it, or sign up for Extended Security Updates.");
        }
        return CheckOutcome.Fail(
            $"{caption} is too old to receive security updates.",
            "Move to a supported version of Windows. Until then, keep this PC off the internet.");
    }

    // ---------- This device ----------

    /// <summary>
    /// Drive encryption is a bonus, not assumed: many shop PCs run Windows Home without it. When this edition has none,
    /// the finding is information only (no score penalty) and points to Aegis file encryption instead.
    /// When it exists, every fixed drive is checked.
    /// </summary>
    internal static CheckOutcome BitLocker(ISystemProbe probe)
    {
        const string NotAvailable = "Drive encryption (BitLocker or Device encryption) is not available on this edition of Windows. " +
                                    "That is common, for example on Windows Home. Protect sensitive files with Aegis File Encryption, and shred the originals.";
        IReadOnlyList<IReadOnlyDictionary<string, object?>> volumes;
        try
        {
            volumes = probe.Query(@"root\CIMV2\Security\MicrosoftVolumeEncryption",
                "SELECT DriveLetter, ProtectionStatus, VolumeType FROM Win32_EncryptableVolume");
        }
        catch (ProbeUnavailableException ex) when (ex.AccessDenied)
        {
            return CheckOutcome.Unknown("Windows only shows drive encryption status to administrators. Run Aegis SDS as administrator to check it.");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Info(NotAvailable);
        }

        // VolumeType 0 = the Windows drive, 1 = other fixed drives, 2 = removable. Older Windows leaves it empty.
        var fixedDrives = volumes
            .Where(v => Long(v, "VolumeType") is null or 0 or 1)
            .Where(v => Str(v, "DriveLetter").Length > 0)
            .ToList();
        if (fixedDrives.Count == 0) return CheckOutcome.Info(NotAvailable);

        var off = fixedDrives.Where(v => Long(v, "ProtectionStatus") == 0).Select(v => Str(v, "DriveLetter")).ToList();
        var on = fixedDrives.Where(v => Long(v, "ProtectionStatus") == 1).Select(v => Str(v, "DriveLetter")).ToList();
        if (off.Count == 0 && on.Count > 0)
            return CheckOutcome.Pass($"{(on.Count == 1 ? "Drive" : "Drives")} {string.Join(", ", on)} {(on.Count == 1 ? "is" : "are")} encrypted.");
        if (off.Count > 0)
            return CheckOutcome.Fail(
                $"{(off.Count == 1 ? "Drive" : "Drives")} {string.Join(", ", off)} {(off.Count == 1 ? "is" : "are")} not encrypted. If this PC is lost or stolen, anyone can read the files.",
                "This edition of Windows can encrypt drives: turn it on and save the recovery key somewhere safe (not on this PC). Until then, use Aegis File Encryption for sensitive files.");
        return CheckOutcome.Unknown("Drive encryption reported an unknown state.");
    }

    internal static CheckOutcome SecureBoot(ISystemProbe probe)
    {
        int? enabled = probe.GetDword(RegHive.LocalMachine,
            @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");

        return enabled switch
        {
            1 => CheckOutcome.Pass("Secure Boot is on, which blocks tampered start-up software."),
            0 => CheckOutcome.Warn(
                "Secure Boot is off.",
                "Turn on Secure Boot in the PC's UEFI (BIOS) settings. Check the maker's guide first, because it can affect older dual-boot setups."),
            _ => CheckOutcome.Unknown("Secure Boot status is not available. The PC may use older BIOS start-up."),
        };
    }

    // ---------- Accounts ----------

    internal static CheckOutcome UserAccountControl(ISystemProbe probe)
    {
        int? uac = probe.GetDword(RegHive.LocalMachine,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");

        return uac switch
        {
            1 => CheckOutcome.Pass("User Account Control is on, so programs must ask before making big changes."),
            0 => CheckOutcome.Fail(
                "User Account Control is off. Programs can change the PC without asking.",
                "Open Control Panel, search for User Account Control, move the slider up from Never notify, then restart."),
            _ => CheckOutcome.Unknown("The User Account Control setting could not be read."),
        };
    }

    internal static CheckOutcome GuestAccount(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> accounts;
        try
        {
            accounts = probe.Query(CimV2, "SELECT Name, SID, Disabled FROM Win32_UserAccount WHERE LocalAccount=True");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Unknown("The list of user accounts could not be read.");
        }

        // The built-in Guest account always has an ID ending in -501, even if it was renamed.
        var guest = accounts.FirstOrDefault(a =>
            (Convert.ToString(a.GetValueOrDefault("SID"), CultureInfo.InvariantCulture) ?? "").EndsWith("-501", StringComparison.Ordinal));

        if (guest is null) return CheckOutcome.Unknown("The built-in Guest account was not found.");

        bool disabled = guest.GetValueOrDefault("Disabled") is bool b ? b : true;
        return disabled
            ? CheckOutcome.Pass("The built-in Guest account is switched off.")
            : CheckOutcome.Fail(
                "The built-in Guest account is switched on. Anyone can use it without a password.",
                "Open Computer Management, go to Local Users and Groups, open Users, and disable the Guest account.");
    }

    internal static CheckOutcome ScreenLock(ISystemProbe probe)
    {
        const int MaxSeconds = 900; // 15 minutes

        int? policy = probe.GetDword(RegHive.LocalMachine,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "InactivityTimeoutSecs");
        if (policy is > 0 && policy <= MaxSeconds)
            return CheckOutcome.Pass($"The screen locks by itself after {policy / 60} minutes.");

        const string desktop = @"Control Panel\Desktop";
        bool saver = probe.GetString(RegHive.CurrentUser, desktop, "ScreenSaveActive") == "1";
        bool secure = probe.GetString(RegHive.CurrentUser, desktop, "ScreenSaverIsSecure") == "1";
        bool hasTimeout = int.TryParse(probe.GetString(RegHive.CurrentUser, desktop, "ScreenSaveTimeout"),
            NumberStyles.Integer, CultureInfo.InvariantCulture, out int seconds);

        if (saver && secure && hasTimeout && seconds > 0 && seconds <= MaxSeconds)
            return CheckOutcome.Pass($"The screen locks by itself after {seconds / 60} minutes.");

        return CheckOutcome.Warn(
            "No automatic screen lock was found. Anyone walking past an unattended counter PC could use it.",
            "Open Settings, Personalization, Lock screen, Screen saver settings. Pick a screen saver, set a wait of 15 minutes or less, and tick On resume, display logon screen.");
    }

    // ---------- Guidance for the original checks ----------

    internal static readonly Guidance FirewallHelp = new(
        "The firewall decides what other computers may connect to this PC. With it off, every open door on this PC is reachable from the network.",
        new[] { "Open Windows Security, then Firewall & network protection (button below).", "Choose each network type marked \"off\" (Domain, Private, Public) and turn Microsoft Defender Firewall on." },
        "windowsdefender://network", "Open Firewall & network protection",
        "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True");

    internal static readonly Guidance Smb1Help = new(
        "SMBv1 is a 30-year-old file-sharing protocol with serious flaws. The WannaCry ransomware spread through it across the world in hours.",
        new[] { "Open Windows Features (button below).", "Untick \"SMB 1.0/CIFS File Sharing Support\" and choose OK.", "Restart the PC when asked." },
        "optionalfeatures.exe", "Open Windows Features",
        "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol");

    internal static readonly Guidance RdpHelp = new(
        "Remote Desktop lets someone sign in to this PC over the network. Attackers scan for it and try thousands of passwords.",
        new[] { "Open Settings → System → Remote Desktop (button below).", "If nobody uses it, turn Remote Desktop off." },
        "ms-settings:remotedesktop", "Open Remote Desktop settings",
        "Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1");

    internal static readonly Guidance AntivirusHelp = new(
        "Antivirus recognises and stops known harmful programs. Without it, one wrong click on an email attachment can infect the PC.",
        new[] { "Open Windows Security, then Virus & threat protection (button below).", "If another antivirus is listed as off or expired, renew it or uninstall it so Microsoft Defender takes over." },
        "windowsdefender://threat", "Open Virus & threat protection");

    internal static readonly Guidance UpdatesHelp = new(
        "Updates close security holes that attackers already know about. Most real attacks use holes that were fixed weeks or months earlier.",
        new[] { "Open Settings → Windows Update (button below).", "Choose Check for updates and install everything offered.", "Restart when asked." },
        "ms-settings:windowsupdate", "Open Windows Update");

    internal static readonly Guidance UpdatePolicyHelp = new(
        "A policy is stopping Windows from updating itself, so security fixes do not arrive.",
        new[] { "Ask whoever manages this PC why updates were turned off.", "Then remove the policy (an IT person can do this) and check for updates." },
        "ms-settings:windowsupdate", "Open Windows Update");

    internal static readonly Guidance OsSupportHelp = new(
        "Windows versions that are no longer supported get no security fixes at all, so every new hole stays open for ever.",
        new[] { "Open Settings → Windows Update to see whether this PC can move to Windows 11.", "If it cannot, plan to replace it, or sign up for Extended Security Updates in the meantime." },
        "ms-settings:windowsupdate", "Open Windows Update");

    internal static readonly Guidance BitLockerHelp = new(
        "Drive encryption protects everything on the disk if the PC is lost or stolen. Not every edition of Windows has it, so Aegis File Encryption is there for sensitive files.",
        new[] { "If this edition has it: open Settings → Privacy & security → Device encryption (or BitLocker) and turn it on.",
                "Save the recovery key somewhere safe and away from this PC.", "If it does not: encrypt sensitive files on the File Encryption page and shred the originals." },
        "ms-settings:deviceencryption", "Open Device encryption");

    internal static readonly Guidance SecureBootHelp = new(
        "Secure Boot checks that the PC starts only trusted software, which blocks a kind of malware that loads before Windows.",
        new[] { "Secure Boot is switched on in the PC's start-up (UEFI/BIOS) settings. Check the PC maker's guide or ask an IT person, because the steps differ between makers." },
        "windowsdefender://devicesecurity", "Open Device security");

    internal static readonly Guidance UacHelp = new(
        "User Account Control makes programs ask before they change Windows. With it off, a harmful program can change anything silently.",
        new[] { "Open User Account Control settings (button below).", "Move the slider up to the second notch from the top (the default).", "Choose OK and restart." },
        "UserAccountControlSettings.exe", "Open User Account Control settings");

    internal static readonly Guidance GuestHelp = new(
        "The Guest account lets anyone use the PC without a password.",
        new[] { "Ask an IT person to switch the Guest account off, or run the PowerShell command below in an administrator window." },
        PowerShell: "Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Disable-LocalUser");

    internal static readonly Guidance ScreenLockHelp = new(
        "A shop PC is often left unattended at the counter. An automatic lock stops passers-by from using it.",
        new[] { "Open Settings → Personalization → Lock screen (button below).", "Choose Screen saver, pick one, set a wait of 15 minutes or less and tick \"On resume, display logon screen\".",
                "Get used to pressing Windows key + L whenever you walk away." },
        "ms-settings:lockscreen", "Open Lock screen settings");

    // ---------- Helpers ----------

    private static string DaysAgo(int days) => days switch
    {
        0 => "today",
        1 => "1 day ago",
        _ => $"{days} days ago",
    };

    private static long ToLong(object? value)
    {
        try
        {
            return value switch
            {
                null => 0,
                long l => l,
                uint u => u,
                int i => i,
                ulong ul => unchecked((long)ul),
                short s => s,
                ushort us => us,
                string text when long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed) => parsed,
                _ => Convert.ToInt64(value, CultureInfo.InvariantCulture),
            };
        }
        catch (Exception ex) when (ex is FormatException or InvalidCastException or OverflowException)
        {
            return 0;
        }
    }

    private static DateTimeOffset? ToDate(object? value)
    {
        switch (value)
        {
            case DateTimeOffset dto:
                return dto;
            case DateTime dt:
                return new DateTimeOffset(dt);
            case string text when !string.IsNullOrWhiteSpace(text):
                if (DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var invariant))
                    return new DateTimeOffset(invariant);
                if (DateTime.TryParse(text, CultureInfo.CurrentCulture, DateTimeStyles.AssumeLocal, out var local))
                    return new DateTimeOffset(local);
                return null;
            default:
                return null;
        }
    }
}
