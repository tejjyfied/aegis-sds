using System.Globalization;

namespace AegisSDS.Core.Scanning;

/// <summary>
/// The twelve read-only checks. Each one only reads a setting and explains what it found.
/// Weights say how much a check matters: 3 = important, 2 = worthwhile, 1 = nice to have.
/// </summary>
public static class BuiltInChecks
{
    private const string Network = "Network";
    private const string Protection = "Malware protection";
    private const string Updates = "Updates";
    private const string Device = "This device";
    private const string Accounts = "Accounts";

    public static IReadOnlyList<SecurityCheck> All { get; } = new[]
    {
        new SecurityCheck("firewall", Network, "Windows Firewall", 3, Firewall),
        new SecurityCheck("smb1", Network, "Old file-sharing protocol (SMBv1)", 2, Smb1),
        new SecurityCheck("rdp", Network, "Remote Desktop", 2, RemoteDesktop),
        new SecurityCheck("antivirus", Protection, "Antivirus", 3, Antivirus),
        new SecurityCheck("update-policy", Updates, "Automatic updates", 2, UpdatePolicy),
        new SecurityCheck("recent-updates", Updates, "Recent security updates", 3, RecentUpdates),
        new SecurityCheck("os-support", Updates, "Windows version", 2, OsSupport),
        new SecurityCheck("bitlocker", Device, "Drive encryption (BitLocker)", 3, BitLocker),
        new SecurityCheck("secure-boot", Device, "Secure Boot", 1, SecureBoot),
        new SecurityCheck("uac", Accounts, "User Account Control", 2, UserAccountControl),
        new SecurityCheck("guest", Accounts, "Guest account", 2, GuestAccount),
        new SecurityCheck("screen-lock", Accounts, "Automatic screen lock", 1, ScreenLock),
    };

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

    internal static CheckOutcome BitLocker(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> volumes;
        try
        {
            volumes = probe.Query(@"root\CIMV2\Security\MicrosoftVolumeEncryption",
                "SELECT DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume");
        }
        catch (ProbeUnavailableException ex) when (ex.AccessDenied)
        {
            return CheckOutcome.Unknown("Windows only shows BitLocker status to administrators. Run Aegis SDS as administrator to check it.");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Unknown("BitLocker is not available on this edition of Windows, or could not be read.");
        }

        string drive = probe.SystemDrive;
        var system = volumes.FirstOrDefault(v =>
            string.Equals(Convert.ToString(v.GetValueOrDefault("DriveLetter"), CultureInfo.InvariantCulture), drive,
                StringComparison.OrdinalIgnoreCase));

        if (system is null) return CheckOutcome.Unknown("BitLocker did not report on the Windows drive.");

        return ToLong(system.GetValueOrDefault("ProtectionStatus")) switch
        {
            1 => CheckOutcome.Pass($"Drive {drive} is encrypted with BitLocker."),
            0 => CheckOutcome.Fail(
                $"Drive {drive} is not encrypted. If this PC is lost or stolen, anyone can read its files.",
                "Open Settings, Privacy & security, Device encryption (or BitLocker) and turn it on. Save the recovery key somewhere safe."),
            _ => CheckOutcome.Unknown("BitLocker reported an unknown state."),
        };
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
