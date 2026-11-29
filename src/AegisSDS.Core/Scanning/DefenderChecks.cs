namespace AegisSDS.Core.Scanning;

/// <summary>Microsoft Defender (Windows Security) checks. Read-only WMI queries in root\Microsoft\Windows\Defender.</summary>
public static partial class BuiltInChecks
{
    private const string DefenderScope = @"root\Microsoft\Windows\Defender";

    /// <summary>
    /// Defender's status row, or an outcome explaining why it does not apply (another antivirus is in charge,
    /// or the status cannot be read).
    /// </summary>
    private static (IReadOnlyDictionary<string, object?>? Row, CheckOutcome? Skip) DefenderStatus(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows;
        try
        {
            rows = probe.Query(DefenderScope,
                "SELECT AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureAge, " +
                "QuickScanAge, FullScanAge FROM MSFT_MpComputerStatus");
        }
        catch (ProbeUnavailableException)
        {
            return (null, CheckOutcome.Unknown("Microsoft Defender's status could not be read. Another antivirus may be installed, or Defender is turned off."));
        }
        if (rows.Count == 0) return (null, CheckOutcome.Unknown("Microsoft Defender did not report its status."));

        var row = rows[0];
        string mode = Str(row, "AMRunningMode");
        if (mode.Contains("Passive", StringComparison.OrdinalIgnoreCase) || mode.Contains("EDR", StringComparison.OrdinalIgnoreCase))
            return (null, CheckOutcome.Unknown("Another antivirus program is in charge, so Microsoft Defender is only on standby. Its settings do not apply. See the Antivirus check."));
        return (row, null);
    }

    internal static CheckOutcome DefenderRealTime(ISystemProbe probe)
    {
        var (row, skip) = DefenderStatus(probe);
        if (row is null) return skip!;
        return Bool(row, "RealTimeProtectionEnabled") switch
        {
            true => CheckOutcome.Pass("Real-time protection is on: files are checked the moment they are opened or downloaded."),
            false => CheckOutcome.Fail("Real-time protection is off. Harmful files are not stopped when they are opened.",
                "Turn on Real-time protection in Windows Security."),
            _ => CheckOutcome.Unknown("Real-time protection status was not reported."),
        };
    }

    internal static CheckOutcome DefenderTamper(ISystemProbe probe)
    {
        var (row, skip) = DefenderStatus(probe);
        if (row is null) return skip!;
        return Bool(row, "IsTamperProtected") switch
        {
            true => CheckOutcome.Pass("Tamper protection is on, so harmful programs cannot quietly switch Defender off."),
            false => CheckOutcome.Warn("Tamper protection is off. A harmful program could switch your antivirus off without you noticing.",
                "Turn on Tamper protection in Windows Security."),
            _ => CheckOutcome.Unknown("Tamper protection status was not reported."),
        };
    }

    internal static CheckOutcome DefenderSignatures(ISystemProbe probe)
    {
        var (row, skip) = DefenderStatus(probe);
        if (row is null) return skip!;
        long? age = Long(row, "AntivirusSignatureAge");
        if (age is null || age > 10_000) return CheckOutcome.Unknown("The age of the virus definitions was not reported.");
        return age switch
        {
            <= 3 => CheckOutcome.Pass(age == 0 ? "Virus definitions were updated today." : $"Virus definitions were updated {Plural((int)age, "day", "days")} ago."),
            <= 7 => CheckOutcome.Warn($"Virus definitions are {age} days old. New threats appear every day.",
                "Check for protection updates in Windows Security, and make sure Windows Update can run."),
            _ => CheckOutcome.Fail($"Virus definitions are {age} days old, so recent threats will not be recognised.",
                "Check for protection updates in Windows Security now, and make sure this PC is connected to the internet now and then."),
        };
    }

    internal static CheckOutcome DefenderLastScan(ISystemProbe probe)
    {
        var (row, skip) = DefenderStatus(probe);
        if (row is null) return skip!;
        long quick = Long(row, "QuickScanAge") ?? uint.MaxValue;
        long full = Long(row, "FullScanAge") ?? uint.MaxValue;
        long days = Math.Min(quick, full);
        if (days >= uint.MaxValue || days < 0)
            return CheckOutcome.Warn("Windows Security has never run a scan on this PC.", "Run a quick scan in Windows Security.");
        return days switch
        {
            <= 7 => CheckOutcome.Pass(days == 0 ? "Windows Security scanned this PC today." : $"Windows Security last scanned this PC {Plural((int)days, "day", "days")} ago."),
            _ => CheckOutcome.Warn($"Windows Security last scanned this PC {days} days ago.", "Run a quick scan in Windows Security."),
        };
    }

    internal static CheckOutcome DefenderCloud(ISystemProbe probe)
    {
        var (status, skip) = DefenderStatus(probe);
        if (status is null) return skip!;
        long? maps = PreferenceValue(probe, "MAPSReporting");
        return maps switch
        {
            null => CheckOutcome.Unknown("The cloud protection setting could not be read (Windows may only show it to administrators)."),
            0 => CheckOutcome.Warn("Cloud-delivered protection is off, so brand-new threats are recognised more slowly.",
                "Turn on Cloud-delivered protection in Windows Security. Only information about suspicious files is sent, not your documents."),
            _ => CheckOutcome.Pass("Cloud-delivered protection is on, which helps catch brand-new threats quickly."),
        };
    }

    internal static CheckOutcome ControlledFolderAccess(ISystemProbe probe)
    {
        var (status, skip) = DefenderStatus(probe);
        if (status is null) return skip!;
        long? cfa = PreferenceValue(probe, "EnableControlledFolderAccess");
        return cfa switch
        {
            null => CheckOutcome.Unknown("The ransomware protection setting could not be read."),
            1 => CheckOutcome.Pass("Ransomware protection (Controlled folder access) is on for your important folders."),
            2 => CheckOutcome.Info("Ransomware protection is in test (audit) mode: it records but does not block."),
            _ => CheckOutcome.Info("Ransomware protection (Controlled folder access) is off. It is optional: it stops unknown programs " +
                                   "changing your Documents and Pictures, but you may need to allow some programs you use."),
        };
    }

    private static long? PreferenceValue(ISystemProbe probe, string name)
    {
        try
        {
            var rows = probe.Query(DefenderScope, $"SELECT {name} FROM MSFT_MpPreference");
            return rows.Count == 0 ? null : Long(rows[0], name);
        }
        catch (ProbeUnavailableException)
        {
            return null;
        }
    }

    internal static CheckOutcome SmartScreen(ISystemProbe probe)
    {
        int? policy = probe.GetDword(RegHive.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");
        if (policy == 0)
            return CheckOutcome.Warn("SmartScreen has been switched off by a policy. Windows will not warn you about unknown downloaded programs.",
                "Ask whoever manages this PC to remove the policy, then turn on \"Check apps and files\" in Windows Security.");

        string? setting = probe.GetString(RegHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
        if (string.Equals(setting, "Off", StringComparison.OrdinalIgnoreCase))
            return CheckOutcome.Warn("SmartScreen is off. Windows will not warn you before running unknown downloaded programs.",
                "Turn on \"Check apps and files\" under App & browser control in Windows Security.");
        return CheckOutcome.Pass("SmartScreen is on: Windows warns you before running unknown downloaded programs.");
    }

    // ---------- Guidance ----------

    internal static readonly Guidance DefenderRealTimeHelp = new(
        "Real-time protection checks files the moment they are opened or downloaded. Without it, a harmful attachment can run before anything notices.",
        new[] { "Open Windows Security.", "Choose Virus & threat protection, then Manage settings.", "Turn Real-time protection on." },
        "windowsdefender://threatsettings", "Open virus protection settings",
        "Set-MpPreference -DisableRealtimeMonitoring $false");

    internal static readonly Guidance DefenderTamperHelp = new(
        "Some harmful programs try to switch the antivirus off first. Tamper protection blocks that.",
        new[] { "Open Windows Security.", "Choose Virus & threat protection, then Manage settings.", "Turn Tamper protection on." },
        "windowsdefender://threatsettings", "Open virus protection settings");

    internal static readonly Guidance DefenderSignaturesHelp = new(
        "Virus definitions are how the antivirus recognises threats. Old definitions miss everything that appeared since.",
        new[] { "Open Windows Security, then Virus & threat protection.", "Under Virus & threat protection updates, choose Protection updates.", "Choose Check for updates." },
        "windowsdefender://threat", "Open Virus & threat protection",
        "Update-MpSignature");

    internal static readonly Guidance DefenderLastScanHelp = new(
        "A regular scan finds harmful files that slipped in earlier, before the definitions knew about them.",
        new[] { "Open Windows Security, then Virus & threat protection.", "Choose Quick scan. It usually takes a few minutes and you can keep working." },
        "windowsdefender://threat", "Open Virus & threat protection",
        "Start-MpScan -ScanType QuickScan");

    internal static readonly Guidance DefenderCloudHelp = new(
        "Cloud protection lets Defender check suspicious files against Microsoft's latest knowledge within seconds, which catches brand-new threats sooner.",
        new[] { "Open Windows Security.", "Choose Virus & threat protection, then Manage settings.", "Turn Cloud-delivered protection on." },
        "windowsdefender://threatsettings", "Open virus protection settings",
        "Set-MpPreference -MAPSReporting Advanced");

    internal static readonly Guidance ControlledFolderHelp = new(
        "Ransomware locks your files and demands payment. Controlled folder access only lets trusted programs change your Documents, Pictures and Desktop.",
        new[] { "Open Windows Security, then Virus & threat protection.", "Under Ransomware protection choose Manage ransomware protection.",
                "Turn Controlled folder access on.", "If a program you trust is blocked from saving, choose \"Allow an app through Controlled folder access\" and add it." },
        "windowsdefender://threat", "Open Virus & threat protection",
        "Set-MpPreference -EnableControlledFolderAccess Enabled");

    internal static readonly Guidance SmartScreenHelp = new(
        "SmartScreen warns you before you run a program from the internet that few people have downloaded, a common way harmful programs arrive.",
        new[] { "Open Windows Security.", "Choose App & browser control, then Reputation-based protection settings.", "Turn on Check apps and files." },
        "windowsdefender://appbrowser", "Open App & browser control");
}
