namespace AegisSDS.Core.Scanning;

/// <summary>
/// Running programs and startup items. The wording is always "worth a look", never "this is malware":
/// a program in an unusual place is only a hint.
/// </summary>
public static partial class BuiltInChecks
{
    internal static CheckOutcome UnusualProcesses(ISystemProbe probe)
    {
        var processes = probe.GetProcesses();
        if (processes.Count == 0) return CheckOutcome.Unknown("The list of running programs could not be read.");

        var odd = processes
            .Where(p => p.Path is not null)
            .Select(p => (p.Name, Place: UnusualPlace(probe, p.Path)))
            .Where(x => x.Place is not null)
            .DistinctBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .Select(x => $"{x.Name} (running from {x.Place})")
            .ToList();

        return odd.Count == 0
            ? CheckOutcome.Pass($"None of the {processes.Count} running programs is running from Temp, Downloads or the Public folder.")
            : CheckOutcome.Warn(
                $"{Plural(odd.Count, "running program is", "running programs are")} running from a place programs do not normally run from. " +
                "This is worth a look; it is not proof of anything. Installers and some portable tools do this too.",
                "If you do not recognise it, close it in Task Manager and check the file on the Vulnerability Scanner page.").WithItems(odd);
    }

    internal static CheckOutcome StartupItems(ISystemProbe probe)
    {
        var entries = new List<(string Name, string Where, string? Path)>();
        foreach (var (hive, key, label) in new[]
        {
            (RegHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "you"),
            (RegHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "you, once"),
            (RegHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "everyone"),
            (RegHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "everyone, once"),
            (RegHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "everyone"),
        })
        {
            foreach (string name in probe.GetValueNames(hive, key))
            {
                string? command = probe.GetString(hive, key, name);
                if (string.IsNullOrWhiteSpace(command)) continue;
                entries.Add((name.Length == 0 ? "(unnamed)" : name, label, ProgramPath(command)));
            }
        }
        foreach (var (folder, label) in new[] { (KnownFolder.UserStartup, "you"), (KnownFolder.CommonStartup, "everyone") })
        {
            string? path = probe.GetKnownFolder(folder);
            if (path is null) continue;
            foreach (string file in probe.ListFiles(path).Where(f => !f.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)))
                entries.Add((file, label + ", Startup folder", Path.Combine(path, file)));
        }

        var items = entries
            .Select(e => (e, Place: UnusualPlace(probe, e.Path)))
            .Select(x => $"{x.e.Name} (starts for {x.e.Where})" + (x.Place is null ? "" : $" ⚠ runs from {x.Place}"))
            .ToList();
        int unusual = entries.Count(e => UnusualPlace(probe, e.Path) is not null);

        if (entries.Count == 0) return CheckOutcome.Pass("No programs are set to start automatically from the usual places.");
        return unusual == 0
            ? CheckOutcome.Pass($"{Plural(entries.Count, "program starts", "programs start")} automatically when you sign in. None runs from an unusual place.").WithItems(items)
            : CheckOutcome.Warn(
                $"{Plural(unusual, "program that starts", "programs that start")} automatically {(unusual == 1 ? "runs" : "run")} from Temp, Downloads or the Public folder. " +
                "This is worth a look: harmful programs often hide there, but some installers do it too.",
                "If you do not recognise it, turn it off under Settings → Apps → Startup and check the file on the Vulnerability Scanner page.").WithItems(items);
    }

    /// <summary>Remote-control programs. Useful when you installed them; dangerous when a scammer did.</summary>
    internal static readonly IReadOnlyDictionary<string, string> RemoteTools = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["AnyDesk"] = "AnyDesk",
        ["TeamViewer"] = "TeamViewer",
        ["TeamViewer_Service"] = "TeamViewer",
        ["rustdesk"] = "RustDesk",
        ["ScreenConnect.ClientService"] = "ScreenConnect",
        ["ScreenConnect.WindowsClient"] = "ScreenConnect",
        ["SRService"] = "Splashtop",
        ["SRServer"] = "Splashtop",
        ["LogMeIn"] = "LogMeIn",
        ["LMIGuardianSvc"] = "LogMeIn",
        ["winvnc"] = "UltraVNC",
        ["tvnserver"] = "TightVNC",
        ["vncserver"] = "RealVNC",
        ["remoting_host"] = "Chrome Remote Desktop",
        ["parsecd"] = "Parsec",
        ["AA_v3"] = "Ammyy Admin",
        ["Supremo"] = "Supremo",
        ["dwagent"] = "DWService",
        ["QuickAssist"] = "Microsoft Quick Assist",
    };

    internal static CheckOutcome RemoteAccessTools(ISystemProbe probe)
    {
        var processes = probe.GetProcesses();
        if (processes.Count == 0) return CheckOutcome.Unknown("The list of running programs could not be read.");
        var found = processes
            .Where(p => RemoteTools.ContainsKey(p.Name))
            .Select(p => RemoteTools[p.Name])
            .Distinct()
            .ToList();
        return found.Count == 0
            ? CheckOutcome.Info("No remote-control program (such as AnyDesk or TeamViewer) is running.")
            : CheckOutcome.Info($"{Plural(found.Count, "remote-control program is", "remote-control programs are")} running: {string.Join(", ", found)}. " +
                                "That is fine if you or your IT person use it. If someone you do not know asked you to install it, close it and uninstall it now.")
                .WithItems(found);
    }

    // ---------- Guidance ----------

    internal static readonly Guidance UnusualProcessesHelp = new(
        "Proper programs are installed in Program Files. Programs running from Temp, Downloads or the Public folder were often just downloaded or unpacked, which is how many harmful programs start.",
        new[] { "Open Task Manager (button below) and find the program listed.", "If you do not recognise it, right-click it and choose End task.",
                "Check the file on the Vulnerability Scanner page, then delete it if it is flagged or you do not need it." },
        "taskmgr.exe", "Open Task Manager");

    internal static readonly Guidance StartupItemsHelp = new(
        "Programs that start by themselves run every time you sign in. Harmful programs add themselves here so they survive a restart.",
        new[] { "Open Settings → Apps → Startup (button below).", "Turn off anything you do not recognise or do not need at start-up.",
                "For items marked ⚠, check the file on the Vulnerability Scanner page." },
        "ms-settings:startupapps", "Open Startup apps");

    internal static readonly Guidance RemoteToolsHelp = new(
        "Remote-control programs let someone use this PC from far away. Scammers often phone shops and ask staff to install one.",
        new[] { "If you or your IT person use it, nothing to do.", "If not, close it (Task Manager), uninstall it (Settings → Apps), and change your passwords from another device." },
        "taskmgr.exe", "Open Task Manager");
}
