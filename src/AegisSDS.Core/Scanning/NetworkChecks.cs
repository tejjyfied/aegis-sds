namespace AegisSDS.Core.Scanning;

/// <summary>Network checks: open ports, Remote Desktop safety, shared folders, remote-access services and more.</summary>
public static partial class BuiltInChecks
{
    /// <summary>Ports that attackers look for, with a plain explanation and how serious an open one is.</summary>
    internal static readonly IReadOnlyDictionary<int, (string Name, string Why, FindingStatus Level)> RiskyPorts =
        new Dictionary<int, (string, string, FindingStatus)>
        {
            [21] = ("FTP file transfer", "sends passwords and files unencrypted", FindingStatus.Fail),
            [23] = ("Telnet", "remote control with no encryption at all", FindingStatus.Fail),
            [5900] = ("VNC remote control", "often has weak or no passwords", FindingStatus.Fail),
            [3389] = ("Remote Desktop", "a favourite target for password guessing", FindingStatus.Warn),
            [5985] = ("WinRM remote management", "lets someone run commands on this PC from the network", FindingStatus.Warn),
            [5986] = ("WinRM remote management (HTTPS)", "lets someone run commands on this PC from the network", FindingStatus.Warn),
            // Windows file sharing and RPC are open on almost every Windows PC. They are only a problem if the firewall is off.
            [135] = ("Windows RPC", "normal on Windows, but must never be reachable from the internet", FindingStatus.Pass),
            [139] = ("Windows file sharing (NetBIOS)", "normal on Windows, but must never be reachable from the internet", FindingStatus.Pass),
            [445] = ("Windows file sharing (SMB)", "normal on Windows, but must never be reachable from the internet; ransomware spreads through it", FindingStatus.Pass),
        };

    internal static CheckOutcome OpenPorts(ISystemProbe probe)
    {
        var ports = probe.GetListeningPorts().Where(p => p.OpenToNetwork).ToList();
        if (ports.Count == 0)
            return CheckOutcome.Unknown("The list of open network ports could not be read.");

        bool firewallFullyOn = Firewall(probe).Status == FindingStatus.Pass;
        var level = FindingStatus.Pass;
        var problems = new List<string>();
        foreach (var p in ports.Where(p => RiskyPorts.ContainsKey(p.Port)).DistinctBy(p => p.Port))
        {
            var (name, why, risk) = RiskyPorts[p.Port];
            if (risk == FindingStatus.Pass && !firewallFullyOn) risk = FindingStatus.Warn; // fine behind a firewall, not without one
            if (risk == FindingStatus.Pass) continue;
            problems.Add($"{p.Protocol} {p.Port} ({name}): {why}.");
            if (risk == FindingStatus.Fail || level == FindingStatus.Pass) level = risk == FindingStatus.Fail ? FindingStatus.Fail : FindingStatus.Warn;
        }

        var items = ports
            .Where(p => p.Protocol == "TCP" || RiskyPorts.ContainsKey(p.Port))
            .DistinctBy(p => (p.Protocol, p.Port))
            .Take(40)
            .Select(p => $"{p.Protocol} {p.Port}" + (RiskyPorts.TryGetValue(p.Port, out var r) ? $" ({r.Name})" : "")
                         + (p.ProcessName is { Length: > 0 } n ? $" — {n}" : ""))
            .ToList();
        int tcp = ports.Count(p => p.Protocol == "TCP");

        return level switch
        {
            FindingStatus.Fail => CheckOutcome.Fail(
                $"{Plural(problems.Count, "risky port is", "risky ports are")} open to the network. " + string.Join(" ", problems),
                "Close the program that opened it, or uninstall it if you do not use it. If you need it, ask an IT person to set it up safely.").WithItems(items),
            FindingStatus.Warn => CheckOutcome.Warn(
                $"{Plural(problems.Count, "port", "ports")} worth a look {(problems.Count == 1 ? "is" : "are")} open to the network. " + string.Join(" ", problems),
                "If you do not use these, turn them off. Make sure Windows Firewall is on for every network type.").WithItems(items),
            _ => CheckOutcome.Pass($"{Plural(tcp, "TCP port is", "TCP ports are")} open to the network, none of them on the list of risky ports" +
                                   (firewallFullyOn ? ", and the firewall is on." : ".")).WithItems(items),
        };
    }

    internal static CheckOutcome RdpNla(ISystemProbe probe)
    {
        int? deny = probe.GetDword(RegHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
        if (deny != 0) return CheckOutcome.Pass("Remote Desktop is off, so this does not apply.");
        int? nla = probe.GetDword(RegHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication");
        return nla == 1
            ? CheckOutcome.Pass("Remote Desktop asks for a password before showing the sign-in screen (Network Level Authentication).")
            : CheckOutcome.Fail("Remote Desktop is on without Network Level Authentication, so anyone on the network can reach the sign-in screen and attack it.",
                "Turn on \"Require devices to use Network Level Authentication\", or turn Remote Desktop off if you do not use it.");
    }

    internal static CheckOutcome SharedFolders(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> shares;
        try
        {
            shares = probe.Query(CimV2, "SELECT Name, Type FROM Win32_Share");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Unknown("The list of shared folders could not be read.");
        }

        // Type 0 = a shared disk folder. Names ending in $ are hidden admin shares Windows makes itself.
        var shared = shares
            .Where(s => Long(s, "Type") == 0 && !Str(s, "Name").EndsWith('$'))
            .Select(s => Str(s, "Name"))
            .Where(n => n.Length > 0)
            .ToList();
        if (shared.Count == 0) return CheckOutcome.Pass("No folders on this PC are shared with the network.");
        return CheckOutcome.Warn(
            $"{Plural(shared.Count, "folder is", "folders are")} shared with the network. Anyone with access to the network (or a harmful program on another PC) may be able to read them.",
            "Stop sharing any folder that does not need to be shared, and make sure the ones that do need a password.").WithItems(shared);
    }

    internal static CheckOutcome RemoteAssistance(ISystemProbe probe)
    {
        int? allow = probe.GetDword(RegHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp");
        return allow == 1
            ? CheckOutcome.Warn("Remote Assistance invitations are allowed. Scammers posing as \"support\" ask people to send them.",
                "Untick \"Allow Remote Assistance connections to this computer\" unless you use it.")
            : CheckOutcome.Pass("Remote Assistance is off.");
    }

    internal static CheckOutcome RemoteServices(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> services;
        try
        {
            services = probe.Query(CimV2, "SELECT Name, State FROM Win32_Service");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Unknown("The list of Windows services could not be read.");
        }

        var watch = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["WinRM"] = "Windows Remote Management (run commands from the network)",
            ["TlntSvr"] = "Telnet server (unencrypted remote control)",
            ["sshd"] = "OpenSSH server (remote command line)",
            ["RemoteRegistry"] = "Remote Registry (change settings from the network)",
        };
        var running = services
            .Where(s => watch.ContainsKey(Str(s, "Name")) && Str(s, "State").Equals("Running", StringComparison.OrdinalIgnoreCase))
            .Select(s => watch[Str(s, "Name")])
            .ToList();
        return running.Count == 0
            ? CheckOutcome.Pass("No remote-control services (WinRM, Telnet, SSH server, Remote Registry) are running.")
            : CheckOutcome.Warn($"{Plural(running.Count, "remote-control service is", "remote-control services are")} running. " +
                                "They let someone on the network control or change this PC.",
                "If nobody uses them, stop them and set them to Disabled.").WithItems(running);
    }

    internal static CheckOutcome NameResolution(ISystemProbe probe)
    {
        bool llmnrOff = probe.GetDword(RegHive.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast") == 0;
        var interfaces = probe.GetSubKeyNames(RegHive.LocalMachine, @"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces");
        bool netbiosOff = interfaces.Count > 0 && interfaces.All(i =>
            probe.GetDword(RegHive.LocalMachine, $@"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\{i}", "NetbiosOptions") == 2);

        string text = (llmnrOff, netbiosOff) switch
        {
            (true, true) => "LLMNR and NetBIOS name lookups are both off.",
            (true, false) => "LLMNR is off; NetBIOS name lookup is on (the Windows default).",
            (false, true) => "NetBIOS name lookup is off; LLMNR is on (the Windows default).",
            _ => "LLMNR and NetBIOS name lookups are on (the Windows default). On shared or public Wi-Fi, an attacker can abuse them to capture sign-in details.",
        };
        return CheckOutcome.Info(text);
    }

    internal static CheckOutcome Proxy(ISystemProbe probe)
    {
        const string key = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        string? script = probe.GetString(RegHive.CurrentUser, key, "AutoConfigURL");
        if (!string.IsNullOrWhiteSpace(script))
            return CheckOutcome.Info($"Web traffic follows a proxy script ({script}). If you or your IT person did not set this up, it could be redirecting your browsing.");
        if (probe.GetDword(RegHive.CurrentUser, key, "ProxyEnable") == 1)
        {
            string server = probe.GetString(RegHive.CurrentUser, key, "ProxyServer") ?? "unknown";
            return CheckOutcome.Info($"Web traffic goes through a proxy ({server}). If you or your IT person did not set this up, it could be watching your browsing.");
        }
        return CheckOutcome.Info("No proxy is set: web traffic goes straight out.");
    }

    internal static CheckOutcome HostsFile(ISystemProbe probe)
    {
        string? windows = probe.GetKnownFolder(KnownFolder.Windows);
        if (windows is null) return CheckOutcome.Unknown("The hosts file could not be found.");
        string? text = probe.ReadSmallTextFile(windows.TrimEnd('\\') + @"\System32\drivers\etc\hosts");
        if (text is null) return CheckOutcome.Unknown("The hosts file could not be read.");

        var entries = text.Split('\n')
            .Select(l => l.Split('#')[0].Trim())
            .Where(l => l.Length > 0)
            .Select(l => l.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            .Where(parts => parts.Length >= 2)
            .SelectMany(parts => parts.Skip(1).Select(host => $"{host} → {parts[0]}"))
            .Where(e => !e.StartsWith("localhost ", StringComparison.OrdinalIgnoreCase))
            .ToList();

        return entries.Count == 0
            ? CheckOutcome.Info("The hosts file has no custom entries (normal).")
            : CheckOutcome.Info($"The hosts file sends {Plural(entries.Count, "website name", "website names")} to a fixed address. Some programs do this on purpose; " +
                                "harmful programs do it to block security updates or fake websites. If you do not recognise them, ask an IT person.")
                .WithItems(entries.Take(20));
    }

    // ---------- Guidance ----------

    internal static readonly Guidance OpenPortsHelp = new(
        "An open port is a door into this PC from the network. Each one belongs to a program; the risky ones are often left open by remote-control or file-transfer programs.",
        new[] { "Look at the list below to see which program opened each port.", "If you do not use that program, close it or uninstall it (Settings → Apps).",
                "Keep Windows Firewall on for every network type, so the doors you do need are not open to strangers." },
        "windowsdefender://network", "Open Firewall & network protection");

    internal static readonly Guidance RdpNlaHelp = new(
        "Network Level Authentication makes people prove who they are before they even see the Remote Desktop sign-in screen, which stops most automated attacks.",
        new[] { "Open Settings → System → Remote Desktop.", "If you do not use Remote Desktop, turn it off.", "If you do, open Advanced settings and tick \"Require devices to use Network Level Authentication to connect\"." },
        "ms-settings:remotedesktop", "Open Remote Desktop settings",
        "Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1");

    internal static readonly Guidance SharedFoldersHelp = new(
        "Shared folders can be read by other computers on the network. If one of them gets a virus, it can reach your files too.",
        new[] { "In File Explorer, right-click each shared folder listed below and choose Properties → Sharing.", "Choose Advanced Sharing and untick \"Share this folder\" if it does not need to be shared.",
                "In Settings → Network & internet → Advanced network settings → Advanced sharing settings, keep \"Password protected sharing\" on." },
        "ms-settings:network-advancedsharing", "Open sharing settings");

    internal static readonly Guidance RemoteAssistanceHelp = new(
        "Remote Assistance lets someone you invite take control of this PC. Scammers who phone pretending to be \"Microsoft support\" use it.",
        new[] { "Open the Remote settings window (button below).", "Untick \"Allow Remote Assistance connections to this computer\".", "Choose OK." },
        "SystemPropertiesRemote.exe", "Open Remote settings");

    internal static readonly Guidance RemoteServicesHelp = new(
        "These services let someone control or change this PC over the network. They are rarely needed on a shop PC.",
        new[] { "Open Services (button below).", "Find each service listed, double-click it and choose Stop.", "Set Startup type to Disabled and choose OK. Ask your IT person first if you are not sure." },
        "services.msc", "Open Services",
        "Stop-Service RemoteRegistry; Set-Service RemoteRegistry -StartupType Disabled");

    internal static readonly Guidance NameResolutionHelp = new(
        "LLMNR and NetBIOS are old ways for PCs to find each other by name. On public or shared networks, an attacker can answer instead and trick the PC into sending sign-in details.",
        new[] { "Mostly a concern for laptops used on public Wi-Fi.", "An IT person can turn them off with a policy if nothing on your network relies on them." });

    internal static readonly Guidance ProxyHelp = new(
        "A proxy sits between this PC and the internet. A proxy you did not set up could be reading or changing what you browse.",
        new[] { "Open Settings → Network & internet → Proxy.", "If you do not recognise the setting, turn it off and ask your IT person." },
        "ms-settings:network-proxy", "Open proxy settings");

    internal static readonly Guidance HostsFileHelp = new(
        "The hosts file is an old list that tells Windows where websites are. Harmful programs sometimes change it to send you to fake sites or block security updates.",
        new[] { "Look at the entries listed below.", "If you do not recognise them, run a full scan in Windows Security and ask an IT person to check the file." });
}
