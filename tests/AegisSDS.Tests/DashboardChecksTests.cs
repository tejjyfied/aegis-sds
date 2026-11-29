using AegisSDS.Core.Dashboard;
using AegisSDS.Core.Scanning;
using Xunit;

namespace AegisSDS.Tests;

/// <summary>The Phase 5 checks: Defender, network and ports, programs and startup, accounts. All on FakeProbe.</summary>
public class DashboardChecksTests
{
    private static ScanFinding Run(string id, ISystemProbe probe) =>
        new VulnerabilityScanner(probe).RunOne(id) ?? throw new InvalidOperationException("No check " + id);

    private static (string, object?)[] Row(params (string, object?)[] pairs) => pairs;

    private static FakeProbe Defender(params (string, object?)[] values) =>
        FakeProbe.Healthy().Rows("MSFT_MpComputerStatus", values);

    // ---------- Defender ----------

    [Fact]
    public void Defender_RealTimeOff_Fails()
        => Assert.Equal(FindingStatus.Fail, Run("defender-realtime", Defender(("AMRunningMode", "Normal"), ("RealTimeProtectionEnabled", false))).Status);

    [Fact]
    public void Defender_PassiveBecauseOtherAntivirus_IsNotChecked_NotFailed()
    {
        var f = Run("defender-realtime", Defender(("AMRunningMode", "Passive Mode"), ("RealTimeProtectionEnabled", false)));
        Assert.Equal(FindingStatus.Unknown, f.Status);
        Assert.Contains("Another antivirus", f.Detail);
    }

    [Fact]
    public void Defender_Unreadable_IsNotChecked()
        => Assert.Equal(FindingStatus.Unknown, Run("defender-tamper", FakeProbe.Healthy().Fails("MSFT_MpComputerStatus", accessDenied: true)).Status);

    [Theory]
    [InlineData(1u, FindingStatus.Pass)]
    [InlineData(5u, FindingStatus.Warn)]
    [InlineData(30u, FindingStatus.Fail)]
    public void Defender_SignatureAge(uint days, FindingStatus expected)
        => Assert.Equal(expected, Run("defender-signatures", Defender(("AMRunningMode", "Normal"), ("AntivirusSignatureAge", days))).Status);

    [Fact]
    public void Defender_NeverScanned_Warns()
    {
        var f = Run("defender-lastscan", Defender(("AMRunningMode", "Normal"), ("QuickScanAge", 4294967295u), ("FullScanAge", 4294967295u)));
        Assert.Equal(FindingStatus.Warn, f.Status);
        Assert.Contains("never", f.Detail);
    }

    [Fact]
    public void Defender_CloudOff_Warns_AndRansomwareIsInfoOnly()
    {
        var probe = FakeProbe.Healthy().Rows("MSFT_MpPreference", Row(("MAPSReporting", (byte)0), ("EnableControlledFolderAccess", (byte)0)));
        Assert.Equal(FindingStatus.Warn, Run("defender-cloud", probe).Status);
        Assert.Equal(FindingStatus.Info, Run("ransomware", probe).Status);
    }

    [Fact]
    public void SmartScreen_Off_Warns()
        => Assert.Equal(FindingStatus.Warn, Run("smartscreen", FakeProbe.Healthy().Text(RegHive.LocalMachine, Paths.Explorer, "SmartScreenEnabled", "Off")).Status);

    // ---------- Network and ports ----------

    [Fact]
    public void Ports_TelnetOpenToNetwork_Fails_WithPlainExplanation()
    {
        var probe = FakeProbe.Healthy();
        probe.Ports.Add(new ListeningPort("TCP", 23, "0.0.0.0", 99, "tlntsvr"));
        var f = Run("open-ports", probe);
        Assert.Equal(FindingStatus.Fail, f.Status);
        Assert.Contains("Telnet", f.Detail);
        Assert.Contains(f.Items, i => i.Contains("23") && i.Contains("tlntsvr"));
    }

    [Fact]
    public void Ports_RdpOpen_Warns()
    {
        var probe = FakeProbe.Healthy();
        probe.Ports.Add(new ListeningPort("TCP", 3389, "::", 900, "svchost"));
        Assert.Equal(FindingStatus.Warn, Run("open-ports", probe).Status);
    }

    [Fact]
    public void Ports_OnlyOnThisPc_AreIgnored()
    {
        var probe = FakeProbe.Healthy();
        probe.Ports.Add(new ListeningPort("TCP", 5900, "127.0.0.1", 50, "vnc"));
        Assert.Equal(FindingStatus.Pass, Run("open-ports", probe).Status);
    }

    [Fact]
    public void Ports_FileSharing_FineBehindFirewall_WarnsWithout()
    {
        Assert.Equal(FindingStatus.Pass, Run("open-ports", FakeProbe.Healthy()).Status); // 135 and 445 open, firewall on

        var noFirewall = FakeProbe.Healthy().Dword(RegHive.LocalMachine, Paths.Firewall("PublicProfile"), "EnableFirewall", 0);
        Assert.Equal(FindingStatus.Warn, Run("open-ports", noFirewall).Status);
    }

    [Fact]
    public void Ports_Unreadable_IsNotChecked()
        => Assert.Equal(FindingStatus.Unknown, Run("open-ports", new FakeProbe()).Status);

    [Fact]
    public void RdpOnWithoutNla_Fails_WithNla_Passes()
    {
        var on = FakeProbe.Healthy().Dword(RegHive.LocalMachine, Paths.TerminalServer, "fDenyTSConnections", 0);
        Assert.Equal(FindingStatus.Fail, Run("rdp-nla", on).Status);
        on.Dword(RegHive.LocalMachine, Paths.RdpTcp, "UserAuthentication", 1);
        Assert.Equal(FindingStatus.Pass, Run("rdp-nla", on).Status);
    }

    [Fact]
    public void SharedFolder_Warns_AdminSharesIgnored()
    {
        var probe = FakeProbe.Healthy().Rows("Win32_Share",
            Row(("Name", "C$"), ("Type", 2147483648u)),
            Row(("Name", "Accounts"), ("Type", 0u)));
        var f = Run("shares", probe);
        Assert.Equal(FindingStatus.Warn, f.Status);
        Assert.Equal(new[] { "Accounts" }, f.Items);
    }

    [Fact]
    public void RemoteServices_RunningRemoteRegistry_Warns()
    {
        var probe = FakeProbe.Healthy().Rows("Win32_Service", Row(("Name", "RemoteRegistry"), ("State", "Running")));
        Assert.Equal(FindingStatus.Warn, Run("remote-services", probe).Status);
    }

    [Fact]
    public void RemoteAssistance_On_Warns()
        => Assert.Equal(FindingStatus.Warn, Run("remote-assistance",
            FakeProbe.Healthy().Dword(RegHive.LocalMachine, Paths.RemoteAssistance, "fAllowToGetHelp", 1)).Status);

    [Fact]
    public void Proxy_And_Hosts_AreInformationOnly()
    {
        var probe = FakeProbe.Healthy()
            .Dword(RegHive.CurrentUser, Paths.InternetSettings, "ProxyEnable", 1)
            .Text(RegHive.CurrentUser, Paths.InternetSettings, "ProxyServer", "10.0.0.5:8080");
        probe.TextFiles[@"C:\Windows\System32\drivers\etc\hosts"] = "127.0.0.1 localhost\n0.0.0.0 update.microsoft.com # blocked\n";

        var proxy = Run("proxy", probe);
        Assert.Equal(FindingStatus.Info, proxy.Status);
        Assert.Contains("10.0.0.5:8080", proxy.Detail);

        var hosts = Run("hosts", probe);
        Assert.Equal(FindingStatus.Info, hosts.Status);
        Assert.Contains(hosts.Items, i => i.Contains("update.microsoft.com"));
        Assert.DoesNotContain(hosts.Items, i => i.StartsWith("localhost"));
    }

    // ---------- Programs and startup ----------

    [Fact]
    public void ProgramInDownloads_IsWorthALook_NeverCalledMalware()
    {
        var probe = FakeProbe.Healthy();
        probe.Processes.Add(new RunningProcess(9, "invoice", @"C:\Users\Ali\Downloads\invoice.exe"));
        var f = Run("unusual-processes", probe);
        Assert.Equal(FindingStatus.Warn, f.Status);
        Assert.Contains("worth a look", f.Detail);
        Assert.DoesNotContain("malware", f.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(f.Items, i => i.Contains("invoice") && i.Contains("Downloads"));
    }

    [Fact]
    public void StartupItemInTemp_Warns_ProgramFilesIsFine()
    {
        Assert.Equal(FindingStatus.Pass, Run("startup-items", FakeProbe.Healthy()).Status);

        var probe = FakeProbe.Healthy().Text(RegHive.LocalMachine, Paths.RunMachine, "Updater", @"C:\Users\Ali\AppData\Local\Temp\upd.exe -silent");
        var f = Run("startup-items", probe);
        Assert.Equal(FindingStatus.Warn, f.Status);
        Assert.Contains(f.Items, i => i.Contains("Updater") && i.Contains("Temp"));
    }

    [Fact]
    public void StartupFolderFiles_AreListed()
    {
        var probe = FakeProbe.Healthy();
        probe.FolderFiles[probe.Folders[KnownFolder.UserStartup]] = new() { "desktop.ini", "Notes.lnk" };
        var f = Run("startup-items", probe);
        Assert.Contains(f.Items, i => i.StartsWith("Notes.lnk"));
        Assert.DoesNotContain(f.Items, i => i.StartsWith("desktop.ini"));
    }

    [Fact]
    public void RemoteTools_AreInformationOnly()
    {
        var probe = FakeProbe.Healthy();
        probe.Processes.Add(new RunningProcess(10, "AnyDesk", @"C:\Program Files (x86)\AnyDesk\AnyDesk.exe"));
        var f = Run("remote-tools", probe);
        Assert.Equal(FindingStatus.Info, f.Status);
        Assert.Contains("AnyDesk", f.Detail);
    }

    // ---------- Accounts ----------

    [Fact]
    public void DayToDayAdministrator_Warns()
        => Assert.Equal(FindingStatus.Warn, Run("admin-user", new FakeProbe { Admin = AdminStatus.Administrator }).Status);

    [Fact]
    public void ManyAdministrators_Warns_ListsThem()
    {
        var f = Run("admin-count", new FakeProbe { Administrators = new() { "a", "b", "c" } });
        Assert.Equal(FindingStatus.Warn, f.Status);
        Assert.Equal(3, f.Items.Count);
        Assert.Equal(FindingStatus.Unknown, Run("admin-count", new FakeProbe { Administrators = null }).Status);
    }

    [Fact]
    public void BuiltInAdministratorOn_Warns()
    {
        var probe = new FakeProbe().Rows("Win32_UserAccount", Row(("Name", "Admin"), ("SID", "S-1-5-21-9-500"), ("Disabled", false)));
        Assert.Equal(FindingStatus.Warn, Run("builtin-admin", probe).Status);
    }

    [Fact]
    public void AutoLogon_StoredPassword_Fails_WithoutEverReadingIt()
    {
        var probe = FakeProbe.Healthy()
            .Text(RegHive.LocalMachine, Paths.Winlogon, "AutoAdminLogon", "1")
            .Text(RegHive.LocalMachine, Paths.Winlogon, "DefaultPassword", "hunter2");
        var f = Run("autologon", probe);
        Assert.Equal(FindingStatus.Fail, f.Status);
        Assert.Contains("plain text", f.Detail);
        Assert.DoesNotContain("hunter2", f.Detail);
        Assert.DoesNotContain("DefaultPassword", probe.StringsRead);
    }

    [Fact]
    public void AutoLogon_On_Fails_Off_Passes()
    {
        Assert.Equal(FindingStatus.Pass, Run("autologon", FakeProbe.Healthy()).Status);
        Assert.Equal(FindingStatus.Fail, Run("autologon", FakeProbe.Healthy().Text(RegHive.LocalMachine, Paths.Winlogon, "AutoAdminLogon", "1")).Status);
    }

    [Theory]
    [InlineData(8, 10, FindingStatus.Pass)]
    [InlineData(0, 10, FindingStatus.Warn)]
    [InlineData(12, 0, FindingStatus.Warn)]
    public void PasswordPolicy(int minLength, int lockout, FindingStatus expected)
        => Assert.Equal(expected, Run("password-policy", new FakeProbe { Policy = new PasswordPolicyInfo(minLength, lockout) }).Status);

    // ---------- Scoring, re-check and links ----------

    [Fact]
    public void InfoFindings_NeverChangeTheScore_NorAppearInFixFirst()
    {
        var healthy = new VulnerabilityScanner(FakeProbe.Healthy()).Scan();
        var probe = FakeProbe.Healthy().Dword(RegHive.CurrentUser, Paths.InternetSettings, "ProxyEnable", 1);
        probe.Processes.Add(new RunningProcess(10, "TeamViewer", null));
        var withInfo = new VulnerabilityScanner(probe).Scan();

        Assert.Equal(healthy.Score, withInfo.Score);
        var posture = SecurityPosture.Build(withInfo, vaultCreated: true);
        Assert.DoesNotContain(posture.Actions, a => a.Title is "Web proxy" or "Remote-control programs");
    }

    [Fact]
    public void ReCheck_UpdatesOneFinding_AndTheScore()
    {
        var probe = FakeProbe.Healthy().Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", 0);
        var scanner = new VulnerabilityScanner(probe);
        var scan = scanner.Scan();
        Assert.True(scan.Score < 100);

        probe.Dword(RegHive.LocalMachine, Paths.PoliciesSystem, "EnableLUA", 1); // the person fixed it
        var updated = scan.WithFinding(scanner.RunOne("uac")!);

        Assert.Equal(FindingStatus.Pass, updated.Findings.Single(f => f.Id == "uac").Status);
        Assert.Equal(100, updated.Score);
        Assert.Equal(scan.Findings.Count, updated.Findings.Count);
        Assert.Null(scanner.RunOne("no-such-check"));
    }

    [Fact]
    public void FindingsCarryTheirGuidance()
    {
        var f = Run("firewall", FakeProbe.Healthy());
        Assert.NotNull(f.Guidance);
        Assert.Equal("windowsdefender://network", f.Guidance!.Link);
        Assert.NotNull(f.Guidance.PowerShell);
    }

    [Theory]
    [InlineData("ms-settings:windowsupdate", true)]
    [InlineData("windowsdefender://threat", true)]
    [InlineData("services.msc", true)]
    [InlineData("cmd.exe", false)]
    [InlineData("powershell.exe", false)]
    [InlineData("https://example.com", false)]
    [InlineData("ms-settings:x & calc.exe", false)]
    [InlineData("C:\\Windows\\System32\\taskmgr.exe", false)]
    [InlineData("", false)]
    public void OnlySafeLinks_AreAllowed(string link, bool allowed)
        => Assert.Equal(allowed, GuidanceLinks.IsAllowed(link));
}
