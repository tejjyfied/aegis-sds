using System.Diagnostics;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace AegisSDS.Core.Scanning;

/// <summary>The real probe: reads the registry and WMI on this computer. Nothing is ever written.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsProbe : ISystemProbe
{
    public DateTimeOffset Now => DateTimeOffset.Now;

    public string SystemDrive
    {
        get
        {
            string? drive = Environment.GetEnvironmentVariable("SystemDrive");
            return string.IsNullOrWhiteSpace(drive) ? "C:" : drive;
        }
    }

    public int? GetDword(RegHive hive, string subKey, string name)
    {
        object? value = ReadValue(hive, subKey, name);
        return value switch
        {
            int i => i,
            long l => unchecked((int)l),
            string s when int.TryParse(s, out int parsed) => parsed,
            _ => null
        };
    }

    public string? GetString(RegHive hive, string subKey, string name)
        => ReadValue(hive, subKey, name)?.ToString();

    private static object? ReadValue(RegHive hive, string subKey, string name)
        => WithKey(hive, subKey, key => key?.GetValue(name));

    public bool ValueExists(RegHive hive, string subKey, string name)
        => WithKey(hive, subKey, key => key?.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase) ?? false);

    public IReadOnlyList<string> GetValueNames(RegHive hive, string subKey)
        => WithKey(hive, subKey, key => (IReadOnlyList<string>?)key?.GetValueNames()) ?? Array.Empty<string>();

    public IReadOnlyList<string> GetSubKeyNames(RegHive hive, string subKey)
        => WithKey(hive, subKey, key => (IReadOnlyList<string>?)key?.GetSubKeyNames()) ?? Array.Empty<string>();

    private static T? WithKey<T>(RegHive hive, string subKey, Func<RegistryKey?, T?> read)
    {
        try
        {
            var baseKey = hive == RegHive.LocalMachine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser;
            using var root = RegistryKey.OpenBaseKey(baseKey, RegistryView.Registry64);
            using var key = root.OpenSubKey(subKey, writable: false);
            return read(key);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // A value we are not allowed to read is treated the same as one that is not there.
            return default;
        }
    }

    // ---------- Folders and files ----------

    public string? GetKnownFolder(KnownFolder folder)
    {
        string? path = folder switch
        {
            KnownFolder.Temp => Path.GetTempPath(),
            KnownFolder.Downloads => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
            KnownFolder.RoamingAppData => Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            KnownFolder.LocalAppData => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            KnownFolder.Public => Environment.GetEnvironmentVariable("PUBLIC"),
            KnownFolder.UserStartup => Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            KnownFolder.CommonStartup => Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
            KnownFolder.Windows => Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            KnownFolder.ProgramFiles => Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            KnownFolder.ProgramFilesX86 => Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            _ => null,
        };
        return string.IsNullOrWhiteSpace(path) ? null : Path.TrimEndingDirectorySeparator(path);
    }

    public IReadOnlyList<string> ListFiles(string folder)
    {
        try
        {
            return Directory.Exists(folder)
                ? Directory.EnumerateFiles(folder).Select(f => Path.GetFileName(f)).Take(500).ToList()
                : Array.Empty<string>();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Array.Empty<string>();
        }
    }

    public string? ReadSmallTextFile(string path, int maxBytes = 1_000_000)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length > maxBytes) return null;
            return File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    // ---------- Accounts ----------

    public AdminStatus GetCurrentUserAdminStatus()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            // With User Account Control, an administrator normally runs with a "filtered" token that is not elevated.
            // The token's elevation type tells us whether the account itself is an administrator.
            int type = TokenElevationType(identity.Token);
            if (type is 2 or 3) return AdminStatus.Administrator; // full (elevated) or limited (filtered admin)
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)
                ? AdminStatus.Administrator
                : AdminStatus.Standard;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or ExternalException)
        {
            return AdminStatus.Unknown;
        }
    }

    public IReadOnlyList<string>? GetLocalAdministrators()
    {
        try
        {
            // The Administrators group has a fixed ID (S-1-5-32-544), but its name depends on the Windows language.
            var groups = Query(@"root\CIMV2", "SELECT Name, Domain FROM Win32_Group WHERE LocalAccount=True AND SID='S-1-5-32-544'");
            if (groups.Count == 0) return null;
            string name = Convert.ToString(groups[0].GetValueOrDefault("Name")) ?? "";
            string domain = Convert.ToString(groups[0].GetValueOrDefault("Domain")) ?? "";
            if (name.Length == 0) return null;

            string Escape(string v) => v.Replace("\\", "\\\\").Replace("'", "\\'");
            var members = Query(@"root\CIMV2",
                $"SELECT PartComponent FROM Win32_GroupUser WHERE GroupComponent=\"Win32_Group.Domain='{Escape(domain)}',Name='{Escape(name)}'\"");
            return members
                .Select(m => Convert.ToString(m.GetValueOrDefault("PartComponent")) ?? "")
                .Select(part =>
                {
                    int i = part.LastIndexOf("Name=\"", StringComparison.Ordinal);
                    return i < 0 ? part : part[(i + 6)..].TrimEnd('"');
                })
                .Where(n => n.Length > 0)
                .ToList();
        }
        catch (ProbeUnavailableException)
        {
            return null;
        }
    }

    public PasswordPolicyInfo? GetPasswordPolicy()
    {
        IntPtr info0 = IntPtr.Zero, info3 = IntPtr.Zero;
        try
        {
            if (NetUserModalsGet(null, 0, out info0) != 0 || info0 == IntPtr.Zero) return null;
            int minLength = Marshal.ReadInt32(info0, 0); // USER_MODALS_INFO_0.usrmod0_min_passwd_len
            int threshold = 0;
            if (NetUserModalsGet(null, 3, out info3) == 0 && info3 != IntPtr.Zero)
                threshold = Marshal.ReadInt32(info3, 8); // USER_MODALS_INFO_3.usrmod3_lockout_threshold
            return new PasswordPolicyInfo(minLength, threshold);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
        finally
        {
            if (info0 != IntPtr.Zero) NetApiBufferFree(info0);
            if (info3 != IntPtr.Zero) NetApiBufferFree(info3);
        }
    }

    // ---------- Programs ----------

    public IReadOnlyList<RunningProcess> GetProcesses()
    {
        var list = new List<RunningProcess>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    list.Add(new RunningProcess(process.Id, process.ProcessName, ImagePath(process.Id)));
                }
                catch (InvalidOperationException)
                {
                    // It ended while we were looking.
                }
            }
        }
        return list;
    }

    private static string? ImagePath(int pid)
    {
        // "Limited information" access works for most programs without administrator rights.
        IntPtr handle = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var buffer = new StringBuilder(1024);
            int size = buffer.Capacity;
            return QueryFullProcessImageName(handle, 0, buffer, ref size) ? buffer.ToString(0, size) : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public IReadOnlyList<ListeningPort> GetListeningPorts()
    {
        var ports = new List<ListeningPort>();
        try
        {
            ReadTcp(ports, AfInet);
            ReadTcp(ports, AfInet6);
            ReadUdp(ports, AfInet);
            ReadUdp(ports, AfInet6);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or ExternalException)
        {
            ports.Clear();
        }

        if (ports.Count == 0)
        {
            // Fallback without owners: the managed list of listeners.
            try
            {
                var props = IPGlobalProperties.GetIPGlobalProperties();
                ports.AddRange(props.GetActiveTcpListeners().Select(e => new ListeningPort("TCP", e.Port, e.Address.ToString(), null, null)));
                ports.AddRange(props.GetActiveUdpListeners().Select(e => new ListeningPort("UDP", e.Port, e.Address.ToString(), null, null)));
            }
            catch (NetworkInformationException)
            {
                // Nothing readable.
            }
        }

        var names = new Dictionary<int, string?>();
        return ports
            .Select(p => p.ProcessId is int pid ? p with { ProcessName = NameOf(pid, names) } : p)
            .DistinctBy(p => (p.Protocol, p.Port, p.Address))
            .OrderBy(p => p.Port)
            .ToList();
    }

    private static string? NameOf(int pid, Dictionary<int, string?> cache)
    {
        if (cache.TryGetValue(pid, out var name)) return name;
        try
        {
            using var p = Process.GetProcessById(pid);
            name = pid == 4 ? "System" : p.ProcessName;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            name = null;
        }
        cache[pid] = name;
        return name;
    }

    private const int AfInet = 2, AfInet6 = 23;

    private static void ReadTcp(List<ListeningPort> ports, int family)
    {
        // TCP_TABLE_OWNER_PID_LISTENER = 3
        ReadTable(family, (IntPtr buf, ref int len) => GetExtendedTcpTable(buf, ref len, false, family, 3, 0), (table, count) =>
        {
            int rowSize = family == AfInet ? 24 : 56;
            for (int i = 0; i < count; i++)
            {
                IntPtr row = table + 4 + i * rowSize;
                if (family == AfInet)
                {
                    var address = new IPAddress(unchecked((uint)Marshal.ReadInt32(row, 4)));
                    ports.Add(new ListeningPort("TCP", Port(Marshal.ReadInt32(row, 8)), address.ToString(), Marshal.ReadInt32(row, 20), null));
                }
                else
                {
                    byte[] bytes = new byte[16];
                    Marshal.Copy(row, bytes, 0, 16);
                    ports.Add(new ListeningPort("TCP", Port(Marshal.ReadInt32(row, 20)), new IPAddress(bytes).ToString(), Marshal.ReadInt32(row, 52), null));
                }
            }
        });
    }

    private static void ReadUdp(List<ListeningPort> ports, int family)
    {
        // UDP_TABLE_OWNER_PID = 1
        ReadTable(family, (IntPtr buf, ref int len) => GetExtendedUdpTable(buf, ref len, false, family, 1, 0), (table, count) =>
        {
            int rowSize = family == AfInet ? 12 : 28;
            for (int i = 0; i < count; i++)
            {
                IntPtr row = table + 4 + i * rowSize;
                if (family == AfInet)
                {
                    var address = new IPAddress(unchecked((uint)Marshal.ReadInt32(row, 0)));
                    ports.Add(new ListeningPort("UDP", Port(Marshal.ReadInt32(row, 4)), address.ToString(), Marshal.ReadInt32(row, 8), null));
                }
                else
                {
                    byte[] bytes = new byte[16];
                    Marshal.Copy(row, bytes, 0, 16);
                    ports.Add(new ListeningPort("UDP", Port(Marshal.ReadInt32(row, 20)), new IPAddress(bytes).ToString(), Marshal.ReadInt32(row, 24), null));
                }
            }
        });
    }

    private delegate uint TableCall(IntPtr buffer, ref int length);

    private static void ReadTable(int family, TableCall call, Action<IntPtr, int> parse)
    {
        int length = 0;
        call(IntPtr.Zero, ref length); // asks how big the buffer must be
        if (length <= 0) return;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(length);
            try
            {
                uint result = call(buffer, ref length);
                if (result == 122) continue; // ERROR_INSUFFICIENT_BUFFER: the table grew, try again
                if (result != 0) return;
                parse(buffer, Marshal.ReadInt32(buffer));
                return;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    /// <summary>Ports are stored in network byte order in the low 16 bits.</summary>
    private static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

    // ---------- Native calls (all read-only) ----------

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int ipVersion, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int ipVersion, int tableClass, uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserModalsGet(string? server, int level, out IntPtr buffer);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int infoClass, out int info, int length, out int returned);

    private static int TokenElevationType(IntPtr token) =>
        GetTokenInformation(token, 18 /* TokenElevationType */, out int type, sizeof(int), out _) ? type : 0;

    public IReadOnlyList<IReadOnlyDictionary<string, object?>> Query(string scope, string query)
    {
        try
        {
            var options = new ConnectionOptions { Impersonation = ImpersonationLevel.Impersonate };
            var managementScope = new ManagementScope(scope, options);
            managementScope.Connect();

            using var searcher = new ManagementObjectSearcher(managementScope, new ObjectQuery(query));
            var rows = new List<IReadOnlyDictionary<string, object?>>();
            using var results = searcher.Get();
            foreach (ManagementBaseObject row in results)
            {
                var values = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (PropertyData property in row.Properties)
                    values[property.Name] = property.Value;
                rows.Add(values);
                row.Dispose();
            }
            return rows;
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new ProbeUnavailableException("Windows denied access to this information.", accessDenied: true, ex);
        }
        catch (ManagementException ex) when (ex.ErrorCode == ManagementStatus.AccessDenied)
        {
            throw new ProbeUnavailableException("Windows denied access to this information.", accessDenied: true, ex);
        }
        catch (Exception ex) when (ex is ManagementException or COMException)
        {
            throw new ProbeUnavailableException("This information is not available on this computer.", accessDenied: false, ex);
        }
    }
}
