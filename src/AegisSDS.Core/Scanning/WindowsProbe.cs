using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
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
    {
        try
        {
            var baseKey = hive == RegHive.LocalMachine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser;
            using var root = RegistryKey.OpenBaseKey(baseKey, RegistryView.Registry64);
            using var key = root.OpenSubKey(subKey, writable: false);
            return key?.GetValue(name);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // A value we are not allowed to read is treated the same as one that is not there.
            return null;
        }
    }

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
