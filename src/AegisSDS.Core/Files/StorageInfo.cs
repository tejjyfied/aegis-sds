using System.Management;
using System.Runtime.Versioning;

namespace AegisSDS.Core.Files;

public enum StorageKind { Unknown, HardDisk, SolidState, Removable, Network, CloudSynced }

/// <summary>
/// Works out what kind of storage a file is on, so the shredding screen can be honest about what overwriting achieves.
/// Best effort, read-only, no network.
/// </summary>
public static class StorageInfo
{
    public static StorageKind Detect(string path)
    {
        try
        {
            string full = Path.GetFullPath(path);
            if (IsCloudSynced(full)) return StorageKind.CloudSynced;
            if (full.StartsWith(@"\\", StringComparison.Ordinal)) return StorageKind.Network;

            string? root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root)) return StorageKind.Unknown;
            var drive = new DriveInfo(root);
            if (drive.DriveType == DriveType.Network) return StorageKind.Network;
            if (drive.DriveType == DriveType.Removable) return StorageKind.Removable;

            return OperatingSystem.IsWindows() ? DetectMedia(root[0]) : StorageKind.Unknown;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return StorageKind.Unknown;
        }
    }

    /// <summary>OneDrive, Google Drive, Dropbox and iCloud folders keep their own copies and version history online.</summary>
    public static bool IsCloudSynced(string fullPath)
    {
        foreach (string variable in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            string? folder = Environment.GetEnvironmentVariable(variable);
            if (!string.IsNullOrEmpty(folder) &&
                fullPath.StartsWith(Path.TrimEndingDirectorySeparator(folder) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        string p = fullPath.Replace('/', '\\');
        return p.Contains(@"\Google Drive\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\My Drive\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\Dropbox\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\iCloudDrive\", StringComparison.OrdinalIgnoreCase);
    }

    [SupportedOSPlatform("windows")]
    private static StorageKind DetectMedia(char driveLetter)
    {
        try
        {
            var scope = new ManagementScope(@"\\.\ROOT\Microsoft\Windows\Storage");
            using var partitions = new ManagementObjectSearcher(scope,
                new ObjectQuery($"SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter = '{char.ToUpperInvariant(driveLetter)}'"));
            foreach (ManagementObject partition in partitions.Get())
            {
                uint disk = Convert.ToUInt32(partition["DiskNumber"]);
                using var disks = new ManagementObjectSearcher(scope,
                    new ObjectQuery($"SELECT MediaType FROM MSFT_PhysicalDisk WHERE DeviceId = '{disk}'"));
                foreach (ManagementObject physical in disks.Get())
                {
                    return Convert.ToUInt16(physical["MediaType"]) switch
                    {
                        3 => StorageKind.HardDisk,
                        4 or 5 => StorageKind.SolidState,
                        _ => StorageKind.Unknown,
                    };
                }
            }
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException
                                       or InvalidCastException or FormatException)
        {
            // Not readable without admin on some PCs: say "unknown" rather than guess.
        }
        return StorageKind.Unknown;
    }

    /// <summary>The honest one-line message for the shredding screen.</summary>
    public static string ShredNote(StorageKind kind) => kind switch
    {
        StorageKind.HardDisk => "This is a hard disk. Overwriting works well here, but backups and shadow copies may still hold older copies.",
        StorageKind.SolidState => "This is an SSD. SSDs move data around inside the drive, so old copies of the file may survive. " +
                                  "Encrypting sensitive files first is what really protects them.",
        StorageKind.Removable => "This is a USB stick or memory card. They move data around inside, so old copies may survive.",
        StorageKind.Network => "This is on a network drive. The server may keep its own copies or backups.",
        StorageKind.CloudSynced => "This folder is synced to the cloud (OneDrive, Google Drive or similar). The cloud service may keep " +
                                   "earlier versions and a recycle bin online. Check there too.",
        _ => "Aegis could not tell what kind of drive this is. On SSDs and USB sticks old copies may survive.",
    };

    public const string WhyBestEffort =
        "Shredding overwrites the file's bytes where Windows says they are. But modern drives decide for themselves where data " +
        "really goes: SSDs and USB sticks spread writes around (wear levelling) and can keep old blocks out of reach. Cloud-synced " +
        "folders keep versions online, and Windows backups or shadow copies may hold copies too. That is why shredding is a " +
        "clean-up, not a guarantee. For sensitive files, encrypt them first, so any leftover copy is unreadable.";
}
