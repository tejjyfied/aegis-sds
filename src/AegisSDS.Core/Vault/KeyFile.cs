using System.Security.Cryptography;
using System.Text;

namespace AegisSDS.Core.Vault;

/// <summary>
/// A key file is a second factor: a file whose contents are mixed into the vault key, so the vault needs
/// both the master password and the file. It works fully offline, the same idea KeePassXC uses.
/// If the file is lost or changed, the vault cannot be opened by anyone.
/// </summary>
public static class KeyFile
{
    /// <summary>Largest file accepted as a key file. Hashing a huge file would make every unlock slow.</summary>
    public const long MaxSize = 50L * 1024 * 1024;

    private const string Header = "AEGIS-SDS-KEYFILE-1";

    /// <summary>
    /// Writes a new key file with 64 random bytes. Refuses to overwrite an existing file,
    /// so a key file can never be replaced by accident.
    /// </summary>
    public static void Create(string path)
    {
        byte[] secret = RandomNumberGenerator.GetBytes(64);
        try
        {
            string text = Header + "\r\n" +
                          "Keep this file safe and do not edit it. Without it, your Aegis SDS vault cannot be opened.\r\n" +
                          Convert.ToBase64String(secret) + "\r\n";
            using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            byte[] bytes = Encoding.ASCII.GetBytes(text);
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>SHA-256 of the whole file. Any file can be a key file, as long as it never changes.</summary>
    /// <exception cref="InvalidDataException">The file is empty or too big.</exception>
    public static byte[] Hash(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length == 0) throw new InvalidDataException("That key file is empty.");
        if (stream.Length > MaxSize) throw new InvalidDataException("That file is too big to use as a key file (over 50 MB).");
        return SHA256.HashData(stream);
    }

    /// <summary>Combines the password key with the key file's hash. Neither alone gives the result.</summary>
    internal static byte[] Mix(byte[] passwordKey, byte[] keyFileHash)
    {
        byte[] label = "AegisSDS key file v1"u8.ToArray();
        byte[] data = new byte[label.Length + keyFileHash.Length];
        label.CopyTo(data, 0);
        keyFileHash.CopyTo(data, label.Length);
        try
        {
            return HMACSHA256.HashData(passwordKey, data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }
}
