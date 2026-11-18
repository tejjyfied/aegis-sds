using AegisSDS.Core.Crypto;
using AegisSDS.Core.Security;

namespace AegisSDS.Core.Files;

/// <summary>
/// File Encryption module: turns a file into an Aegis container (.aegis) and back.
///
///  - The original file is never modified or deleted.
///  - Output is written to a temporary file and only moved into place when the operation succeeds,
///    so a failed or cancelled run never leaves a half-written or partly decrypted file behind.
///  - The container format and the integrity check live in <see cref="CryptoEngine"/>.
/// </summary>
public sealed class FileEncryptionService
{
    public const string Extension = ".aegis";

    private readonly int _iterations;

    public FileEncryptionService(int iterations = CryptoEngine.DefaultIterations)
    {
        _iterations = iterations;
    }

    public static string SuggestEncryptedPath(string sourcePath) => sourcePath + Extension;

    public static string SuggestDecryptedPath(string encryptedPath) =>
        encryptedPath.Length > Extension.Length && encryptedPath.EndsWith(Extension, StringComparison.OrdinalIgnoreCase)
            ? encryptedPath[..^Extension.Length]
            : encryptedPath + ".decrypted";

    /// <exception cref="ArgumentException">Password too short, or destination is the source file.</exception>
    /// <exception cref="IOException">Destination exists and <paramref name="overwrite"/> is false.</exception>
    public void Encrypt(string sourcePath, string destinationPath, string password, bool overwrite = false)
    {
        // The file name is passed in so a password built from it is treated as easy to guess.
        var strength = PasswordStrength.Evaluate(password, new[] { Path.GetFileNameWithoutExtension(sourcePath) });
        if (!strength.IsAcceptable)
            throw new ArgumentException("That password is too easy to guess. " + strength.Message, nameof(password));

        Process(sourcePath, destinationPath, overwrite,
            (input, output) => CryptoEngine.EncryptFile(input, output, password, _iterations));
    }

    /// <exception cref="InvalidDataException">Wrong password, modified file, or not an Aegis container.</exception>
    public void Decrypt(string sourcePath, string destinationPath, string password, bool overwrite = false)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Enter the password.", nameof(password));

        Process(sourcePath, destinationPath, overwrite,
            (input, output) => CryptoEngine.DecryptFile(input, output, password));
    }

    private static void Process(string sourcePath, string destinationPath, bool overwrite, Action<Stream, Stream> work)
    {
        ArgumentException.ThrowIfNullOrEmpty(sourcePath);
        ArgumentException.ThrowIfNullOrEmpty(destinationPath);

        string source = Path.GetFullPath(sourcePath);
        string destination = Path.GetFullPath(destinationPath);

        if (string.Equals(source, destination, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The destination must be a different file from the source.");
        if (!File.Exists(source))
            throw new FileNotFoundException("The file was not found.", source);
        if (File.Exists(destination) && !overwrite)
            throw new IOException("The destination file already exists.");

        string temp = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                work(input, output);
            }

            File.Move(temp, destination, overwrite);
        }
        catch
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch { /* best effort */ }
            throw;
        }
    }
}
