using System.Security.Cryptography;
using AegisSDS.Core.Crypto;
using AegisSDS.Core.Security;

namespace AegisSDS.Core.Files;

public enum FileOpStatus
{
    /// <summary>Encrypted (and verified) or decrypted.</summary>
    Done,

    /// <summary>Wrong password, or the file was changed after it was encrypted. The two look the same on purpose.</summary>
    WrongPasswordOrChanged,

    /// <summary>Not an Aegis file, or damaged.</summary>
    NotAegisFile,

    /// <summary>The encrypted copy did not decrypt back to the same data. The original was not touched.</summary>
    VerifyFailed,

    /// <summary>Could not read or write (in use, no permission, disk full, missing).</summary>
    Failed,

    Cancelled,
}

/// <summary>One file's result. <see cref="Message"/> is plain words for the screen; it never contains a password.</summary>
public sealed record FileOpResult(string Source, string? Output, FileOpStatus Status, string Message)
{
    public bool Succeeded => Status == FileOpStatus.Done;
}

public sealed record EncryptOptions
{
    /// <summary>Give the .aegis file a neutral name ("Encrypted file 2026-11-28 1.aegis"). The real name is stored inside, encrypted.</summary>
    public bool HideName { get; init; }

    /// <summary>Where to write the result. Null: next to the source file.</summary>
    public string? OutputFolder { get; init; }
}

/// <summary>
/// File Encryption module: turns a file into an Aegis container (.aegis) and back.
///
///  - The original file is never modified or deleted here. What happens to it afterwards is decided by the caller,
///    and only after the new file has been verified.
///  - Every encrypted file is verified before it is put in place: it is decrypted again (HMAC checked) and its
///    SHA-256 compared with the original's. A failed check leaves nothing behind.
///  - Output goes to a temporary file that is only moved into place when everything succeeded,
///    so a failed or cancelled run never leaves a half-written file.
///  - An existing file is never overwritten by the batch methods: a free name such as "report (2).pdf" is chosen.
/// </summary>
public sealed class FileEncryptionService
{
    public const string Extension = ".aegis";

    private readonly int _iterations;

    public FileEncryptionService(int iterations = CryptoEngine.DefaultIterations)
    {
        _iterations = iterations;
    }

    public static bool IsAegisFile(string path) => path.EndsWith(Extension, StringComparison.OrdinalIgnoreCase);

    public static string SuggestEncryptedPath(string sourcePath) => sourcePath + Extension;

    public static string SuggestDecryptedPath(string encryptedPath) =>
        encryptedPath.Length > Extension.Length && IsAegisFile(encryptedPath)
            ? encryptedPath[..^Extension.Length]
            : encryptedPath + ".decrypted";

    // ---------- Simple API (explicit destination) ----------

    /// <exception cref="ArgumentException">Password too easy to guess, or destination is the source file.</exception>
    /// <exception cref="IOException">Destination exists and <paramref name="overwrite"/> is false.</exception>
    /// <exception cref="InvalidDataException">The encrypted copy failed verification (nothing was written).</exception>
    public void Encrypt(string sourcePath, string destinationPath, string password, bool overwrite = false)
    {
        RequireStrong(password, sourcePath);
        WriteVerified(sourcePath, destinationPath, password, Path.GetFileName(sourcePath), overwrite, null, default);
    }

    /// <exception cref="InvalidDataException">Wrong password, modified file, or not an Aegis container.</exception>
    public void Decrypt(string sourcePath, string destinationPath, string password, bool overwrite = false)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Enter the password.", nameof(password));

        string source = Path.GetFullPath(sourcePath);
        string destination = Path.GetFullPath(destinationPath);
        CheckPaths(source, destination, overwrite);

        string temp = TempOf(destination);
        try
        {
            using (var input = OpenRead(source))
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                CryptoEngine.DecryptFile(input, output, password);
            }
            File.Move(temp, destination, overwrite);
        }
        catch
        {
            DeleteQuietly(temp);
            throw;
        }
    }

    // ---------- Batch-friendly API (chooses names, never overwrites, never throws for a single file) ----------

    /// <summary>Encrypts one file, verifies it, and puts it in place under a free name.</summary>
    public FileOpResult EncryptOne(string sourcePath, string password, EncryptOptions options,
        IProgress<long>? progress = null, CancellationToken cancel = default)
    {
        string source = Path.GetFullPath(sourcePath);
        try
        {
            RequireStrong(password, source);
            if (!File.Exists(source)) return new(source, null, FileOpStatus.Failed, "The file was not found.");

            string folder = options.OutputFolder is { Length: > 0 } f ? Path.GetFullPath(f) : Path.GetDirectoryName(source)!;
            if (!Directory.Exists(folder)) return new(source, null, FileOpStatus.Failed, "The output folder does not exist.");

            string name = options.HideName ? NeutralName(folder, DateTime.Now) : Path.GetFileName(source) + Extension;
            string destination = UniquePath(folder, name);
            destination = WriteVerified(source, destination, password, Path.GetFileName(source), overwrite: false, progress, cancel);

            return new(source, destination, FileOpStatus.Done,
                options.HideName ? $"Encrypted and checked. Saved as \"{Path.GetFileName(destination)}\" (the real name is hidden inside)."
                                 : $"Encrypted and checked. Saved as \"{Path.GetFileName(destination)}\".");
        }
        catch (OperationCanceledException)
        {
            return new(source, null, FileOpStatus.Cancelled, "Cancelled. Nothing was written.");
        }
        catch (VerificationException)
        {
            return new(source, null, FileOpStatus.VerifyFailed,
                "The encrypted copy did not check out, so it was thrown away. Your original file was not touched.");
        }
        catch (ArgumentException ex)
        {
            return new(source, null, FileOpStatus.Failed, ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new(source, null, FileOpStatus.Failed, Plain(ex));
        }
    }

    /// <summary>
    /// Decrypts one .aegis file. The output gets the original name stored inside (format 2), or the .aegis name
    /// without ".aegis" (format 1), in the same folder unless another is given. Never overwrites.
    /// </summary>
    public FileOpResult DecryptOne(string sourcePath, string password, string? outputFolder = null,
        IProgress<long>? progress = null, CancellationToken cancel = default)
    {
        string source = Path.GetFullPath(sourcePath);
        string? temp = null;
        try
        {
            if (string.IsNullOrEmpty(password)) return new(source, null, FileOpStatus.Failed, "Enter the password.");
            if (!File.Exists(source)) return new(source, null, FileOpStatus.Failed, "The file was not found.");

            string folder = outputFolder is { Length: > 0 } f ? Path.GetFullPath(f) : Path.GetDirectoryName(source)!;
            if (!Directory.Exists(folder)) return new(source, null, FileOpStatus.Failed, "The output folder does not exist.");

            temp = Path.Combine(folder, "." + Guid.NewGuid().ToString("N") + ".aegis-tmp");
            CryptoEngine.ContainerInfo info;
            using (var input = OpenRead(source))
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                info = CryptoEngine.DecryptFile(input, output, password, progress, cancel);
            }

            string name = SafeFileName(info.OriginalName) ?? Path.GetFileName(SuggestDecryptedPath(source));
            string destination = MoveToFreeName(temp, folder, name);
            temp = null;
            return new(source, destination, FileOpStatus.Done, $"Decrypted. Saved as \"{Path.GetFileName(destination)}\".");
        }
        catch (OperationCanceledException)
        {
            return new(source, null, FileOpStatus.Cancelled, "Cancelled. Nothing was written.");
        }
        catch (InvalidDataException ex)
        {
            bool wrong = ex.Message.StartsWith("Wrong password", StringComparison.Ordinal);
            return new(source, null, wrong ? FileOpStatus.WrongPasswordOrChanged : FileOpStatus.NotAegisFile,
                wrong ? "Wrong password, or the file was changed after it was encrypted."
                      : "This is not an Aegis file, or it is damaged.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new(source, null, FileOpStatus.Failed, Plain(ex));
        }
        finally
        {
            DeleteQuietly(temp);
        }
    }

    // ---------- Names ----------

    /// <summary>"Encrypted file 2026-11-28 1.aegis", with the first number that is free in the folder.</summary>
    public static string NeutralName(string folder, DateTime date)
    {
        for (int n = 1; ; n++)
        {
            string name = $"Encrypted file {date:yyyy-MM-dd} {n}{Extension}";
            if (!File.Exists(Path.Combine(folder, name))) return name;
        }
    }

    /// <summary>The path itself if free, otherwise "name (2).ext", "name (3).ext" and so on.</summary>
    public static string UniquePath(string folder, string fileName)
    {
        string path = Path.Combine(folder, fileName);
        if (!File.Exists(path) && !Directory.Exists(path)) return path;

        int dot = fileName.IndexOf('.', 1);
        string stem = dot > 0 ? fileName[..dot] : fileName;
        string rest = dot > 0 ? fileName[dot..] : "";
        for (int n = 2; ; n++)
        {
            path = Path.Combine(folder, $"{stem} ({n}){rest}");
            if (!File.Exists(path) && !Directory.Exists(path)) return path;
        }
    }

    /// <summary>
    /// Cleans a name read from inside a container so it can only ever be a plain file name in the chosen folder
    /// (no folders, no "..", no characters Windows refuses, no device names like CON).
    /// Returns null if nothing usable is left.
    /// </summary>
    public static string? SafeFileName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        name = name.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];

        var invalid = new HashSet<char>(Path.GetInvalidFileNameChars()) { '<', '>', ':', '"', '|', '?', '*' };
        var clean = new string(name.Select(c => invalid.Contains(c) || char.IsControl(c) ? '_' : c).ToArray());
        clean = clean.Trim().TrimEnd('.', ' ');
        if (clean.Length == 0 || clean is "." or "..") return null;
        if (clean.Length > 200) clean = clean[..200];

        string stem = clean.Split('.')[0].ToUpperInvariant();
        string[] reserved = { "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
                              "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9" };
        if (reserved.Contains(stem)) clean = "_" + clean;
        return clean;
    }

    // ---------- Internals ----------

    private sealed class VerificationException : Exception { }

    /// <summary>Encrypts to a temp file, checks it decrypts back to the same bytes, then moves it into place.</summary>
    private string WriteVerified(string sourcePath, string destinationPath, string password, string originalName,
        bool overwrite, IProgress<long>? progress, CancellationToken cancel)
    {
        string source = Path.GetFullPath(sourcePath);
        string destination = Path.GetFullPath(destinationPath);
        CheckPaths(source, destination, overwrite);

        string temp = TempOf(destination);
        try
        {
            byte[] originalHash;
            using (var input = OpenRead(source))
            using (var hashing = new HashingReadStream(input))
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                CryptoEngine.EncryptFile(hashing, output, password, _iterations, originalName, progress, cancel);
                output.Flush(flushToDisk: true);
                originalHash = hashing.GetHash();
            }

            // Verify: read the new file back from disk, check its HMAC and that it decrypts to the same bytes and name.
            byte[] checkHash;
            CryptoEngine.ContainerInfo info;
            using (var written = OpenRead(temp))
            using (var sink = new HashSinkStream())
            {
                try
                {
                    info = CryptoEngine.DecryptFile(written, sink, password, null, cancel);
                }
                catch (InvalidDataException)
                {
                    throw new VerificationException();
                }
                checkHash = sink.GetHash();
            }
            if (!CryptographicOperations.FixedTimeEquals(originalHash, checkHash) || info.OriginalName != originalName)
                throw new VerificationException();

            if (overwrite) File.Move(temp, destination, overwrite: true);
            else destination = MoveToFreeName(temp, Path.GetDirectoryName(destination)!, Path.GetFileName(destination));
            return destination;
        }
        catch
        {
            DeleteQuietly(temp);
            throw;
        }
    }

    /// <summary>Moves without overwriting. If another program took the name meanwhile, the next free one is used.</summary>
    private static string MoveToFreeName(string temp, string folder, string name)
    {
        for (int attempt = 0; ; attempt++)
        {
            string destination = UniquePath(folder, name);
            try
            {
                File.Move(temp, destination, overwrite: false);
                return destination;
            }
            catch (IOException) when (attempt < 5 && File.Exists(destination))
            {
                // Lost a race for the name: try the next one.
            }
        }
    }

    private static string TempOf(string destination) => destination + "." + Guid.NewGuid().ToString("N") + ".tmp";

    private static void CheckPaths(string source, string destination, bool overwrite)
    {
        if (string.Equals(source, destination, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The destination must be a different file from the source.");
        if (!File.Exists(source))
            throw new FileNotFoundException("The file was not found.", source);
        if (File.Exists(destination) && !overwrite)
            throw new IOException("The destination file already exists.");
    }

    private static void RequireStrong(string password, string sourcePath)
    {
        // The file name is passed in so a password built from it is treated as easy to guess.
        var strength = PasswordStrength.Evaluate(password, new[] { Path.GetFileNameWithoutExtension(sourcePath) });
        if (!strength.IsAcceptable)
            throw new ArgumentException("That password is too easy to guess. " + strength.Message, nameof(password));
    }

    private static FileStream OpenRead(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.SequentialScan);

    private static void DeleteQuietly(string? path)
    {
        if (path is null) return;
        try { if (File.Exists(path)) File.Delete(path); } catch { /* best effort */ }
    }

    private static string Plain(Exception ex) => ex switch
    {
        FileNotFoundException or DirectoryNotFoundException => "The file or folder was not found.",
        UnauthorizedAccessException => "Windows did not allow access to this file or folder.",
        IOException io when io.HResult is unchecked((int)0x80070020) or unchecked((int)0x80070021)
            => "The file is open in another program. Close it and try again.",
        IOException io when io.HResult is unchecked((int)0x80070070) or unchecked((int)0x80070027)
            => "The disk is full.",
        _ => "The file could not be read or written: " + ex.Message,
    };

    /// <summary>Passes reads through and keeps a SHA-256 of everything read.</summary>
    private sealed class HashingReadStream : Stream
    {
        private readonly Stream _inner;
        private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        public HashingReadStream(Stream inner) => _inner = inner;

        public byte[] GetHash() => _hash.GetHashAndReset();

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = _inner.Read(buffer, offset, count);
            _hash.AppendData(buffer, offset, read);
            return read;
        }

        public override int Read(Span<byte> buffer)
        {
            int read = _inner.Read(buffer);
            _hash.AppendData(buffer[..read]);
            return read;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _hash.Dispose();
            base.Dispose(disposing);
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>Throws the data away, keeping only its SHA-256. Used to verify without writing plaintext to disk.</summary>
    private sealed class HashSinkStream : Stream
    {
        private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        public byte[] GetHash() => _hash.GetHashAndReset();

        public override void Write(byte[] buffer, int offset, int count) => _hash.AppendData(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => _hash.AppendData(buffer);

        protected override void Dispose(bool disposing)
        {
            if (disposing) _hash.Dispose();
            base.Dispose(disposing);
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
