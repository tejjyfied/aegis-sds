using System.Security.Cryptography;
using System.Text;

namespace AegisSDS.Core.Crypto;

/// <summary>
/// Shared cryptographic primitives for the Credential Vault and File Encryption modules.
/// All operations are local; nothing here touches the network.
///
///  - Key derivation : PBKDF2-HMAC-SHA256 (NIST SP 800-63B aligned)
///  - Vault records  : AES-256-GCM  (output = nonce[12] | tag[16] | ciphertext)
///  - File container : AES-256-CBC + HMAC-SHA256, encrypt-then-MAC, MAC verified before any decryption
/// </summary>
public static class CryptoEngine
{
    public const int DefaultIterations = 600_000;
    public const int MinIterations = 1_000;       // lower bound accepted when reading a file header
    public const int MaxIterations = 10_000_000;  // upper bound, stops a crafted header causing a hang

    public const int SaltSize = 16;
    public const int KeySize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;

    // ---------- Key derivation ----------

    public static byte[] GenerateSalt() => RandomNumberGenerator.GetBytes(SaltSize);

    /// <summary>Derives <paramref name="length"/> bytes from a password using PBKDF2-HMAC-SHA256.</summary>
    public static byte[] DeriveKey(string password, byte[] salt, int iterations = DefaultIterations, int length = KeySize)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        ArgumentNullException.ThrowIfNull(salt);
        if (iterations < MinIterations) throw new ArgumentOutOfRangeException(nameof(iterations));

        byte[] pwd = Encoding.UTF8.GetBytes(password);
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(pwd, salt, iterations, HashAlgorithmName.SHA256, length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pwd);
        }
    }

    // ---------- Vault records: AES-256-GCM ----------

    public static byte[] EncryptGcm(byte[] plaintext, byte[] key, byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        RequireKey(key);

        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] tag = new byte[TagSize];
        byte[] cipher = new byte[plaintext.Length];

        using var gcm = new AesGcm(key, TagSize);
        gcm.Encrypt(nonce, plaintext, cipher, tag, associatedData);

        byte[] result = new byte[NonceSize + TagSize + cipher.Length];
        Buffer.BlockCopy(nonce, 0, result, 0, NonceSize);
        Buffer.BlockCopy(tag, 0, result, NonceSize, TagSize);
        Buffer.BlockCopy(cipher, 0, result, NonceSize + TagSize, cipher.Length);
        return result;
    }

    /// <exception cref="CryptographicException">Wrong key, or the data was modified.</exception>
    public static byte[] DecryptGcm(byte[] blob, byte[] key, byte[]? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(blob);
        RequireKey(key);
        if (blob.Length < NonceSize + TagSize)
            throw new CryptographicException("Encrypted record is too short.");

        var nonce = blob.AsSpan(0, NonceSize);
        var tag = blob.AsSpan(NonceSize, TagSize);
        var cipher = blob.AsSpan(NonceSize + TagSize);
        byte[] plain = new byte[cipher.Length];

        using var gcm = new AesGcm(key, TagSize);
        gcm.Decrypt(nonce, cipher, tag, plain, associatedData); // throws AuthenticationTagMismatchException
        return plain;
    }

    // ---------- File container: AES-256-CBC + HMAC-SHA256 ----------
    //
    // Layout: "AEGS" | version(1) | iterations(int32 LE) | salt(16) | iv(16) | ciphertext | hmac(32)
    // The HMAC covers the header and the ciphertext. 64 bytes are derived from the password:
    // the first 32 are the encryption key, the last 32 are the MAC key.

    private static readonly byte[] Magic = "AEGS"u8.ToArray();
    private const byte FormatVersion = 1;
    private const int IvSize = 16;
    private const int MacSize = 32;
    private const int HeaderSize = 4 + 1 + 4 + SaltSize + IvSize; // 41

    public static void EncryptFile(Stream input, Stream output, string password, int iterations = DefaultIterations)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        byte[] salt = GenerateSalt();
        byte[] iv = RandomNumberGenerator.GetBytes(IvSize);
        byte[] keys = DeriveKey(password, salt, iterations, 64);
        byte[] encKey = keys[..32];
        byte[] macKey = keys[32..];

        try
        {
            byte[] header = new byte[HeaderSize];
            Buffer.BlockCopy(Magic, 0, header, 0, 4);
            header[4] = FormatVersion;
            BitConverter.TryWriteBytes(header.AsSpan(5, 4), iterations);
            Buffer.BlockCopy(salt, 0, header, 9, SaltSize);
            Buffer.BlockCopy(iv, 0, header, 9 + SaltSize, IvSize);

            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
            output.Write(header);
            hmac.AppendData(header);

            using var aes = Aes.Create();
            aes.Key = encKey;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using (var encryptor = aes.CreateEncryptor())
            using (var hashing = new HashingWriteStream(output, hmac))
            using (var cs = new CryptoStream(hashing, encryptor, CryptoStreamMode.Write, leaveOpen: true))
            {
                input.CopyTo(cs);
                cs.FlushFinalBlock();
            }

            output.Write(hmac.GetHashAndReset());
            output.Flush();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    /// <summary>
    /// Verifies the HMAC over the whole container first and only then decrypts.
    /// A wrong password and a modified file are deliberately indistinguishable.
    /// </summary>
    /// <exception cref="InvalidDataException">Not an Aegis container, wrong password, or modified file.</exception>
    public static void DecryptFile(Stream input, Stream output, string password)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        if (!input.CanSeek) throw new ArgumentException("Input stream must be seekable.", nameof(input));

        long total = input.Length;
        if (total < HeaderSize + IvSize + MacSize)
            throw new InvalidDataException("File is too small to be an Aegis container.");

        byte[] header = new byte[HeaderSize];
        input.Position = 0;
        input.ReadExactly(header);

        if (!header.AsSpan(0, 4).SequenceEqual(Magic) || header[4] != FormatVersion)
            throw new InvalidDataException("Not an Aegis container, or unsupported version.");

        int iterations = BitConverter.ToInt32(header, 5);
        if (iterations < MinIterations || iterations > MaxIterations)
            throw new InvalidDataException("Invalid key derivation settings in header.");

        byte[] salt = header[9..(9 + SaltSize)];
        byte[] iv = header[(9 + SaltSize)..HeaderSize];

        long cipherLength = total - HeaderSize - MacSize;
        if (cipherLength <= 0 || cipherLength % IvSize != 0)
            throw new InvalidDataException("Container is corrupted.");

        byte[] keys = DeriveKey(password, salt, iterations, 64);
        byte[] encKey = keys[..32];
        byte[] macKey = keys[32..];

        try
        {
            // Pass 1: authenticate everything before touching the cipher.
            byte[] storedMac = new byte[MacSize];
            using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey))
            {
                input.Position = 0;
                byte[] buffer = new byte[81920];
                long remaining = total - MacSize;
                while (remaining > 0)
                {
                    int read = input.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining));
                    if (read == 0) throw new InvalidDataException("Unexpected end of file.");
                    hmac.AppendData(buffer, 0, read);
                    remaining -= read;
                }
                input.ReadExactly(storedMac);

                if (!CryptographicOperations.FixedTimeEquals(hmac.GetHashAndReset(), storedMac))
                    throw new InvalidDataException("Wrong password, or the file has been modified.");
            }

            // Pass 2: decrypt (safe, the data is authentic).
            using var aes = Aes.Create();
            aes.Key = encKey;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            input.Position = HeaderSize;
            using var decryptor = aes.CreateDecryptor();
            using var cs = new CryptoStream(output, decryptor, CryptoStreamMode.Write, leaveOpen: true);
            byte[] buf = new byte[81920];
            long left = cipherLength;
            while (left > 0)
            {
                int read = input.Read(buf, 0, (int)Math.Min(buf.Length, left));
                if (read == 0) throw new InvalidDataException("Unexpected end of file.");
                cs.Write(buf, 0, read);
                left -= read;
            }
            cs.FlushFinalBlock();
            output.Flush();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static void RequireKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != KeySize) throw new ArgumentException("Key must be 32 bytes (AES-256).", nameof(key));
    }

    /// <summary>Write-only stream that feeds everything it forwards into an HMAC.</summary>
    private sealed class HashingWriteStream : Stream
    {
        private readonly Stream _inner;
        private readonly IncrementalHash _hash;

        public HashingWriteStream(Stream inner, IncrementalHash hash) { _inner = inner; _hash = hash; }

        public override void Write(byte[] buffer, int offset, int count)
        {
            _hash.AppendData(buffer, offset, count);
            _inner.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            _hash.AppendData(buffer);
            _inner.Write(buffer);
        }

        public override void Flush() => _inner.Flush();
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
