using System.Diagnostics;
using System.Text;
using AegisSDS.Core.Crypto;
using AegisSDS.Core.Files;
using AegisSDS.Core.Scanning;
using AegisSDS.Core.Vault;
using Xunit;
using Xunit.Abstractions;

namespace AegisSDS.Tests;

/// <summary>
/// Timings for Chapter 6. Off by default because they take a minute and write a large temp file.
/// Run on the real PC with:
///   set AEGIS_PERF=1
///   dotnet test -c Release --filter "FullyQualifiedName~PerformanceTests" --logger "console;verbosity=detailed"
/// Optional: set AEGIS_PERF_MB=256 for a smaller file. Results are also saved to %TEMP%\aegis-perf-results.txt.
/// </summary>
public sealed class PerformanceTests : IDisposable
{
    private const string Password = "Zq8#vL2!mR9@pXw-perf";
    private readonly ITestOutputHelper _out;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-perf-" + Guid.NewGuid().ToString("N"));

    public PerformanceTests(ITestOutputHelper output)
    {
        _out = output;
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static bool Enabled => Environment.GetEnvironmentVariable("AEGIS_PERF") == "1";

    private static int SizeMb =>
        int.TryParse(Environment.GetEnvironmentVariable("AEGIS_PERF_MB"), out int mb) && mb is >= 16 and <= 8192 ? mb : 1024;

    [Fact]
    public void Measure()
    {
        if (!Enabled) return;

        var lines = new List<string>
        {
            $"Aegis SDS performance, {DateTime.Now:yyyy-MM-dd HH:mm}",
            $"Machine: {Environment.ProcessorCount} logical processors, {Environment.OSVersion}, .NET {Environment.Version}",
            "",
        };
        void Report(string line) { lines.Add(line); _out.WriteLine(line); }

        // 1. Key derivation: what every unlock and every file encryption pays once.
        var salt = CryptoEngine.GenerateSalt();
        var kdf = Enumerable.Range(0, 3).Select(_ => Time(() => CryptoEngine.DeriveKey(Password, salt))).Order().ToList();
        Report($"PBKDF2-HMAC-SHA256, 600,000 iterations: {kdf[1]:0} ms (median of 3)");

        // 2. Vault create and unlock.
        string vaultFile = Path.Combine(_dir, "vault.db");
        using (var v = new VaultService(vaultFile)) Report($"Create vault: {Time(() => v.Create(Password)):0} ms");
        using (var v = new VaultService(vaultFile)) Report($"Unlock vault: {Time(() => v.Unlock(Password)):0} ms");

        // 3. Encrypt (with verify) and decrypt a large file.
        string source = Path.Combine(_dir, "big.bin");
        WriteRandomFile(source, SizeMb);
        var service = new FileEncryptionService();
        var proc = Process.GetCurrentProcess();
        proc.Refresh();
        long memBefore = proc.WorkingSet64;

        FileOpResult? enc = null;
        double encMs = Time(() => enc = service.EncryptOne(source, Password, new EncryptOptions()));
        Assert.Equal(FileOpStatus.Done, enc!.Status);
        proc.Refresh();
        long peak = proc.PeakWorkingSet64;
        Report($"Encrypt {SizeMb:N0} MB (including the read-back check): {encMs / 1000:0.0} s = {SizeMb / (encMs / 1000):0} MB/s");

        string outFolder = Path.Combine(_dir, "out");
        Directory.CreateDirectory(outFolder);
        FileOpResult? dec = null;
        double decMs = Time(() => dec = service.DecryptOne(enc.Output!, Password, outFolder));
        Assert.Equal(FileOpStatus.Done, dec!.Status);
        Report($"Decrypt {SizeMb:N0} MB: {decMs / 1000:0.0} s = {SizeMb / (decMs / 1000):0} MB/s");
        Report($"Memory: working set {memBefore / 1048576:N0} MB before, peak {peak / 1048576:N0} MB (the file is streamed, not loaded)");
        File.Delete(dec.Output!);
        File.Delete(enc.Output!);

        // 4. Shred part of it, one pass.
        int shredMb = Math.Min(SizeMb, 256);
        string shredFile = Path.Combine(_dir, "shred.bin");
        WriteRandomFile(shredFile, shredMb);
        var shredder = new FileShredder(new ShredGuard());
        var plan = shredder.Plan(new[] { shredFile });
        IReadOnlyList<ShredResult>? shred = null;
        double shredMs = Time(() => shred = shredder.Execute(plan, passes: 1));
        Assert.Equal(ShredStatus.Shredded, shred!.Single().Status);
        Report($"Shred {shredMb} MB, 1 pass: {shredMs / 1000:0.0} s = {shredMb / (shredMs / 1000):0} MB/s");

        // 5. Security Dashboard scan (only meaningful on Windows).
        if (OperatingSystem.IsWindows())
        {
            var scanner = new VulnerabilityScanner(new WindowsProbe());
            ScanResult? result = null;
            double scanMs = Time(() => result = scanner.Scan());
            Report($"Security Dashboard scan, {result!.Findings.Count} checks: {scanMs / 1000:0.0} s");
        }

        File.WriteAllText(Path.Combine(Path.GetTempPath(), "aegis-perf-results.txt"), string.Join(Environment.NewLine, lines), Encoding.UTF8);
    }

    private static double Time(Action action)
    {
        var sw = Stopwatch.StartNew();
        action();
        return sw.Elapsed.TotalMilliseconds;
    }

    private static void WriteRandomFile(string path, int mb)
    {
        var buffer = new byte[1 << 20];
        Random.Shared.NextBytes(buffer); // test data only; nothing secret
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20);
        for (int i = 0; i < mb; i++) fs.Write(buffer);
    }
}
