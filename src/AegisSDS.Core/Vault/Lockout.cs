using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace AegisSDS.Core.Vault;

/// <summary>
/// How many wrong tries are allowed. After <see cref="WaitsStartAfter"/> wrong tries in a row, each further wrong try
/// forces a wait from <see cref="Waits"/> (the last one repeats). At <see cref="BlockAfter"/> wrong tries the vault is
/// blocked for good and can only be erased.
/// </summary>
public sealed record LockoutPolicy(int WaitsStartAfter, int BlockAfter, IReadOnlyList<TimeSpan> Waits)
{
    public static readonly IReadOnlyList<TimeSpan> StandardWaits = new[]
    {
        TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15), TimeSpan.FromHours(1),
    };

    public static readonly IReadOnlyList<TimeSpan> LongerWaits = new[]
    {
        TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(30), TimeSpan.FromHours(1),
    };

    public static readonly IReadOnlyList<TimeSpan> ShorterWaits = new[]
    {
        TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15),
    };

    public static LockoutPolicy Default { get; } = new(5, 10, StandardWaits);

    public static IReadOnlyList<TimeSpan> WaitsByName(string name) => name switch
    {
        "longer" => LongerWaits,
        "shorter" => ShorterWaits,
        _ => StandardWaits,
    };
}

/// <summary>What is saved between runs. Holds no password material, only counts and times.</summary>
public sealed record LockoutState(int Failures, DateTime? LockedUntilUtc, DateTime LastSeenUtc, bool Blocked)
{
    public static LockoutState Clean(DateTime now) => new(0, null, now, false);

    /// <summary>The stricter of two states: more failures, later lock, later "last seen", blocked if either is.</summary>
    public static LockoutState Strictest(LockoutState a, LockoutState b) => new(
        Math.Max(a.Failures, b.Failures),
        Max(a.LockedUntilUtc, b.LockedUntilUtc),
        a.LastSeenUtc > b.LastSeenUtc ? a.LastSeenUtc : b.LastSeenUtc,
        a.Blocked || b.Blocked);

    private static DateTime? Max(DateTime? a, DateTime? b) => a is null ? b : b is null ? a : (a > b ? a : b);

    public string ToJson() => new JsonObject
    {
        ["failures"] = Failures,
        ["lockedUntil"] = LockedUntilUtc?.ToString("O", CultureInfo.InvariantCulture),
        ["lastSeen"] = LastSeenUtc.ToString("O", CultureInfo.InvariantCulture),
        ["blocked"] = Blocked,
    }.ToJsonString();

    public static LockoutState? FromJson(string json)
    {
        try
        {
            var o = JsonNode.Parse(json) as JsonObject;
            if (o is null) return null;
            int failures = o["failures"]?.GetValue<int>() ?? 0;
            string? until = o["lockedUntil"]?.GetValue<string>();
            string? seen = o["lastSeen"]?.GetValue<string>();
            bool blocked = o["blocked"]?.GetValue<bool>() ?? false;
            return new LockoutState(Math.Max(0, failures),
                until is null ? null : Parse(until),
                seen is null ? DateTime.MinValue : Parse(seen),
                blocked);
        }
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException)
        {
            return null;
        }
    }

    private static DateTime Parse(string s) =>
        DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
}

/// <summary>Where the lockout state is kept. Several stores can be used at once; the strictest copy wins.</summary>
public interface ILockoutStore
{
    LockoutState? Load();
    void Save(LockoutState state);
    void Clear();
}

/// <summary>What the unlock screen needs to know.</summary>
public sealed record LockoutStatus(
    int Failures,
    bool Blocked,
    DateTime? NextTryUtc,
    TimeSpan Wait,
    int TriesBeforeWaits,
    int TriesBeforeBlock)
{
    public bool CanTry => !Blocked && Wait <= TimeSpan.Zero;
}

/// <summary>
/// Limits wrong master-password (and key-file) attempts. The count and the lock time are saved, so closing and
/// reopening the app does not reset them. If the PC clock is moved backwards, the lock is kept.
///
/// Honest limit: this only stops guessing through Aegis SDS. Someone who copies the vault file can try passwords
/// offline at full speed; the slow key derivation and a strong master password are what protect against that.
/// </summary>
public sealed class LockoutService
{
    private readonly IReadOnlyList<ILockoutStore> _stores;
    private readonly Func<DateTime> _utcNow;
    private readonly Func<LockoutPolicy> _policy;
    private readonly object _gate = new();

    public LockoutService(IReadOnlyList<ILockoutStore> stores, Func<LockoutPolicy> policy, Func<DateTime>? utcNow = null)
    {
        _stores = stores;
        _policy = policy;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    public LockoutPolicy Policy => _policy();

    /// <summary>Current status. Does not count as an attempt.</summary>
    public LockoutStatus Check()
    {
        lock (_gate)
        {
            var (state, now) = LoadWithClock();
            return Describe(state, now);
        }
    }

    /// <summary>Records one wrong try and returns the new status (which may now be a wait or a block).</summary>
    public LockoutStatus RecordFailure()
    {
        lock (_gate)
        {
            var (state, now) = LoadWithClock();
            var policy = Policy;
            int failures = state.Failures + 1;
            bool blocked = state.Blocked || failures >= policy.BlockAfter;

            DateTime? lockedUntil = state.LockedUntilUtc;
            if (!blocked && failures >= policy.WaitsStartAfter && policy.Waits.Count > 0)
            {
                int step = Math.Min(failures - policy.WaitsStartAfter, policy.Waits.Count - 1);
                lockedUntil = now + policy.Waits[step];
            }

            var next = new LockoutState(failures, lockedUntil, now, blocked);
            SaveAll(next);
            return Describe(next, now);
        }
    }

    /// <summary>A correct unlock: start counting from zero again. A blocked vault never gets here.</summary>
    public void RecordSuccess()
    {
        lock (_gate)
        {
            var (_, now) = LoadWithClock();
            SaveAll(LockoutState.Clean(now));
        }
    }

    /// <summary>Forgets everything. Only used when the vault is erased.</summary>
    public void Reset()
    {
        lock (_gate)
        {
            foreach (var store in _stores)
            {
                try { store.Clear(); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    // ----- Helpers -----

    /// <summary>
    /// Loads the strictest saved state and works out "now" so it never goes backwards:
    /// if the clock is earlier than the last time we saw it, the last time we saw it is used.
    /// </summary>
    private (LockoutState State, DateTime Now) LoadWithClock()
    {
        LockoutState? state = null;
        foreach (var store in _stores)
        {
            LockoutState? loaded;
            try { loaded = store.Load(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { loaded = null; }
            if (loaded is null) continue;
            state = state is null ? loaded : LockoutState.Strictest(state, loaded);
        }

        DateTime clock = _utcNow();
        state ??= LockoutState.Clean(clock);
        DateTime now = clock > state.LastSeenUtc ? clock : state.LastSeenUtc;

        // Keep "last seen" moving forward while a wait is running, so moving the clock back later does not help.
        if (state.LockedUntilUtc is DateTime until && until > now && now > state.LastSeenUtc)
        {
            state = state with { LastSeenUtc = now };
            SaveAll(state);
        }
        return (state, now);
    }

    private LockoutStatus Describe(LockoutState state, DateTime now)
    {
        var policy = Policy;
        TimeSpan wait = state.LockedUntilUtc is DateTime until && until > now ? until - now : TimeSpan.Zero;
        bool blocked = state.Blocked || state.Failures >= policy.BlockAfter;
        return new LockoutStatus(
            state.Failures,
            blocked,
            wait > TimeSpan.Zero ? state.LockedUntilUtc : null,
            wait,
            Math.Max(0, policy.WaitsStartAfter - state.Failures),
            Math.Max(0, policy.BlockAfter - state.Failures));
    }

    private void SaveAll(LockoutState state)
    {
        foreach (var store in _stores)
        {
            try { store.Save(state); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException) { }
        }
    }
}

/// <summary>
/// Keeps the lockout state in a small file. On Windows the file is protected with DPAPI for this Windows account,
/// so it cannot be read or edited into something valid by hand. A damaged file simply does not count, and the
/// second copy in the vault file still applies.
/// </summary>
public sealed class FileLockoutStore : ILockoutStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("AegisSDS.Lockout.v1");
    private readonly string _path;

    public FileLockoutStore(string path) => _path = path;

    public LockoutState? Load()
    {
        if (!File.Exists(_path)) return null;
        try
        {
            byte[] data = File.ReadAllBytes(_path);
            byte[] plain = OperatingSystem.IsWindows() ? Unprotect(data) : data;
            return LockoutState.FromJson(Encoding.UTF8.GetString(plain));
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    public void Save(LockoutState state)
    {
        byte[] plain = Encoding.UTF8.GetBytes(state.ToJson());
        byte[] data = OperatingSystem.IsWindows() ? Protect(plain) : plain;
        string? folder = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(folder)) Directory.CreateDirectory(folder);
        string temp = _path + ".tmp";
        File.WriteAllBytes(temp, data);
        File.Move(temp, _path, overwrite: true);
    }

    public void Clear()
    {
        if (File.Exists(_path)) File.Delete(_path);
    }

    [SupportedOSPlatform("windows")]
    private static byte[] Protect(byte[] plain) => ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);

    [SupportedOSPlatform("windows")]
    private static byte[] Unprotect(byte[] data) => ProtectedData.Unprotect(data, Entropy, DataProtectionScope.CurrentUser);
}

/// <summary>A second copy of the lockout state inside the vault file, so deleting lockout.dat alone does not reset it.</summary>
public sealed class VaultFileLockoutStore : ILockoutStore
{
    private readonly VaultService _vault;

    public VaultFileLockoutStore(VaultService vault) => _vault = vault;

    public LockoutState? Load()
    {
        string? json = _vault.ReadLockoutRecord();
        return json is null ? null : LockoutState.FromJson(json);
    }

    public void Save(LockoutState state) => _vault.WriteLockoutRecord(state.ToJson());

    public void Clear() => _vault.WriteLockoutRecord(null);
}
