using System.IO;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Malware;

namespace AegisSDS.App.Services;

/// <summary>
/// The one place the VirusTotal key is saved or removed, so the Scanner page and the Settings page always agree.
/// The key itself is kept by <see cref="ApiKeyStore"/> (DPAPI, this Windows account only) and never logged.
/// </summary>
public sealed class ApiKeyService
{
    private static readonly Regex LooksLikeKey = new("^[A-Za-z0-9]{32,128}$", RegexOptions.Compiled);

    private readonly ApiKeyStore _store = new(ApiKeyStore.DefaultPath);

    /// <summary>Raised after the key is saved or removed.</summary>
    public event EventHandler? Changed;

    public bool HasKey => _store.HasKey;

    public string? Load() => _store.Load();

    /// <summary>Saves the key. Returns a plain error message, or null on success.</summary>
    public string? Save(string? key)
    {
        key = (key ?? "").Trim();
        if (!LooksLikeKey.IsMatch(key))
            return "That does not look like a VirusTotal key. It is a long run of letters and numbers with no spaces.";

        try
        {
            _store.Save(key);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return "The key could not be saved on this PC. Windows said: " + ex.Message;
        }

        AppServices.Current.Write(ActivityCategory.Scanner, "scanner.key.saved",
            "VirusTotal key saved on this PC (encrypted for your Windows account).", ActivitySeverity.Success);
        Changed?.Invoke(this, EventArgs.Empty);
        return null;
    }

    public void Remove()
    {
        _store.Delete();
        AppServices.Current.Write(ActivityCategory.Scanner, "scanner.key.removed", "VirusTotal key removed from this PC.");
        Changed?.Invoke(this, EventArgs.Empty);
    }
}
