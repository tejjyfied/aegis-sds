using System.Text.Json;
using System.Text.Json.Nodes;

namespace AegisSDS.Core.Settings;

public enum SetOutcome
{
    /// <summary>The new value was saved.</summary>
    Applied,

    /// <summary>The value was already that, nothing changed.</summary>
    Unchanged,

    /// <summary>The value makes things less safe. Show <see cref="SetResult.Message"/> and call again with confirmation.</summary>
    NeedsConfirmation,

    /// <summary>Not allowed (outside the hard limits, wrong type, unknown setting). Nothing changed.</summary>
    Refused,
}

public sealed record SetResult(SetOutcome Outcome, string? Message = null);

/// <summary>One setting that changed. Values are never secret, so they can be logged.</summary>
public sealed record SettingChange(SettingDefinition Definition, object OldValue, object NewValue, bool WeakensSecurity, string Source);

public sealed record PresetChange(SettingDefinition Definition, object OldValue, object NewValue);

public sealed record ImportResult(
    IReadOnlyList<SettingChange> Applied,
    IReadOnlyList<string> Skipped,
    IReadOnlyList<(SettingDefinition Definition, object Value, string Warning)> NeedsConfirmation)
{
    /// <summary>True when the file was read but nothing was applied because some values need a "less safe" confirmation.</summary>
    public bool WaitingForConfirmation => NeedsConfirmation.Count > 0 && Applied.Count == 0;
}

public interface ISettingsService
{
    event EventHandler<IReadOnlyList<SettingChange>>? Changed;

    T Get<T>(string id);
    object GetValue(string id);
    bool IsModified(string id);
    SetResult Set(string id, object value, bool confirmWeakening = false, string source = "Settings page");
    void Reset(string id, string source = "Settings page");
    void ResetToDefaults(string source = "Settings page");
    IReadOnlyList<PresetChange> PreviewPreset(PresetKind preset);
    void ApplyPreset(PresetKind preset);
    string Export();
    ImportResult Import(string json, bool confirmWeakening);
}

/// <summary>
/// Keeps the settings in settings.json.
///  - Only non-secret values. The VirusTotal key stays in its own DPAPI-protected file.
///  - Only values that differ from the default are written, so better defaults in a later version reach existing users.
///  - Writes go to a temp file that then replaces the real one, so a crash never leaves a half-written file.
///  - A file that cannot be read is renamed to a backup and the defaults are used.
///  - Settings this version does not know about (from a newer version) are kept untouched.
///  - Every value is checked against the catalogue on load and on change, so hard limits hold even if the file is edited by hand.
/// </summary>
public sealed class SettingsService : ISettingsService
{
    public const int CurrentSchemaVersion = 1;

    private readonly string _path;
    private readonly object _gate = new();
    private readonly Dictionary<string, object> _values = new(StringComparer.Ordinal);
    private JsonObject _unknownValues = new();
    private JsonObject _unknownRoot = new();
    private int _fileSchemaVersion = CurrentSchemaVersion;

    public SettingsService(string path)
    {
        _path = Path.GetFullPath(path);
        Load();
    }

    public event EventHandler<IReadOnlyList<SettingChange>>? Changed;

    /// <summary>True when settings.json could not be read at start-up and was moved aside.</summary>
    public bool RecoveredFromCorruption { get; private set; }

    /// <summary>Where the unreadable file was moved to, if it was.</summary>
    public string? CorruptBackupPath { get; private set; }

    /// <summary>Setting ids whose stored value was outside the allowed range and was replaced by the default.</summary>
    public IReadOnlyList<string> RejectedOnLoad { get; private set; } = Array.Empty<string>();

    // ---------- Reading ----------

    public object GetValue(string id)
    {
        var def = SettingCatalog.Get(id);
        lock (_gate) return _values.TryGetValue(id, out var v) ? v : def.Default;
    }

    public T Get<T>(string id) => (T)GetValue(id);

    public bool IsModified(string id) => !Equals(GetValue(id), SettingCatalog.Get(id).Default);

    // ---------- Changing ----------

    public SetResult Set(string id, object value, bool confirmWeakening = false, string source = "Settings page")
    {
        var def = SettingCatalog.Find(id);
        if (def is null) return new SetResult(SetOutcome.Refused, "Unknown setting.");

        value = Normalise(def, value);
        string? refusal = def.Check(value);
        if (refusal is not null) return new SetResult(SetOutcome.Refused, refusal);

        string? warning = def.WarningFor(value);
        SettingChange change;
        lock (_gate)
        {
            object old = _values.TryGetValue(id, out var v) ? v : def.Default;
            if (Equals(old, value)) return new SetResult(SetOutcome.Unchanged);
            if (warning is not null && !confirmWeakening) return new SetResult(SetOutcome.NeedsConfirmation, warning);

            Store(def, value);
            Save();
            change = new SettingChange(def, old, value, warning is not null, source);
        }

        Changed?.Invoke(this, new[] { change });
        return new SetResult(SetOutcome.Applied);
    }

    public void Reset(string id, string source = "Settings page")
    {
        var def = SettingCatalog.Get(id);
        Set(id, def.Default, confirmWeakening: true, source); // a default is never "less safe"
    }

    public void ResetToDefaults(string source = "Settings page")
    {
        var changes = new List<SettingChange>();
        lock (_gate)
        {
            foreach (var def in SettingCatalog.All)
            {
                if (def.Hidden) continue; // "welcome shown" and similar stay as they are
                object old = _values.TryGetValue(def.Id, out var v) ? v : def.Default;
                if (Equals(old, def.Default)) continue;
                Store(def, def.Default);
                changes.Add(new SettingChange(def, old, def.Default, false, source));
            }
            if (changes.Count > 0) Save();
        }
        if (changes.Count > 0) Changed?.Invoke(this, changes);
    }

    public IReadOnlyList<PresetChange> PreviewPreset(PresetKind preset)
    {
        var list = new List<PresetChange>();
        foreach (var (id, value) in SettingCatalog.PresetValues(preset))
        {
            var def = SettingCatalog.Get(id);
            object current = GetValue(id);
            if (!Equals(current, value)) list.Add(new PresetChange(def, current, value));
        }
        return list;
    }

    public void ApplyPreset(PresetKind preset)
    {
        var changes = new List<SettingChange>();
        string source = $"\"{preset}\" preset";
        lock (_gate)
        {
            foreach (var (id, value) in SettingCatalog.PresetValues(preset))
            {
                var def = SettingCatalog.Get(id);
                object old = _values.TryGetValue(id, out var v) ? v : def.Default;
                if (Equals(old, value)) continue;
                Store(def, value);
                changes.Add(new SettingChange(def, old, value, def.WarningFor(value) is not null, source));
            }
            if (changes.Count > 0) Save();
        }
        if (changes.Count > 0) Changed?.Invoke(this, changes);
    }

    // ---------- Export / import ----------

    /// <summary>All current values (defaults included) as JSON. Nothing in settings is secret.</summary>
    public string Export()
    {
        var values = new JsonObject();
        foreach (var def in SettingCatalog.All)
        {
            if (def.Hidden) continue;
            values[def.Id] = ToNode(GetValue(def.Id));
        }
        var root = new JsonObject
        {
            ["app"] = "Aegis SDS",
            ["schemaVersion"] = CurrentSchemaVersion,
            ["values"] = values,
        };
        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>
    /// Applies settings from an exported file. Unknown or out-of-range values are skipped (and listed).
    /// If any value is less safe than recommended and <paramref name="confirmWeakening"/> is false, nothing is applied
    /// and those values are returned so the person can be asked first.
    /// </summary>
    public ImportResult Import(string json, bool confirmWeakening)
    {
        var skipped = new List<string>();
        var pending = new List<(SettingDefinition, object)>();
        var warnings = new List<(SettingDefinition, object, string)>();

        JsonObject? values;
        try
        {
            values = JsonNode.Parse(json)?["values"] as JsonObject;
        }
        catch (JsonException)
        {
            values = null;
        }
        if (values is null)
            return new ImportResult(Array.Empty<SettingChange>(), new[] { "This is not an Aegis SDS settings file." },
                Array.Empty<(SettingDefinition, object, string)>());

        foreach (var (id, node) in values)
        {
            var def = SettingCatalog.Find(id);
            if (def is null || def.Hidden) { skipped.Add($"{id}: not a setting in this version"); continue; }

            object? value = FromNode(def, node);
            string? refusal = value is null ? "wrong type of value" : def.Check(value);
            if (refusal is not null) { skipped.Add($"{def.Title}: {refusal}"); continue; }

            pending.Add((def, value!));
            string? warning = def.WarningFor(value!);
            if (warning is not null && !Equals(GetValue(id), value)) warnings.Add((def, value!, warning));
        }

        if (warnings.Count > 0 && !confirmWeakening)
            return new ImportResult(Array.Empty<SettingChange>(), skipped, warnings);

        var changes = new List<SettingChange>();
        lock (_gate)
        {
            foreach (var (def, value) in pending)
            {
                object old = _values.TryGetValue(def.Id, out var v) ? v : def.Default;
                if (Equals(old, value)) continue;
                Store(def, value);
                changes.Add(new SettingChange(def, old, value, def.WarningFor(value) is not null, "Imported settings file"));
            }
            if (changes.Count > 0) Save();
        }
        if (changes.Count > 0) Changed?.Invoke(this, changes);
        return new ImportResult(changes, skipped, warnings);
    }

    // ---------- File ----------

    private void Load()
    {
        if (!File.Exists(_path)) return;

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(File.ReadAllText(_path)) as JsonObject;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            root = null;
        }

        if (root is null || root["values"] is not JsonObject values)
        {
            MoveCorruptFileAside();
            return;
        }

        _fileSchemaVersion = root["schemaVersion"] is JsonValue sv && sv.TryGetValue(out int version) ? version : 0;
        var rejected = new List<string>();
        foreach (var (id, node) in values)
        {
            var def = SettingCatalog.Find(id);
            if (def is null)
            {
                _unknownValues[id] = node?.DeepClone(); // from a newer version: keep it as it is
                continue;
            }
            object? value = FromNode(def, node);
            if (value is null || def.Check(value) is not null)
            {
                rejected.Add(id); // edited by hand or from an older build: fall back to the default
                continue;
            }
            if (!Equals(value, def.Default)) _values[id] = value;
        }
        RejectedOnLoad = rejected;

        foreach (var (key, node) in root)
        {
            if (key is "values" or "schemaVersion") continue;
            _unknownRoot[key] = node?.DeepClone();
        }

        Migrate();
    }

    /// <summary>Upgrades older files. Schema 0 (no version number) and 1 have the same shape, so only the number changes.</summary>
    private void Migrate()
    {
        if (_fileSchemaVersion < CurrentSchemaVersion)
        {
            _fileSchemaVersion = CurrentSchemaVersion;
            lock (_gate) Save();
        }
    }

    private void MoveCorruptFileAside()
    {
        try
        {
            string backup = Path.Combine(Path.GetDirectoryName(_path)!,
                $"settings.unreadable-{DateTime.Now:yyyyMMdd-HHmmss}.json");
            File.Move(_path, backup, overwrite: true);
            CorruptBackupPath = backup;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Could not move it. Defaults are still used, and the next save replaces the broken file.
        }
        RecoveredFromCorruption = true;
    }

    /// <summary>Caller holds the lock.</summary>
    private void Save()
    {
        var values = new JsonObject();
        foreach (var (id, value) in _values.OrderBy(p => p.Key, StringComparer.Ordinal))
            values[id] = ToNode(value);
        foreach (var (id, node) in _unknownValues)
            if (!values.ContainsKey(id)) values[id] = node?.DeepClone();

        var root = new JsonObject
        {
            ["schemaVersion"] = Math.Max(_fileSchemaVersion, CurrentSchemaVersion),
            ["values"] = values,
        };
        foreach (var (key, node) in _unknownRoot)
            root[key] = node?.DeepClone();

        string? folder = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(folder)) Directory.CreateDirectory(folder);

        string temp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temp, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temp, _path, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch { /* best effort */ }
            throw;
        }
    }

    private void Store(SettingDefinition def, object value)
    {
        if (Equals(value, def.Default)) _values.Remove(def.Id);
        else _values[def.Id] = value;
    }

    // ---------- Value conversion ----------

    /// <summary>Makes 5L, 5.0 and "5" compare equal to 5 for number settings, so callers do not have to be exact.</summary>
    private static object Normalise(SettingDefinition def, object value)
    {
        if (def.Default is int && value is not int)
        {
            try { return Convert.ToInt32(value, System.Globalization.CultureInfo.InvariantCulture); }
            catch (Exception ex) when (ex is FormatException or InvalidCastException or OverflowException) { return value; }
        }
        return value;
    }

    private static object? FromNode(SettingDefinition def, JsonNode? node)
    {
        if (node is not JsonValue v) return null;
        try
        {
            return def.Default switch
            {
                bool => v.TryGetValue(out bool b) ? b : null,
                int => v.TryGetValue(out int i) ? i : null,
                string => v.TryGetValue(out string? s) ? s : null,
                _ => null,
            };
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static JsonNode? ToNode(object value) => value switch
    {
        bool b => JsonValue.Create(b),
        int i => JsonValue.Create(i),
        string s => JsonValue.Create(s),
        _ => null,
    };
}
