using System.Text.Json.Nodes;
using AegisSDS.Core.Settings;
using Xunit;

namespace AegisSDS.Tests;

public sealed class SettingsServiceTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "aegis-tests", "settings-" + Guid.NewGuid().ToString("N"));
    private string FilePath => Path.Combine(_folder, "settings.json");

    public SettingsServiceTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, recursive: true); } catch { /* temp folder */ }
    }

    private SettingsService New() => new(FilePath);

    // ---------- Catalogue ----------

    [Fact]
    public void Catalogue_IdsAreUnique_AndEveryDefaultIsAllowed()
    {
        Assert.Equal(SettingCatalog.All.Count, SettingCatalog.All.Select(d => d.Id).Distinct().Count());
        foreach (var def in SettingCatalog.All)
        {
            Assert.Null(def.Check(def.Default));
            Assert.Null(def.WarningFor(def.Default)); // a default is never "less safe"
            Assert.False(string.IsNullOrWhiteSpace(def.Description));
            Assert.Contains(def.Section, SettingSections.Order);
        }
    }

    [Fact]
    public void Catalogue_EveryWeakeningOptionIsExtendedAndExplained()
    {
        foreach (var def in SettingCatalog.All)
        foreach (var option in def.Options.Where(o => o.WeakensSecurity))
        {
            Assert.Equal(OptionTier.Extended, option.Tier);
            Assert.False(string.IsNullOrWhiteSpace(option.Warning));
        }
    }

    [Fact]
    public void Catalogue_Presets_StayInsideRecommendedRange()
    {
        foreach (var preset in Enum.GetValues<PresetKind>())
        foreach (var (id, value) in SettingCatalog.PresetValues(preset))
        {
            var def = SettingCatalog.Get(id);
            Assert.Null(def.Check(value));
            Assert.Null(def.WarningFor(value));
        }
    }

    // ---------- Defaults ----------

    [Fact]
    public void NoFile_GivesDefaults_AndWritesNothing()
    {
        var s = New();
        Assert.Equal(5, s.Get<int>(SettingIds.AutoLockMinutes));
        Assert.Equal(30, s.Get<int>(SettingIds.ClipboardClearSeconds));
        Assert.True(s.Get<bool>(SettingIds.LockWithWindows));
        Assert.Equal("Dark", s.Get<string>(SettingIds.Theme));
        Assert.False(s.IsModified(SettingIds.AutoLockMinutes));
        Assert.False(File.Exists(FilePath));
    }

    // ---------- Changing ----------

    [Fact]
    public void Set_Allowed_SavesAndSurvivesRestart()
    {
        var s = New();
        Assert.Equal(SetOutcome.Applied, s.Set(SettingIds.AutoLockMinutes, 2).Outcome);
        Assert.True(s.IsModified(SettingIds.AutoLockMinutes));

        var again = New();
        Assert.Equal(2, again.Get<int>(SettingIds.AutoLockMinutes));
    }

    [Fact]
    public void Set_SameValue_Unchanged_NoEvent()
    {
        var s = New();
        int events = 0;
        s.Changed += (_, _) => events++;
        Assert.Equal(SetOutcome.Unchanged, s.Set(SettingIds.AutoLockMinutes, 5).Outcome);
        Assert.Equal(0, events);
    }

    [Fact]
    public void Set_RaisesChanged_WithOldAndNew()
    {
        var s = New();
        SettingChange? seen = null;
        s.Changed += (_, list) => seen = Assert.Single(list);
        s.Set(SettingIds.ClipboardClearSeconds, 10);

        Assert.NotNull(seen);
        Assert.Equal(30, seen!.OldValue);
        Assert.Equal(10, seen.NewValue);
        Assert.False(seen.WeakensSecurity);
    }

    [Theory]
    [InlineData(SettingIds.KdfIterations, 100_000)]  // hard limit: never below 600,000
    [InlineData(SettingIds.KdfIterations, 599_999)]
    [InlineData(SettingIds.AutoLockMinutes, 0)]
    [InlineData(SettingIds.AutoLockMinutes, 7)]
    [InlineData(SettingIds.GeneratorLength, 8)]
    [InlineData(SettingIds.ClipboardClearSeconds, -1)]
    public void Set_OutsideAllowedValues_Refused(string id, int value)
    {
        var s = New();
        object before = s.GetValue(id);
        Assert.Equal(SetOutcome.Refused, s.Set(id, value, confirmWeakening: true).Outcome);
        Assert.Equal(before, s.GetValue(id));
    }

    [Fact]
    public void Set_WrongType_Refused()
    {
        var s = New();
        Assert.Equal(SetOutcome.Refused, s.Set(SettingIds.LockWithWindows, "yes").Outcome);
        Assert.Equal(SetOutcome.Refused, s.Set("no.such.setting", 1).Outcome);
    }

    [Fact]
    public void Set_NumberAsLongOrString_IsAccepted()
    {
        var s = New();
        Assert.Equal(SetOutcome.Applied, s.Set(SettingIds.AutoLockMinutes, 10L).Outcome);
        Assert.Equal(10, s.Get<int>(SettingIds.AutoLockMinutes));
        Assert.Equal(SetOutcome.Applied, s.Set(SettingIds.AutoLockMinutes, "2").Outcome);
        Assert.Equal(2, s.Get<int>(SettingIds.AutoLockMinutes));
    }

    [Fact]
    public void Set_LessSafeValue_NeedsConfirmation_ThenApplies()
    {
        var s = New();
        var first = s.Set(SettingIds.AutoLockMinutes, 30);
        Assert.Equal(SetOutcome.NeedsConfirmation, first.Outcome);
        Assert.False(string.IsNullOrWhiteSpace(first.Message));
        Assert.Equal(5, s.Get<int>(SettingIds.AutoLockMinutes));

        SettingChange? seen = null;
        s.Changed += (_, list) => seen = list[0];
        Assert.Equal(SetOutcome.Applied, s.Set(SettingIds.AutoLockMinutes, 30, confirmWeakening: true).Outcome);
        Assert.Equal(30, s.Get<int>(SettingIds.AutoLockMinutes));
        Assert.True(seen!.WeakensSecurity);
    }

    [Fact]
    public void Set_UnsafeToggle_NeedsConfirmation()
    {
        var s = New();
        Assert.Equal(SetOutcome.NeedsConfirmation, s.Set(SettingIds.LockWithWindows, false).Outcome);
        Assert.True(s.Get<bool>(SettingIds.LockWithWindows));
        // Turning it back on is safer, so no confirmation is needed.
        s.Set(SettingIds.LockWithWindows, false, confirmWeakening: true);
        Assert.Equal(SetOutcome.Applied, s.Set(SettingIds.LockWithWindows, true).Outcome);
    }

    [Fact]
    public void Reset_And_ResetToDefaults()
    {
        var s = New();
        s.Set(SettingIds.AutoLockMinutes, 2);
        s.Set(SettingIds.GeneratorLength, 32);
        s.Set(SettingIds.FirstRunDone, true);

        s.Reset(SettingIds.AutoLockMinutes);
        Assert.False(s.IsModified(SettingIds.AutoLockMinutes));
        Assert.True(s.IsModified(SettingIds.GeneratorLength));

        int changed = 0;
        s.Changed += (_, list) => changed += list.Count;
        s.ResetToDefaults();
        Assert.Equal(1, changed);
        Assert.False(s.IsModified(SettingIds.GeneratorLength));
        Assert.True(s.Get<bool>(SettingIds.FirstRunDone)); // hidden bookkeeping is not reset
    }

    [Fact]
    public void OnlyNonDefaultValues_AreWritten()
    {
        var s = New();
        s.Set(SettingIds.AutoLockMinutes, 2);
        s.Set(SettingIds.AutoLockMinutes, 5);
        s.Set(SettingIds.GeneratorLength, 24);

        var values = (JsonObject)JsonNode.Parse(File.ReadAllText(FilePath))!["values"]!;
        Assert.False(values.ContainsKey(SettingIds.AutoLockMinutes));
        Assert.Equal(24, (int)values[SettingIds.GeneratorLength]!);
    }

    // ---------- File handling ----------

    [Fact]
    public void Save_LeavesNoTempFiles()
    {
        var s = New();
        s.Set(SettingIds.AutoLockMinutes, 2);
        s.Set(SettingIds.AutoLockMinutes, 10);
        Assert.Single(Directory.GetFiles(_folder));
    }

    [Theory]
    [InlineData("this is not json {")]
    [InlineData("")]
    [InlineData("[1,2,3]")]
    [InlineData("{\"schemaVersion\":1}")]
    public void CorruptFile_MovedAside_DefaultsUsed(string content)
    {
        File.WriteAllText(FilePath, content);
        var s = New();

        Assert.True(s.RecoveredFromCorruption);
        Assert.NotNull(s.CorruptBackupPath);
        Assert.True(File.Exists(s.CorruptBackupPath));
        Assert.Equal(content, File.ReadAllText(s.CorruptBackupPath!));
        Assert.Equal(5, s.Get<int>(SettingIds.AutoLockMinutes));

        // The next change writes a good file again.
        s.Set(SettingIds.AutoLockMinutes, 2);
        Assert.Equal(2, New().Get<int>(SettingIds.AutoLockMinutes));
    }

    [Fact]
    public void HandEditedValueBelowHardLimit_IgnoredOnLoad()
    {
        File.WriteAllText(FilePath, """
            { "schemaVersion": 1, "values": { "security.kdfIterations": 1000, "security.autoLockMinutes": 2 } }
            """);
        var s = New();
        Assert.Equal(SettingCatalog.MinimumIterations, s.Get<int>(SettingIds.KdfIterations));
        Assert.Equal(2, s.Get<int>(SettingIds.AutoLockMinutes));
        Assert.Contains(SettingIds.KdfIterations, s.RejectedOnLoad);
    }

    [Fact]
    public void UnknownKeys_FromNewerVersion_ArePreserved()
    {
        File.WriteAllText(FilePath, """
            {
              "schemaVersion": 7,
              "futureSection": { "x": 1 },
              "values": { "future.setting": "keep me", "security.autoLockMinutes": 2 }
            }
            """);
        var s = New();
        s.Set(SettingIds.GeneratorLength, 24);

        var root = (JsonObject)JsonNode.Parse(File.ReadAllText(FilePath))!;
        Assert.Equal(7, (int)root["schemaVersion"]!);         // never downgraded
        Assert.Equal(1, (int)root["futureSection"]!["x"]!);
        Assert.Equal("keep me", (string)root["values"]!["future.setting"]!);
        Assert.Equal(2, (int)root["values"]![SettingIds.AutoLockMinutes]!);
    }

    [Fact]
    public void OldFileWithoutVersion_IsMigrated()
    {
        File.WriteAllText(FilePath, """{ "values": { "security.autoLockMinutes": 10 } }""");
        var s = New();
        Assert.Equal(10, s.Get<int>(SettingIds.AutoLockMinutes));
        var root = JsonNode.Parse(File.ReadAllText(FilePath))!;
        Assert.Equal(SettingsService.CurrentSchemaVersion, (int)root["schemaVersion"]!);
    }

    // ---------- Presets ----------

    [Fact]
    public void Preset_PreviewShowsChanges_ApplyChangesThem()
    {
        var s = New();
        var preview = s.PreviewPreset(PresetKind.Stricter);
        Assert.Contains(preview, p => p.Definition.Id == SettingIds.AutoLockMinutes && Equals(p.NewValue, 2));

        s.ApplyPreset(PresetKind.Stricter);
        Assert.Equal(2, s.Get<int>(SettingIds.AutoLockMinutes));
        Assert.Empty(s.PreviewPreset(PresetKind.Stricter));

        s.ApplyPreset(PresetKind.Recommended);
        Assert.False(s.IsModified(SettingIds.AutoLockMinutes));
        Assert.False(s.IsModified(SettingIds.KdfIterations));
    }

    // ---------- Export / import ----------

    [Fact]
    public void ExportThenImport_RoundTrips()
    {
        var a = New();
        a.Set(SettingIds.AutoLockMinutes, 2);
        a.Set(SettingIds.GeneratorLength, 32);
        string json = a.Export();
        Assert.DoesNotContain(SettingIds.FirstRunDone, json);

        var other = new SettingsService(Path.Combine(_folder, "other.json"));
        var result = other.Import(json, confirmWeakening: false);
        Assert.Empty(result.Skipped);
        Assert.Equal(2, other.Get<int>(SettingIds.AutoLockMinutes));
        Assert.Equal(32, other.Get<int>(SettingIds.GeneratorLength));
    }

    [Fact]
    public void Import_SkipsUnknownAndOutOfRange()
    {
        var s = New();
        var result = s.Import("""
            { "values": { "made.up": 1, "security.kdfIterations": 10, "security.autoLockMinutes": 10 } }
            """, confirmWeakening: false);
        Assert.Equal(2, result.Skipped.Count);
        Assert.Equal(10, s.Get<int>(SettingIds.AutoLockMinutes));
        Assert.Equal(SettingCatalog.MinimumIterations, s.Get<int>(SettingIds.KdfIterations));
    }

    [Fact]
    public void Import_LessSafeValues_WaitForConfirmation()
    {
        var s = New();
        string json = """{ "values": { "security.autoLockMinutes": 60, "vault.generatorLength": 24 } }""";

        var first = s.Import(json, confirmWeakening: false);
        Assert.True(first.WaitingForConfirmation);
        Assert.Equal(5, s.Get<int>(SettingIds.AutoLockMinutes));
        Assert.Equal(20, s.Get<int>(SettingIds.GeneratorLength)); // nothing applied yet

        var second = s.Import(json, confirmWeakening: true);
        Assert.Equal(2, second.Applied.Count);
        Assert.Equal(60, s.Get<int>(SettingIds.AutoLockMinutes));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{}")]
    public void Import_NotASettingsFile(string json)
    {
        var result = New().Import(json, confirmWeakening: true);
        Assert.Empty(result.Applied);
        Assert.Single(result.Skipped);
    }
}
