using System.Diagnostics;
using System.IO;
using System.Text;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Settings;
using Microsoft.Win32;

namespace AegisSDS.App.ViewModels;

/// <summary>One choice "chip" for a setting.</summary>
public sealed class ChoiceOptionViewModel
{
    public ChoiceOptionViewModel(SettingOption option, bool selected, RelayCommand select)
    {
        Option = option;
        IsSelected = selected;
        SelectCommand = select;
    }

    public SettingOption Option { get; }
    public string Label => Option.Label;
    public bool IsSelected { get; }
    public bool IsExtended => Option.Tier == OptionTier.Extended;
    public bool IsLessSafe => Option.WeakensSecurity;

    /// <summary>Spoken by screen readers and shown as a tooltip, so the meaning never depends on colour.</summary>
    public string Hint => (IsSelected ? "Selected. " : "") + (IsLessSafe ? "Less safe than recommended. " : IsExtended ? "Advanced choice. " : "");

    public RelayCommand SelectCommand { get; }
}

/// <summary>One row on the Settings page, drawn from its <see cref="SettingDefinition"/>.</summary>
public sealed class SettingItemViewModel : ViewModelBase
{
    private readonly SettingsService _settings;
    private readonly Action<string> _status;
    private readonly Func<bool> _showAdvanced;

    public SettingItemViewModel(SettingDefinition definition, SettingsService settings, Func<bool> showAdvanced, Action<string> status)
    {
        Definition = definition;
        _settings = settings;
        _showAdvanced = showAdvanced;
        _status = status;
        ToggleCommand = new RelayCommand(_ => Apply(!IsOn));
        ChooseFolderCommand = new RelayCommand(_ =>
        {
            string? folder = Dialogs.AskFolder(Title);
            if (folder is not null) Apply(folder);
        });
        ResetCommand = new RelayCommand(_ => { _settings.Reset(Definition.Id); Refresh(); });
    }

    public SettingDefinition Definition { get; }
    public string Title => Definition.Title;
    public string Description => Definition.Description;
    public string Note => Definition.Note ?? "";
    public bool IsToggle => Definition.Kind == SettingKind.Toggle;
    public bool IsChoice => Definition.Kind == SettingKind.Choice;
    public bool IsFolder => Definition.Kind == SettingKind.Text && Definition.IsFolder;
    public string ValueText => Definition.Describe(_settings.GetValue(Definition.Id));
    public RelayCommand ChooseFolderCommand { get; }

    public bool IsOn => _settings.GetValue(Definition.Id) is true;
    public string ToggleText => IsOn ? "On" : "Off";

    public bool IsModified => _settings.IsModified(Definition.Id);
    public string DefaultText => "Recommended: " + Definition.Describe(Definition.Default);

    /// <summary>Simple mode shows the recommended choices, plus the current one if it is outside them.</summary>
    public IReadOnlyList<ChoiceOptionViewModel> Options
    {
        get
        {
            object current = _settings.GetValue(Definition.Id);
            bool advanced = _showAdvanced();
            return Definition.Options
                .Where(o => advanced || o.Tier == OptionTier.Recommended || Equals(o.Value, current))
                .Select(o => new ChoiceOptionViewModel(o, Equals(o.Value, current), new RelayCommand(_ => Apply(o.Value))))
                .ToList();
        }
    }

    public RelayCommand ToggleCommand { get; }
    public RelayCommand ResetCommand { get; }

    public bool Matches(string search) =>
        search.Length == 0
        || Title.Contains(search, StringComparison.OrdinalIgnoreCase)
        || Description.Contains(search, StringComparison.OrdinalIgnoreCase)
        || Definition.Section.Contains(search, StringComparison.OrdinalIgnoreCase);

    private void Apply(object value)
    {
        var result = _settings.Set(Definition.Id, value);
        if (result.Outcome == SetOutcome.NeedsConfirmation)
        {
            if (Dialogs.ConfirmLessSafe(Title, result.Message ?? "This is less safe than recommended."))
                result = _settings.Set(Definition.Id, value, confirmWeakening: true);
            else
                _status($"\"{Title}\" was not changed.");
        }
        if (result.Outcome == SetOutcome.Refused)
            _status($"\"{Title}\" was not changed: {result.Message}");
        else if (result.Outcome == SetOutcome.Applied)
            _status($"Saved. {Title}: {Definition.Describe(_settings.GetValue(Definition.Id))}.");
        Refresh();
    }

    public void Refresh()
    {
        Raise(nameof(IsOn));
        Raise(nameof(ToggleText));
        Raise(nameof(IsModified));
        Raise(nameof(Options));
        Raise(nameof(ValueText));
    }
}

public sealed class SettingsSectionViewModel
{
    public SettingsSectionViewModel(string title, IReadOnlyList<SettingItemViewModel> items)
    {
        Title = title;
        Items = items;
    }

    public string Title { get; }
    public IReadOnlyList<SettingItemViewModel> Items { get; }
}

public sealed class PresetViewModel
{
    public PresetViewModel(PresetKind kind, RelayCommand apply)
    {
        Kind = kind;
        ApplyCommand = apply;
    }

    public PresetKind Kind { get; }
    public string Name => Kind.ToString();
    public string Description => SettingCatalog.PresetDescription(Kind);
    public RelayCommand ApplyCommand { get; }
}

/// <summary>
/// The Settings page. Simple by default: only the recommended choices are shown. "Show advanced settings"
/// reveals wider choices; anything less safe than recommended asks first and is written to the Activity Log.
/// </summary>
public sealed class SettingsViewModel : ViewModelBase
{
    private readonly AppServices _app;
    private readonly List<SettingItemViewModel> _items;
    private string _search = "";
    private bool _onlyChanged;
    private string _status = "";
    private string _keyMessage = "";
    private VaultViewModel? _vault;
    private RelayCommand? _eraseVault;

    public SettingsViewModel(AppServices app)
    {
        _app = app;
        _items = SettingCatalog.All
            .Where(d => !d.Hidden && d.Id != SettingIds.ShowAdvanced) // the advanced switch sits at the top of the page
            .Select(d => new SettingItemViewModel(d, app.Settings, () => ShowAdvanced, s => StatusMessage = s))
            .ToList();

        Presets = Enum.GetValues<PresetKind>()
            .Select(k => new PresetViewModel(k, new RelayCommand(_ => ApplyPreset(k))))
            .ToList();

        ExportCommand = new RelayCommand(_ => Export());
        ImportCommand = new RelayCommand(_ => Import());
        ResetAllCommand = new RelayCommand(_ => ResetAll());
        OpenDataFolderCommand = new RelayCommand(_ => OpenDataFolder());
        RemoveKeyCommand = new RelayCommand(_ => RemoveKey());

        _app.Settings.Changed += (_, changes) =>
        {
            foreach (var item in _items) item.Refresh();
            // Only redraw the whole page when the set of visible rows can change, so keyboard focus stays put.
            if (_onlyChanged || changes.Any(c => c.Definition.Id == SettingIds.ShowAdvanced)) RefreshAll();
        };
        _app.ApiKeys.Changed += (_, _) => { Raise(nameof(KeyConfigured)); Raise(nameof(KeyStatusText)); };
    }

    // ----- Top of the page -----

    public bool ShowAdvanced
    {
        get => _app.Settings.Get<bool>(SettingIds.ShowAdvanced);
        set => _app.Settings.Set(SettingIds.ShowAdvanced, value); // the Changed event redraws the page
    }

    public string SearchText
    {
        get => _search;
        set { if (Set(ref _search, value)) RebuildSections(); }
    }

    public bool OnlyChanged
    {
        get => _onlyChanged;
        set { if (Set(ref _onlyChanged, value)) RebuildSections(); }
    }

    public string StatusMessage { get => _status; private set => Set(ref _status, value); }

    // ----- Settings -----

    public IReadOnlyList<SettingsSectionViewModel> Sections
    {
        get
        {
            string q = _search.Trim();
            return SettingSections.Order
                .Select(section => new SettingsSectionViewModel(section, _items
                    .Where(i => i.Definition.Section == section)
                    .Where(i => ShowAdvanced || !i.Definition.AdvancedOnly)
                    .Where(i => !_onlyChanged || i.IsModified)
                    .Where(i => i.Matches(q))
                    .ToList()))
                .Where(s => s.Items.Count > 0)
                .ToList();
        }
    }

    public bool NothingFound => Sections.Count == 0;

    /// <summary>The fixed cards (presets, key, data, about) are hidden while searching or filtering, so the results stand out.</summary>
    public bool ShowFixedCards => _search.Trim().Length == 0 && !_onlyChanged;

    public IReadOnlyList<PresetViewModel> Presets { get; }

    public RelayCommand ExportCommand { get; }
    public RelayCommand ImportCommand { get; }
    public RelayCommand ResetAllCommand { get; }
    public RelayCommand OpenDataFolderCommand { get; }

    // ----- Vault -----

    /// <summary>Set by the main window: the vault page's erase flow and its one-line status.</summary>
    public VaultViewModel? Vault
    {
        get => _vault;
        set
        {
            _vault = value;
            if (_vault is not null)
                _vault.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(VaultViewModel.Summary)) Raise(nameof(VaultSummary)); };
            Raise(nameof(VaultSummary));
        }
    }

    public string VaultSummary => _vault?.Summary ?? "";

    public RelayCommand EraseVaultCommand => _eraseVault ??= new RelayCommand(async _ =>
    {
        if (_vault is null) return;
        if (_vault.IsSetup)
        {
            StatusMessage = "There is no vault to erase.";
            return;
        }
        await _vault.EraseVaultAsync();
        Raise(nameof(VaultSummary));
    });

    // ----- VirusTotal key -----

    public bool KeyConfigured => _app.ApiKeys.HasKey;
    public string KeyStatusText => KeyConfigured
        ? "A key is saved on this PC, encrypted for your Windows account. It is never shown again or written to any log."
        : "No key saved. The file check on the Vulnerability Scanner page needs one.";
    public string KeyMessage { get => _keyMessage; private set => Set(ref _keyMessage, value); }
    public RelayCommand RemoveKeyCommand { get; }

    /// <summary>Called from the view with the text of the password box, which is then cleared.</summary>
    public bool SaveKey(string key)
    {
        KeyMessage = _app.ApiKeys.Save(key) ?? "";
        if (KeyMessage.Length == 0) StatusMessage = "VirusTotal key saved.";
        return KeyMessage.Length == 0;
    }

    private void RemoveKey()
    {
        if (!Dialogs.Ask("Remove your VirusTotal key from this PC? The file check will not work until you add one again.", "Remove key"))
            return;
        _app.ApiKeys.Remove();
        StatusMessage = "VirusTotal key removed.";
    }

    // ----- About / data -----

    public string Version => "Version " + AppServices.Version;
    public string DataFolder => _app.Paths.DataFolder;

    // ----- Actions -----

    private void ApplyPreset(PresetKind kind)
    {
        var changes = _app.Settings.PreviewPreset(kind);
        if (changes.Count == 0)
        {
            StatusMessage = $"You are already using the {kind} settings.";
            return;
        }

        var text = new StringBuilder($"The \"{kind}\" preset will change:\n\n");
        foreach (var c in changes)
            text.AppendLine($"•  {c.Definition.Title}: {c.Definition.Describe(c.OldValue)} → {c.Definition.Describe(c.NewValue)}");
        text.Append("\nApply these changes?");

        if (!Dialogs.Ask(text.ToString(), $"Use {kind} settings")) return;
        _app.Settings.ApplyPreset(kind);
        StatusMessage = $"{kind} settings applied ({changes.Count} change{(changes.Count == 1 ? "" : "s")}).";
    }

    private void ResetAll()
    {
        if (!Dialogs.Ask("Put every setting back to the recommended value? Your vault, files, VirusTotal key and Activity Log are not touched.",
                "Reset settings")) return;
        _app.Settings.ResetToDefaults();
        StatusMessage = "All settings are back to the recommended values.";
    }

    private void Export()
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save settings",
            Filter = "Aegis SDS settings (*.json)|*.json",
            FileName = $"AegisSDS-settings-{DateTime.Now:yyyy-MM-dd}.json",
        };
        if (dialog.ShowDialog() != true) return;

        try
        {
            File.WriteAllText(dialog.FileName, _app.Settings.Export());
            StatusMessage = "Settings saved. The file holds no passwords or keys.";
            _app.Write(ActivityCategory.Settings, "settings.exported", "Settings were exported to a file.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusMessage = "The settings file could not be saved: " + ex.Message;
        }
    }

    private void Import()
    {
        var dialog = new OpenFileDialog { Title = "Load settings", Filter = "Aegis SDS settings (*.json)|*.json", CheckFileExists = true };
        if (dialog.ShowDialog() != true) return;

        string json;
        try
        {
            var info = new FileInfo(dialog.FileName);
            if (info.Length > 256 * 1024)
            {
                StatusMessage = "That file is too big to be an Aegis SDS settings file.";
                return;
            }
            json = File.ReadAllText(dialog.FileName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusMessage = "The file could not be read: " + ex.Message;
            return;
        }

        var result = _app.Settings.Import(json, confirmWeakening: false);
        if (result.WaitingForConfirmation)
        {
            var text = new StringBuilder("Some settings in this file are less safe than recommended:\n\n");
            foreach (var (def, value, warning) in result.NeedsConfirmation)
                text.AppendLine($"•  {def.Title}: {def.Describe(value)}\n   {warning}\n");
            text.Append("Load the file anyway?");
            if (!Dialogs.Ask(text.ToString(), "This is less safe"))
            {
                StatusMessage = "Nothing was changed.";
                return;
            }
            result = _app.Settings.Import(json, confirmWeakening: true);
        }

        var summary = new StringBuilder(result.Applied.Count switch
        {
            0 => "No settings were changed.",
            1 => "1 setting was changed.",
            int n => $"{n} settings were changed.",
        });
        if (result.Skipped.Count > 0)
            summary.Append($" {result.Skipped.Count} could not be used: {string.Join("; ", result.Skipped.Take(5))}.");
        StatusMessage = summary.ToString();
        _app.Write(ActivityCategory.Settings, "settings.imported",
            $"Settings were loaded from a file ({result.Applied.Count} changed, {result.Skipped.Count} skipped).");
    }

    private void OpenDataFolder()
    {
        try
        {
            _app.Paths.EnsureDataFolder();
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{_app.Paths.DataFolder}\"") { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            StatusMessage = "The folder could not be opened: " + ex.Message;
        }
    }

    // ----- Refresh -----

    private void RefreshAll()
    {
        foreach (var item in _items) item.Refresh();
        Raise(nameof(ShowAdvanced));
        RebuildSections();
    }

    private void RebuildSections()
    {
        Raise(nameof(Sections));
        Raise(nameof(NothingFound));
        Raise(nameof(ShowFixedCards));
    }
}
