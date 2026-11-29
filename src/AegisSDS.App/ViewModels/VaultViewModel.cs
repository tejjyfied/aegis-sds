using System.Collections.ObjectModel;
using System.Windows.Threading;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Security;
using AegisSDS.Core.Settings;
using AegisSDS.Core.Vault;

namespace AegisSDS.App.ViewModels;

public enum VaultState { Setup, Locked, Unlocked }

/// <summary>Why the vault was locked. Each reason is logged differently.</summary>
public enum LockReason { Manual, Inactivity, WindowsLocked, AppClosing }

public sealed class VaultViewModel : ViewModelBase
{
    private readonly AppServices _app;
    private readonly VaultService _vault;
    private readonly ClipboardService _clipboard;
    private readonly DispatcherTimer _autoLockTimer = new();

    private List<VaultEntry> _all = new();
    private bool _refreshing;
    private int _failedAttempts;
    private Guid? _editingId;

    private VaultState _state;
    private string _errorMessage = "";
    private string _statusMessage = "";
    private string _searchText = "";
    private bool _busy;
    private bool _acknowledged;
    private VaultEntry? _selectedEntry;

    private string _editTitle = "";
    private string _editUsername = "";
    private string _editPassword = "";
    private string _editUrl = "";
    private string _editNotes = "";

    public VaultViewModel(AppServices app)
    {
        _app = app;
        _vault = new VaultService(app.Paths.VaultFile, app.Settings.Get<int>(SettingIds.KdfIterations));
        _clipboard = new ClipboardService(() => _app.Settings.Get<int>(SettingIds.ClipboardClearSeconds));
        _state = _vault.Exists() ? VaultState.Locked : VaultState.Setup;

        _autoLockTimer.Interval = AutoLockAfter;
        _autoLockTimer.Tick += (_, _) => Lock(LockReason.Inactivity);
        _app.Settings.Changed += OnSettingsChanged;

        NewEntryCommand = new RelayCommand(_ => NewEntry());
        SaveCommand = new RelayCommand(_ => Save());
        GenerateCommand = new RelayCommand(_ => Generate());
        CopyPasswordCommand = new RelayCommand(_ => Copy(EditPassword, "Password"));
        CopyUsernameCommand = new RelayCommand(_ => Copy(EditUsername, "Username"));
        LockCommand = new RelayCommand(_ => Lock(LockReason.Manual));
    }

    private TimeSpan AutoLockAfter => TimeSpan.FromMinutes(_app.Settings.Get<int>(SettingIds.AutoLockMinutes));

    private void OnSettingsChanged(object? sender, IReadOnlyList<SettingChange> changes)
    {
        foreach (var c in changes)
        {
            if (c.Definition.Id == SettingIds.AutoLockMinutes)
            {
                // Apply straight away, and restart the countdown from now.
                _autoLockTimer.Interval = AutoLockAfter;
                if (State == VaultState.Unlocked) { _autoLockTimer.Stop(); _autoLockTimer.Start(); }
            }
            else if (c.Definition.Id == SettingIds.KdfIterations)
            {
                _vault.NewVaultIterations = _app.Settings.Get<int>(SettingIds.KdfIterations);
            }
        }
    }

    // ----- State -----

    public VaultState State
    {
        get => _state;
        private set
        {
            if (Set(ref _state, value))
            {
                Raise(nameof(IsSetup));
                Raise(nameof(IsLocked));
                Raise(nameof(IsUnlocked));
            }
        }
    }

    public bool IsSetup => State == VaultState.Setup;
    public bool IsLocked => State == VaultState.Locked;
    public bool IsUnlocked => State == VaultState.Unlocked;

    public bool IsBusy
    {
        get => _busy;
        private set { if (Set(ref _busy, value)) Raise(nameof(IsNotBusy)); }
    }
    public bool IsNotBusy => !_busy;

    public string ErrorMessage { get => _errorMessage; private set => Set(ref _errorMessage, value); }
    public string StatusMessage { get => _statusMessage; private set => Set(ref _statusMessage, value); }

    /// <summary>Must be ticked before a vault can be created (requirement: user accepts irrecoverability).</summary>
    public bool AcknowledgedIrrecoverable { get => _acknowledged; set => Set(ref _acknowledged, value); }

    /// <summary>Live strength feedback while the master password is typed.</summary>
    public StrengthViewModel SetupStrength { get; } = new();

    public void UpdateSetupStrength(string password) => SetupStrength.Update(password);

    // ----- List -----

    public ObservableCollection<VaultEntry> Entries { get; } = new();

    public string SearchText
    {
        get => _searchText;
        set { if (Set(ref _searchText, value)) ApplyFilter(); }
    }

    public VaultEntry? SelectedEntry
    {
        get => _selectedEntry;
        set
        {
            if (!Set(ref _selectedEntry, value)) return;
            if (!_refreshing && value is not null) LoadForm(value);
        }
    }

    // ----- Form -----

    public string EditTitle { get => _editTitle; set => Set(ref _editTitle, value); }
    public string EditUsername { get => _editUsername; set => Set(ref _editUsername, value); }
    public string EditPassword { get => _editPassword; set => Set(ref _editPassword, value); }
    public string EditUrl { get => _editUrl; set => Set(ref _editUrl, value); }
    public string EditNotes { get => _editNotes; set => Set(ref _editNotes, value); }

    public bool HasSelection => _editingId is not null;
    public string FormHeading => _editingId is null ? "New entry" : "Edit entry";

    // ----- Commands -----

    public RelayCommand NewEntryCommand { get; }
    public RelayCommand SaveCommand { get; }
    public RelayCommand GenerateCommand { get; }
    public RelayCommand CopyPasswordCommand { get; }
    public RelayCommand CopyUsernameCommand { get; }
    public RelayCommand LockCommand { get; }

    // ----- Create / unlock / lock -----

    public async Task CreateVaultAsync(string password, string confirm)
    {
        ErrorMessage = "";
        StatusMessage = "";

        if (!AcknowledgedIrrecoverable)
        {
            ErrorMessage = "Please tick the box to confirm you understand the password cannot be recovered.";
            return;
        }
        if (password != confirm)
        {
            ErrorMessage = "The two passwords do not match.";
            return;
        }
        var strength = PasswordStrength.Evaluate(password);
        if (!strength.IsAcceptable)
        {
            ErrorMessage = "That password is too easy to guess. " + strength.Message;
            return;
        }

        IsBusy = true;
        try
        {
            await Task.Run(() => _vault.Create(password));
            _app.Write(ActivityCategory.Vault, "vault.created", "A new password vault was created.", ActivitySeverity.Success);
            EnterUnlocked();
        }
        catch (Exception ex)
        {
            ErrorMessage = "Could not create the vault: " + ex.Message;
            _app.Write(ActivityCategory.Vault, "vault.create.failed",
                $"The vault could not be created ({ex.GetType().Name}).", ActivitySeverity.Error);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task UnlockAsync(string password)
    {
        ErrorMessage = "";
        StatusMessage = "";

        if (string.IsNullOrEmpty(password))
        {
            ErrorMessage = "Enter your master password.";
            return;
        }

        IsBusy = true;
        try
        {
            await Task.Run(() => _vault.Unlock(password));
            _app.Write(ActivityCategory.Vault, "vault.unlocked", "Vault unlocked.", ActivitySeverity.Success);
            EnterUnlocked();
        }
        catch (WrongMasterPasswordException)
        {
            _failedAttempts++;
            // Only the count is logged, never anything about what was typed.
            _app.Write(ActivityCategory.Vault, "vault.unlock.failed",
                $"Wrong master password entered (attempt {_failedAttempts} in a row).", ActivitySeverity.Security);
            await Task.Delay(Math.Min(_failedAttempts * 500, 5000)); // slows down repeated guessing
            ErrorMessage = "Incorrect master password.";
        }
        catch (Exception ex)
        {
            ErrorMessage = "Could not open the vault: " + ex.Message;
            _app.Write(ActivityCategory.Vault, "vault.unlock.error",
                $"The vault could not be opened ({ex.GetType().Name}).", ActivitySeverity.Error);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public void Lock(LockReason reason)
    {
        if (State != VaultState.Unlocked) return;

        int minutes = _app.Settings.Get<int>(SettingIds.AutoLockMinutes);
        (string action, string logText, string? screenText) = reason switch
        {
            LockReason.Inactivity => ("vault.autolocked",
                $"Vault locked automatically after {minutes} minute{(minutes == 1 ? "" : "s")} without use.",
                $"Locked after {minutes} minute{(minutes == 1 ? "" : "s")} of inactivity."),
            LockReason.WindowsLocked => ("vault.locked.windows", "Vault locked because Windows was locked or went to sleep.",
                "Locked because Windows was locked."),
            LockReason.AppClosing => ("vault.locked.exit", "Vault locked because Aegis SDS was closed.", null),
            _ => ("vault.locked", "Vault locked.", null),
        };
        _app.Write(ActivityCategory.Vault, action, logText);

        _autoLockTimer.Stop();
        _clipboard.ClearIfStillOurs();
        _vault.Lock();

        _all = new List<VaultEntry>();
        ClearForm();
        SearchText = "";
        Entries.Clear();

        ErrorMessage = "";
        StatusMessage = screenText ?? "";
        State = VaultState.Locked;
    }

    /// <summary>Call on any user activity so the inactivity timer restarts.</summary>
    public void Touch()
    {
        if (State != VaultState.Unlocked) return;
        _autoLockTimer.Stop();
        _autoLockTimer.Start();
    }

    private void EnterUnlocked()
    {
        _failedAttempts = 0;
        ErrorMessage = "";
        StatusMessage = "";
        AcknowledgedIrrecoverable = false;
        SetupStrength.Reset();

        _all = _vault.List().ToList();
        ClearForm();
        ApplyFilter();
        State = VaultState.Unlocked;
        _autoLockTimer.Start();
    }

    // ----- Entry actions -----

    private void NewEntry()
    {
        ErrorMessage = "";
        StatusMessage = "";
        ClearForm();
    }

    private void Save()
    {
        ErrorMessage = "";
        StatusMessage = "";
        try
        {
            VaultEntry saved;
            if (_editingId is Guid id)
            {
                var existing = _all.First(e => e.Id == id);
                saved = _vault.Update(existing with
                {
                    Title = EditTitle,
                    Username = EditUsername,
                    Password = EditPassword,
                    Url = EditUrl.Trim(),
                    Notes = EditNotes
                });
            }
            else
            {
                saved = _vault.Add(EditTitle, EditUsername, EditPassword, EditUrl.Trim(), EditNotes);
            }
            // Never the title, username or website: the log can be read while the vault is locked.
            _app.Write(ActivityCategory.Vault, _editingId is null ? "vault.entry.added" : "vault.entry.edited",
                _editingId is null ? "A vault entry was added." : "A vault entry was changed.", ActivitySeverity.Success);

            _all = _vault.List().ToList();
            LoadForm(saved);
            ApplyFilter();
            StatusMessage = "Saved.";
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
        }
    }

    public void DeleteSelected()
    {
        if (_editingId is not Guid id) return;
        ErrorMessage = "";
        try
        {
            _vault.Delete(id);
            _app.Write(ActivityCategory.Vault, "vault.entry.deleted", "A vault entry was deleted.", ActivitySeverity.Warning,
                ActivityTone.Neutral);
            _all = _vault.List().ToList();
            ClearForm();
            ApplyFilter();
            StatusMessage = "Entry deleted.";
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
        }
    }

    private void Copy(string text, string what)
    {
        if (string.IsNullOrEmpty(text)) return;
        bool ok = _clipboard.CopyWithAutoClear(text);
        StatusMessage = ok
            ? $"{what} copied. It will be cleared from the clipboard in {ClearText(_clipboard.ClearAfterSeconds)}."
            : "Could not copy. Another program is using the clipboard.";
        if (ok)
            _app.Write(ActivityCategory.Vault, what == "Password" ? "vault.password.copied" : "vault.username.copied",
                $"{what} copied from a vault entry (cleared after {ClearText(_clipboard.ClearAfterSeconds)}).");
    }

    private static string ClearText(int seconds) =>
        seconds % 60 == 0 ? (seconds == 60 ? "1 minute" : $"{seconds / 60} minutes") : $"{seconds} seconds";

    private void Generate()
    {
        int length = _app.Settings.Get<int>(SettingIds.GeneratorLength);
        EditPassword = PasswordGenerator.Generate(Math.Clamp(length, PasswordGenerator.MinLength, PasswordGenerator.MaxLength));
        _app.Write(ActivityCategory.Vault, "vault.password.generated", $"A {length}-character password was generated.");
    }

    // ----- Helpers -----

    private void LoadForm(VaultEntry e)
    {
        _editingId = e.Id;
        EditTitle = e.Title;
        EditUsername = e.Username;
        EditPassword = e.Password;
        EditUrl = e.Url;
        EditNotes = e.Notes;
        Raise(nameof(HasSelection));
        Raise(nameof(FormHeading));
    }

    private void ClearForm()
    {
        _editingId = null;
        EditTitle = "";
        EditUsername = "";
        EditPassword = "";
        EditUrl = "";
        EditNotes = "";
        Raise(nameof(HasSelection));
        Raise(nameof(FormHeading));

        _refreshing = true;
        SelectedEntry = null;
        _refreshing = false;
    }

    private void ApplyFilter()
    {
        _refreshing = true;
        Entries.Clear();

        string q = SearchText.Trim();
        foreach (var e in _all)
        {
            if (q.Length == 0
                || e.Title.Contains(q, StringComparison.OrdinalIgnoreCase)
                || e.Username.Contains(q, StringComparison.OrdinalIgnoreCase)
                || e.Url.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                Entries.Add(e);
            }
        }

        SelectedEntry = _editingId is Guid id ? Entries.FirstOrDefault(e => e.Id == id) : null;
        _refreshing = false;
    }
}
