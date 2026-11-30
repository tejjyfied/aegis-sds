using System.Collections.ObjectModel;
using System.IO;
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
    private readonly DispatcherTimer _lockoutTimer = new() { Interval = TimeSpan.FromSeconds(1) };

    private List<VaultEntry> _all = new();
    private bool _refreshing;
    private string _lockoutText = "";
    private bool _blocked;
    private bool _waiting;
    private bool _requiresKeyFile;
    private string _unlockKeyFile = "";
    private bool _useKeyFile;
    private string _setupKeyFile = "";
    private bool _keyFileAcknowledged;
    private bool _showOptions;
    private string _optionsMessage = "";
    private string _optionsError = "";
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
        _vault = app.Vault;
        _clipboard = new ClipboardService(() => _app.Settings.Get<int>(SettingIds.ClipboardClearSeconds));
        _state = _vault.Exists() ? VaultState.Locked : VaultState.Setup;
        _lockoutTimer.Tick += (_, _) => RefreshLockout();
        RefreshLockedScreen();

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
            else if (c.Definition.Id is SettingIds.LockoutBlockAfter or SettingIds.LockoutWaitsAfter or SettingIds.LockoutWaits)
            {
                RefreshLockout();
            }
        }
        Raise(nameof(AutoLockText));
    }

    public string AutoLockText
    {
        get
        {
            int m = _app.Settings.Get<int>(SettingIds.AutoLockMinutes);
            return $"Unlocked. It locks automatically after {m} minute{(m == 1 ? "" : "s")} of inactivity.";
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
        private set { if (Set(ref _busy, value)) { Raise(nameof(IsNotBusy)); Raise(nameof(CanTryUnlock)); } }
    }
    public bool IsNotBusy => !_busy;

    public string ErrorMessage { get => _errorMessage; private set => Set(ref _errorMessage, value); }
    public string StatusMessage { get => _statusMessage; private set => Set(ref _statusMessage, value); }

    /// <summary>Must be ticked before a vault can be created (requirement: user accepts irrecoverability).</summary>
    public bool AcknowledgedIrrecoverable { get => _acknowledged; set => Set(ref _acknowledged, value); }

    // ----- Key file (setup) -----

    /// <summary>"Also require a key file" ticked on the setup screen.</summary>
    public bool UseKeyFile { get => _useKeyFile; set => Set(ref _useKeyFile, value); }

    public string SetupKeyFile
    {
        get => _setupKeyFile;
        set { if (Set(ref _setupKeyFile, value)) Raise(nameof(SetupKeyFileName)); }
    }

    public string SetupKeyFileName => _setupKeyFile.Length == 0 ? "No key file chosen yet." : "Key file: " + Path.GetFileName(_setupKeyFile);

    /// <summary>"I understand that losing the key file means losing the vault."</summary>
    public bool KeyFileAcknowledged { get => _keyFileAcknowledged; set => Set(ref _keyFileAcknowledged, value); }

    /// <summary>Writes a brand-new random key file. Returns an error message, or null.</summary>
    public string? CreateNewKeyFile(string path)
    {
        try
        {
            KeyFile.Create(path);
            _app.Write(ActivityCategory.Vault, "vault.keyfile.created", $"A new key file {_app.LogName(path)} was created.");
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return File.Exists(path)
                ? "A file with that name already exists. Choose a new name, so an existing file is never replaced."
                : "The key file could not be created: " + ex.Message;
        }
    }

    // ----- Locked screen: key file and lockout -----

    /// <summary>The vault needs its key file as well as the master password.</summary>
    public bool RequiresKeyFile { get => _requiresKeyFile; private set => Set(ref _requiresKeyFile, value); }

    public string UnlockKeyFile
    {
        get => _unlockKeyFile;
        set { if (Set(ref _unlockKeyFile, value)) Raise(nameof(UnlockKeyFileName)); }
    }

    public string UnlockKeyFileName => _unlockKeyFile.Length == 0 ? "No key file chosen." : Path.GetFileName(_unlockKeyFile);

    /// <summary>Plain words about wrong tries: how many are left, or when the next try is allowed.</summary>
    public string LockoutText { get => _lockoutText; private set => Set(ref _lockoutText, value); }

    /// <summary>Blocked for good after too many wrong tries. Only "Erase vault" helps.</summary>
    public bool IsBlocked
    {
        get => _blocked;
        private set { if (Set(ref _blocked, value)) { Raise(nameof(CanTypePassword)); Raise(nameof(CanTryUnlock)); } }
    }

    /// <summary>Waiting after wrong tries.</summary>
    public bool IsWaiting
    {
        get => _waiting;
        private set { if (Set(ref _waiting, value)) Raise(nameof(CanTryUnlock)); }
    }

    public bool CanTypePassword => !_blocked;
    public bool CanTryUnlock => !_blocked && !_waiting && !_busy;

    // ----- Unlocked: options -----

    public bool ShowOptions { get => _showOptions; set => Set(ref _showOptions, value); }
    public string OptionsMessage { get => _optionsMessage; private set => Set(ref _optionsMessage, value); }
    public string OptionsError { get => _optionsError; private set => Set(ref _optionsError, value); }

    public string KeyFileStatus => RequiresKeyFile
        ? "This vault needs a key file as well as the master password."
        : "This vault only needs the master password.";

    /// <summary>One line for the Settings page.</summary>
    public string Summary => State switch
    {
        VaultState.Setup => "No vault yet.",
        _ when IsBlocked => "Blocked after too many wrong master passwords. It can only be erased.",
        _ => (State == VaultState.Unlocked ? "Unlocked. " : "Locked. ") + KeyFileStatus,
    };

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

        string? keyFile = null;
        if (UseKeyFile)
        {
            if (_setupKeyFile.Length == 0 || !File.Exists(_setupKeyFile))
            {
                ErrorMessage = "Choose or create a key file, or untick \"Also require a key file\".";
                return;
            }
            if (!KeyFileAcknowledged)
            {
                ErrorMessage = "Please tick the box to confirm you understand that losing the key file means losing the vault.";
                return;
            }
            keyFile = _setupKeyFile;
        }

        IsBusy = true;
        try
        {
            await Task.Run(() => _vault.Create(password, keyFile));
            _app.Lockout.RecordSuccess();
            _app.Write(ActivityCategory.Vault, "vault.created",
                keyFile is null ? "A new password vault was created." : "A new password vault was created, protected by the master password and a key file.",
                ActivitySeverity.Success);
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

        var status = _app.Lockout.Check();
        if (!status.CanTry)
        {
            RefreshLockout();
            return; // the screen already says why; this does not count as a try
        }
        if (string.IsNullOrEmpty(password))
        {
            ErrorMessage = "Enter your master password.";
            return;
        }
        if (RequiresKeyFile && (_unlockKeyFile.Length == 0 || !File.Exists(_unlockKeyFile)))
        {
            ErrorMessage = "This vault also needs its key file. Choose it below.";
            return;
        }

        string? keyFile = RequiresKeyFile ? _unlockKeyFile : null;
        IsBusy = true;
        try
        {
            await Task.Run(() => _vault.Unlock(password, keyFile));
            _app.Lockout.RecordSuccess();
            _app.Write(ActivityCategory.Vault, "vault.unlocked", "Vault unlocked.", ActivitySeverity.Success);
            LogUpgrade();
            EnterUnlocked();
        }
        catch (WrongMasterPasswordException)
        {
            OnWrongPassword();
        }
        catch (KeyFileRequiredException)
        {
            RequiresKeyFile = true;
            ErrorMessage = "This vault also needs its key file. Choose it below.";
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            ErrorMessage = "The key file could not be found. Choose it again.";
        }
        catch (Exception ex) when (ex is InvalidDataException && keyFile is not null && ex.Message.Contains("key file"))
        {
            ErrorMessage = ex.Message;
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

    /// <summary>Counts the wrong try, logs it (count only) and updates the screen.</summary>
    private void OnWrongPassword()
    {
        var status = _app.Lockout.RecordFailure();
        string what = RequiresKeyFile ? "master password or key file" : "master password";
        _app.Write(ActivityCategory.Vault, "vault.unlock.failed",
            $"Wrong {what} entered ({status.Failures} wrong {(status.Failures == 1 ? "try" : "tries")} in a row).",
            ActivitySeverity.Security);

        if (status.Blocked)
            _app.Write(ActivityCategory.Vault, "vault.lockout.blocked",
                $"The vault was blocked after {status.Failures} wrong tries in a row. It can now only be erased.",
                ActivitySeverity.Security);
        else if (status.Wait > TimeSpan.Zero)
            _app.Write(ActivityCategory.Vault, "vault.lockout.wait",
                $"Too many wrong tries: the next try is allowed in {Duration(status.Wait)}.", ActivitySeverity.Security);

        ErrorMessage = RequiresKeyFile ? "Wrong master password or key file." : "Incorrect master password.";
        RefreshLockout();
    }

    private void LogUpgrade()
    {
        if (_vault.UpgradeBackupPath is not null)
            _app.Write(ActivityCategory.Vault, "vault.upgraded",
                "The vault was upgraded to the new format (a random vault key in a password-protected key slot). " +
                "A copy of the old file was kept first.", ActivitySeverity.Success);
        else if (_vault.UpgradeError is Exception ex)
            _app.Write(ActivityCategory.Vault, "vault.upgrade.failed",
                $"The vault could not be upgraded to the new format ({ex.GetType().Name}). It still works in the old format.",
                ActivitySeverity.Warning);
    }

    /// <summary>Updates the wrong-tries text and the countdown. Runs every second while a wait is on.</summary>
    public void RefreshLockout()
    {
        if (State == VaultState.Setup)
        {
            _lockoutTimer.Stop();
            LockoutText = "";
            IsBlocked = IsWaiting = false;
            return;
        }

        var status = _app.Lockout.Check();
        IsBlocked = status.Blocked;
        IsWaiting = !status.Blocked && status.Wait > TimeSpan.Zero;

        if (status.Blocked)
        {
            LockoutText = $"The vault is blocked because the master password was entered wrongly {status.Failures} times in a row. " +
                          "Nobody can open it now, including you. The only way forward is to erase it and start a new vault.";
        }
        else if (IsWaiting)
        {
            DateTime at = status.NextTryUtc!.Value.ToLocalTime();
            LockoutText = $"Too many wrong tries. You can try again in {Duration(status.Wait)} (at {at:HH:mm:ss}). " +
                          $"{Plural(status.TriesBeforeBlock, "more wrong try", "more wrong tries")} will block the vault for good.";
        }
        else if (status.Failures > 0)
        {
            LockoutText = status.TriesBeforeWaits > 0
                ? $"{Plural(status.Failures, "wrong try", "wrong tries")} so far. {Plural(status.TriesBeforeWaits, "more", "more")} before you have to wait."
                : $"{Plural(status.TriesBeforeBlock, "more wrong try", "more wrong tries")} will block the vault for good.";
        }
        else
        {
            LockoutText = "";
        }

        if (IsWaiting) { if (!_lockoutTimer.IsEnabled) _lockoutTimer.Start(); }
        else _lockoutTimer.Stop();
        Raise(nameof(Summary));
    }

    private void RefreshLockedScreen()
    {
        try
        {
            RequiresKeyFile = State != VaultState.Setup && _vault.RequiresKeyFile();
        }
        catch (Exception ex) when (ex is IOException or Microsoft.Data.Sqlite.SqliteException or InvalidDataException)
        {
            RequiresKeyFile = false;
        }
        RefreshLockout();
        Raise(nameof(KeyFileStatus));
        Raise(nameof(Summary));
    }

    private static string Duration(TimeSpan t) =>
        t.TotalSeconds < 60 ? $"{Math.Ceiling(t.TotalSeconds)} seconds"
        : t.TotalMinutes < 60 ? $"{(int)t.TotalMinutes} min {t.Seconds:00} s"
        : $"{(int)t.TotalHours} h {t.Minutes:00} min";

    private static string Plural(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";

    // ----- Key file (unlocked) -----

    /// <summary>Adds a key file. The master password is asked again. Returns true on success.</summary>
    public async Task<bool> AddKeyFileAsync(string password, string keyFilePath)
    {
        OptionsMessage = OptionsError = "";
        if (!KeyFileAcknowledged)
        {
            OptionsError = "Please tick the box to confirm you understand that losing the key file means losing the vault.";
            return false;
        }
        return await ChangeKeyFileAsync(() => _vault.AddKeyFile(password, keyFilePath),
            "vault.keyfile.added", "A key file was added. From now on the vault needs the master password and the key file.",
            "Key file added. Keep it safe and make a copy: without it, the vault cannot be opened.");
    }

    public async Task<bool> RemoveKeyFileAsync(string password, string currentKeyFilePath) =>
        await ChangeKeyFileAsync(() => _vault.RemoveKeyFile(password, currentKeyFilePath),
            "vault.keyfile.removed", "The key file was removed. The vault now only needs the master password.",
            "Key file removed. The vault now only needs the master password.");

    private async Task<bool> ChangeKeyFileAsync(Action change, string action, string logText, string screenText)
    {
        OptionsMessage = OptionsError = "";
        IsBusy = true;
        try
        {
            await Task.Run(change);
            _app.Write(ActivityCategory.Vault, action, logText, ActivitySeverity.Success);
            OptionsMessage = screenText;
            KeyFileAcknowledged = false;
            RequiresKeyFile = _vault.RequiresKeyFile();
            Raise(nameof(KeyFileStatus));
            Raise(nameof(Summary));
            return true;
        }
        catch (WrongMasterPasswordException)
        {
            OptionsError = RequiresKeyFile ? "Wrong master password or key file. Nothing was changed." : "Wrong master password. Nothing was changed.";
            _app.Write(ActivityCategory.Vault, "vault.keyfile.wrongPassword",
                "A key file change was refused: wrong master password or key file.", ActivitySeverity.Security);
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or InvalidDataException)
        {
            OptionsError = "Nothing was changed: " + ex.Message;
            return false;
        }
        finally
        {
            IsBusy = false;
            Touch();
        }
    }

    // ----- Encrypted copy and erase -----

    public const string BackupFilter = "Aegis vault backup (*.aegisvault)|*.aegisvault|Older vault copies (*.db)|*.db|All files (*.*)|*.*";

    /// <summary>
    /// Asks where to save, then writes a backup: the vault exactly as it is, still encrypted, still locked by the same
    /// master password (and key file). Returns false if the person cancelled or it failed (and says so).
    /// </summary>
    public bool BackUpVault()
    {
        if (State != VaultState.Unlocked) return false;
        string? path = Dialogs.AskSavePath("Back up the vault", BackupFilter, VaultBackup.SuggestedName(DateTime.Now));
        if (path is null) return false;
        try
        {
            var info = VaultBackup.Create(_vault, path);
            _app.Write(ActivityCategory.Vault, "vault.backup.saved",
                $"Vault backed up to {_app.LogName(path)} ({info.EntryCount} saved {(info.EntryCount == 1 ? "login" : "logins")}). " +
                "It still needs the same master password" + (RequiresKeyFile ? " and key file." : "."), ActivitySeverity.Success);
            Dialogs.Info("Backup saved. It is still encrypted and opens only with your master password" +
                         (RequiresKeyFile ? " and key file" : "") +
                         ".\n\nKeep it somewhere other than this PC, such as a USB stick, so a broken drive does not take both.",
                         "Vault backed up");
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
                                       or InvalidVaultBackupException or Microsoft.Data.Sqlite.SqliteException)
        {
            _app.Write(ActivityCategory.Vault, "vault.backup.failed", $"The vault backup could not be saved ({ex.GetType().Name}).",
                ActivitySeverity.Error);
            Dialogs.Info("The backup could not be saved: " + ex.Message, "Backup not saved");
            return false;
        }
    }

    /// <summary>
    /// "Restore from a backup". Offered when there is no vault, or when the vault is unlocked. Never on the locked or
    /// blocked screen, so it cannot be used to get around the lock-out: a blocked vault must be erased first.
    /// </summary>
    public void RestoreFromBackup()
    {
        if (State == VaultState.Locked || IsBusy) return;
        string? path = Dialogs.AskOpenPath("Choose a vault backup", BackupFilter);
        if (path is null) return;

        VaultBackupInfo info;
        try
        {
            info = VaultBackup.Inspect(path);
        }
        catch (InvalidVaultBackupException ex)
        {
            Dialogs.Info(ex.Message, "Not a vault backup");
            return;
        }

        bool replaces = State == VaultState.Unlocked;
        if (Dialogs.RestoreVault(path, info, replaces, (password, keyFile) => TryRestoreAsync(path, password, keyFile)))
            StatusMessage = "";
    }

    /// <summary>Runs one restore try. Null when it worked; otherwise what to tell the person. Wrong tries count towards the lock-out.</summary>
    private async Task<string?> TryRestoreAsync(string backupPath, string password, string? keyFile)
    {
        var status = _app.Lockout.Check();
        if (!status.CanTry)
            return status.Blocked
                ? "Too many wrong master passwords. Restoring is not possible now."
                : $"Too many wrong tries. You can try again in {Duration(status.Wait)}.";

        bool replaced = State == VaultState.Unlocked;
        IsBusy = true;
        try
        {
            string? kept = await Task.Run(() => VaultBackup.Restore(backupPath, _vault.FilePath, password, keyFile));

            // The key in memory belonged to the old vault. Open the restored one with the password just proven.
            _vault.Lock();
            _app.Lockout.RecordSuccess();
            await Task.Run(() => _vault.Unlock(password, keyFile));
            RequiresKeyFile = _vault.RequiresKeyFile();

            _app.Write(ActivityCategory.Vault, "vault.restored",
                $"The vault was restored from the backup {_app.LogName(backupPath)}" +
                (kept is not null ? ". The previous vault was kept aside, still encrypted, until the vault is erased." : "."),
                ActivitySeverity.Success);

            EnterUnlocked();
            ShowOptions = false;
            OptionsMessage = "";
            return null;
        }
        catch (WrongMasterPasswordException)
        {
            var after = _app.Lockout.RecordFailure();
            _app.Write(ActivityCategory.Vault, "vault.restore.failed",
                $"Restoring a backup failed: wrong master password or key file ({after.Failures} wrong {(after.Failures == 1 ? "try" : "tries")} in a row).",
                ActivitySeverity.Security);
            if (after.Blocked)
                _app.Write(ActivityCategory.Vault, "vault.lockout.blocked",
                    $"The vault was blocked after {after.Failures} wrong tries in a row. It can now only be erased.", ActivitySeverity.Security);
            RefreshLockout();
            string what = keyFile is not null ? "That master password or key file does not open this backup." : "That is not the master password of this backup.";
            return after.Blocked ? what + " Too many wrong tries: the vault is now blocked."
                 : after.Wait > TimeSpan.Zero ? what + $" Wait {Duration(after.Wait)} before trying again."
                 : what + " Nothing was changed.";
        }
        catch (KeyFileRequiredException)
        {
            return "This backup also needs its key file.";
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return "The key file could not be found. Choose it again.";
        }
        catch (InvalidVaultBackupException ex)
        {
            return ex.Message;
        }
        catch (Exception ex)
        {
            _app.Write(ActivityCategory.Vault, "vault.restore.error", $"Restoring a backup failed ({ex.GetType().Name}).", ActivitySeverity.Error);
            return (replaced ? "Nothing was changed. " : "") + "The backup could not be restored: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>
    /// "Erase vault and start over". Works locked, unlocked, waiting or blocked, and needs no password.
    /// The confirmation (type ERASE MY VAULT) cannot be turned off.
    /// </summary>
    public async Task EraseVaultAsync()
    {
        if (State == VaultState.Setup) return;

        if (State == VaultState.Unlocked &&
            Dialogs.Ask("Before erasing, do you want to back up your vault? " +
                        "The backup would still need your current master password" + (RequiresKeyFile ? " and key file" : "") + " to open.",
                        "Back up first?"))
        {
            // They wanted a backup but cancelled, or it failed: do not go on to erase.
            if (!BackUpVault()) return;
        }

        bool? includeBackups = Dialogs.ConfirmEraseVault(_app.Purger.FindBackups().Count, RequiresKeyFile);
        if (includeBackups is null)
        {
            _app.Write(ActivityCategory.Vault, "vault.erase.cancelled", "Erasing the vault was cancelled. Nothing was deleted.");
            return;
        }

        if (State == VaultState.Unlocked) Lock(LockReason.Manual);
        _lockoutTimer.Stop();

        IsBusy = true;
        try
        {
            var result = await Task.Run(() => _app.Purger.Purge(includeBackups.Value));
            _app.Write(ActivityCategory.Vault, "vault.erased",
                "The vault was erased: every saved password, the vault key and the wrong-try count were destroyed" +
                (includeBackups.Value ? ", along with backup copies Aegis had made" : "") +
                ". Settings and the Activity Log were kept.", ActivitySeverity.Warning, ActivityTone.Neutral);

            if (!result.Completed)
                _app.Write(ActivityCategory.Vault, "vault.erase.incomplete",
                    $"{result.NotRemoved.Count} vault file(s) were in use and will be removed next time Aegis SDS starts. " +
                    "The vault key was already destroyed, so they cannot be read.", ActivitySeverity.Error);

            ErrorMessage = "";
            UnlockKeyFile = "";
            RequiresKeyFile = false;
            AcknowledgedIrrecoverable = false;
            UseKeyFile = false;
            SetupKeyFile = "";
            KeyFileAcknowledged = false;
            State = VaultState.Setup;
            RefreshLockout();
            StatusMessage = "The vault was erased. You can create a new one below. Copies or key files you saved elsewhere " +
                            "were not touched, and they still need the old master password.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = "The vault could not be fully erased: " + ex.Message + " Close other programs and try again.";
            _app.Write(ActivityCategory.Vault, "vault.erase.failed",
                $"Erasing the vault failed ({ex.GetType().Name}).", ActivitySeverity.Error);
        }
        finally
        {
            IsBusy = false;
            Raise(nameof(Summary));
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
        ShowOptions = false;
        OptionsMessage = OptionsError = "";
        State = VaultState.Locked;
        RefreshLockedScreen();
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
        ErrorMessage = "";
        LockoutText = "";
        _lockoutTimer.Stop();
        UnlockKeyFile = "";
        UseKeyFile = false;
        SetupKeyFile = "";
        KeyFileAcknowledged = false;
        StatusMessage = "";
        AcknowledgedIrrecoverable = false;
        SetupStrength.Reset();

        _all = _vault.List().ToList();
        ClearForm();
        ApplyFilter();
        State = VaultState.Unlocked;
        RefreshLockedScreen();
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
