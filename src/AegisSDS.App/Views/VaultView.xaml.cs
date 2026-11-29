using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using AegisSDS.App.Services;
using AegisSDS.App.ViewModels;

namespace AegisSDS.App.Views;

public partial class VaultView : UserControl
{
    // The entry password has a masked box and a "show password" text box. This code-behind
    // keeps both in step with the view model.
    private bool _syncing;

    public VaultView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private VaultViewModel? Vm => DataContext as VaultViewModel;

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        Vm.PropertyChanged += OnVmPropertyChanged;
        PushPassword();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) Vm.PropertyChanged -= OnVmPropertyChanged;
        ClearMasterBoxes();
    }

    private void OnVmPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(VaultViewModel.EditPassword))
            PushPassword();
        else if (e.PropertyName == nameof(VaultViewModel.State))
            ClearMasterBoxes();
    }

    private void ClearMasterBoxes()
    {
        SetupPassword.Clear();
        SetupConfirm.Clear();
        UnlockPassword.Clear();
        OptionsPassword.Clear();
    }

    // ----- Key file -----

    private const string KeyFileFilter = "Aegis key file (*.aegiskey)|*.aegiskey|All files (*.*)|*.*";

    private void SetupCreateKeyFile_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        string? path = Dialogs.AskSavePath("Create a new key file", KeyFileFilter, "My vault key.aegiskey");
        if (path is null) return;
        string? error = Vm.CreateNewKeyFile(path);
        if (error is null) Vm.SetupKeyFile = path;
        else Dialogs.Info(error, "Key file not created");
    }

    private void SetupChooseKeyFile_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        string? path = Dialogs.AskOpenPath("Choose a file to use as your key file", KeyFileFilter);
        if (path is not null) Vm.SetupKeyFile = path;
    }

    private void UnlockChooseKeyFile_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        string? path = Dialogs.AskOpenPath("Choose your key file", KeyFileFilter);
        if (path is not null) Vm.UnlockKeyFile = path;
    }

    private async void AddNewKeyFile_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        if (!Vm.KeyFileAcknowledged)
        {
            await Vm.AddKeyFileAsync(OptionsPassword.Password, ""); // shows the "please tick the box" message
            return;
        }
        string? path = Dialogs.AskSavePath("Create a new key file", KeyFileFilter, "My vault key.aegiskey");
        if (path is null) return;
        string? error = Vm.CreateNewKeyFile(path);
        if (error is not null) { Dialogs.Info(error, "Key file not created"); return; }
        if (await Vm.AddKeyFileAsync(OptionsPassword.Password, path)) OptionsPassword.Clear();
    }

    private async void AddExistingKeyFile_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        if (!Vm.KeyFileAcknowledged)
        {
            await Vm.AddKeyFileAsync(OptionsPassword.Password, "");
            return;
        }
        string? path = Dialogs.AskOpenPath("Choose a file that will never change, to use as your key file", KeyFileFilter);
        if (path is null) return;
        if (await Vm.AddKeyFileAsync(OptionsPassword.Password, path)) OptionsPassword.Clear();
    }

    private async void RemoveKeyFile_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        string? path = Dialogs.AskOpenPath("Choose your current key file", KeyFileFilter);
        if (path is null) return;
        if (await Vm.RemoveKeyFileAsync(OptionsPassword.Password, path)) OptionsPassword.Clear();
    }

    // ----- Options, copy and erase -----

    private void ToggleOptions_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) Vm.ShowOptions = !Vm.ShowOptions;
    }

    private void SaveCopy_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        string? path = Dialogs.AskSavePath("Save an encrypted copy of the vault", "Aegis SDS vault copy (*.db)|*.db",
            $"AegisSDS-vault-copy-{DateTime.Now:yyyy-MM-dd}.db");
        if (path is null) return;
        string? error = Vm.SaveEncryptedCopy(path);
        Dialogs.Info(error ?? "Saved. The copy still needs your master password" +
            (Vm.RequiresKeyFile ? " and key file" : "") + " to open.", "Encrypted copy");
    }

    private async void EraseVault_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) await Vm.EraseVaultAsync();
    }

    // ----- Master password screens -----

    private void SetupPassword_PasswordChanged(object? sender, EventArgs e)
        => Vm?.UpdateSetupStrength(SetupPassword.Password);

    private async void CreateButton_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        await Vm.CreateVaultAsync(SetupPassword.Password, SetupConfirm.Password);
    }

    private async void UnlockButton_Click(object sender, RoutedEventArgs e) => await UnlockAsync();

    private async void UnlockPassword_EnterPressed(object? sender, EventArgs e) => await UnlockAsync();

    private async Task UnlockAsync()
    {
        if (Vm is null) return;
        await Vm.UnlockAsync(UnlockPassword.Password);
        if (Vm.IsBlocked || Vm.IsWaiting) UnlockPassword.Clear();
    }

    // ----- Entry password field -----

    private void PushPassword()
    {
        _syncing = true;
        string pw = Vm?.EditPassword ?? "";
        if (EntryPasswordBox.Password != pw) EntryPasswordBox.Password = pw;
        if (EntryPasswordText.Text != pw) EntryPasswordText.Text = pw;
        _syncing = false;
    }

    private void EntryPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (!_syncing && Vm is not null) Vm.EditPassword = EntryPasswordBox.Password;
    }

    private void EntryPasswordText_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_syncing && Vm is not null) Vm.EditPassword = EntryPasswordText.Text;
    }

    private void ShowPasswordCheck_Changed(object sender, RoutedEventArgs e)
    {
        bool show = ShowPasswordCheck.IsChecked == true;
        EntryPasswordText.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        EntryPasswordBox.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
    }

    private void DeleteButton_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        if (Dialogs.Ask($"Delete \"{Vm.EditTitle}\" permanently?", "Delete entry", MessageBoxImage.Warning))
            Vm.DeleteSelected();
    }
}
