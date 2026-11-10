using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using AegisSDS.App.ViewModels;

namespace AegisSDS.App.Views;

public partial class VaultView : UserControl
{
    // PasswordBox cannot be data-bound on purpose, so this code-behind keeps the
    // masked box and the "show password" text box in step with the view model.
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
    }

    // ----- Master password screens -----

    private async void CreateButton_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        await Vm.CreateVaultAsync(SetupPassword.Password, SetupConfirm.Password);
    }

    private async void UnlockButton_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        await Vm.UnlockAsync(UnlockPassword.Password);
    }

    private void UnlockPassword_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) UnlockButton_Click(sender, e);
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
        var answer = MessageBox.Show(
            $"Delete \"{Vm.EditTitle}\" permanently?",
            "Delete entry",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (answer == MessageBoxResult.Yes) Vm.DeleteSelected();
    }
}
