using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using AegisSDS.App.Services;
using AegisSDS.App.ViewModels;
using Microsoft.Win32;

namespace AegisSDS.App.Views;

public partial class FilesView : UserControl
{
    public FilesView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private FilesViewModel? Vm => DataContext as FilesViewModel;

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) Vm.PropertyChanged += OnVmPropertyChanged;
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) Vm.PropertyChanged -= OnVmPropertyChanged;
        ClearPasswords();
    }

    private void OnVmPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        // A different set of files (or switching between encrypt and decrypt) means a different password.
        if (e.PropertyName is nameof(FilesViewModel.Kind) or nameof(FilesViewModel.HasFiles)) ClearPasswords();
    }

    private void ClearPasswords()
    {
        FilePassword.Clear();
        FileConfirm.Clear();
    }

    // ----- Encrypt / decrypt -----

    private void AddFolder_Click(object sender, RoutedEventArgs e)
    {
        string? folder = Dialogs.AskFolder("Choose a folder to encrypt or decrypt (its subfolders are included)");
        if (folder is not null) Vm?.AddFiles(new[] { folder });
    }

    private void AddFiles_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Choose files to encrypt or decrypt", CheckFileExists = true, Multiselect = true };
        if (dialog.ShowDialog(Window.GetWindow(this)) == true) Vm?.AddFiles(dialog.FileNames);
    }

    private void Card_DragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void Files_Drop(object sender, DragEventArgs e)
    {
        if (Vm is null || Vm.IsBusy) return;
        if (e.Data.GetData(DataFormats.FileDrop) is string[] { Length: > 0 } paths) Vm.AddFiles(paths);
        e.Handled = true;
    }

    private void FilePassword_PasswordChanged(object? sender, EventArgs e)
        => Vm?.UpdateStrength(FilePassword.Password);

    private async void FilePassword_EnterPressed(object? sender, EventArgs e) => await RunAsync();

    private async void RunButton_Click(object sender, RoutedEventArgs e) => await RunAsync();

    private async Task RunAsync()
    {
        if (Vm is null || !Vm.CanRun) return;
        await Vm.RunAsync(FilePassword.Password, FileConfirm.Password);
        ClearPasswords(); // never leave a password in the boxes after a run
    }

    private void ShowInFolder_Click(object sender, RoutedEventArgs e)
    {
        string? path = Vm?.ResultPath;
        if (path is null || !File.Exists(path)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
    }

    // ----- Shred -----

    private void ShredChooseFiles_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Choose files to shred", CheckFileExists = true, Multiselect = true };
        if (dialog.ShowDialog(Window.GetWindow(this)) == true) Vm?.Shred.AddPaths(dialog.FileNames);
    }

    private void ShredChooseFolder_Click(object sender, RoutedEventArgs e)
    {
        string? folder = Dialogs.AskFolder("Choose a folder to shred (everything inside it)");
        if (folder is not null) Vm?.Shred.AddPaths(new[] { folder });
    }

    private void Shred_Drop(object sender, DragEventArgs e)
    {
        if (Vm is null || Vm.Shred.IsBusy) return;
        if (e.Data.GetData(DataFormats.FileDrop) is string[] { Length: > 0 } paths) Vm.Shred.AddPaths(paths);
        e.Handled = true;
    }
}
