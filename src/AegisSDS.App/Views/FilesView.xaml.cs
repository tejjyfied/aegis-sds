using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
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
        // A different file means a different password, so never carry one over.
        if (e.PropertyName == nameof(FilesViewModel.FilePath)) ClearPasswords();
    }

    private void ClearPasswords()
    {
        FilePassword.Clear();
        FileConfirm.Clear();
    }

    // ----- Choosing a file -----

    private void ChooseButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Choose a file", CheckFileExists = true };
        if (dialog.ShowDialog() == true) Vm?.SetFile(dialog.FileName);
    }

    private void Card_DragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void Card_Drop(object sender, DragEventArgs e)
    {
        if (Vm is null || Vm.IsBusy) return;
        if (e.Data.GetData(DataFormats.FileDrop) is string[] { Length: > 0 } files)
            Vm.SetFile(files[0]);
    }

    // ----- Password and running -----

    private void FilePassword_PasswordChanged(object? sender, EventArgs e)
        => Vm?.UpdateStrength(FilePassword.Password);

    private async void FilePassword_EnterPressed(object? sender, EventArgs e) => await RunAsync();

    private async void RunButton_Click(object sender, RoutedEventArgs e) => await RunAsync();

    private async Task RunAsync()
    {
        if (Vm is null) return;

        bool ok = await Vm.RunAsync(FilePassword.Password, FileConfirm.Password, ConfirmOverwrite);
        if (ok) ClearPasswords();
    }

    private static bool ConfirmOverwrite(string path)
    {
        var answer = MessageBox.Show(
            $"\"{Path.GetFileName(path)}\" already exists. Replace it?",
            "File already exists",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        return answer == MessageBoxResult.Yes;
    }

    private void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        Vm?.ClearFile();
        ClearPasswords();
    }

    private void ShowInFolder_Click(object sender, RoutedEventArgs e)
    {
        string? path = Vm?.ResultPath;
        if (path is null || !File.Exists(path)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
    }
}
