using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using AegisSDS.App.ViewModels;
using Microsoft.Win32;

namespace AegisSDS.App.Views;

public partial class FileCheckView : UserControl
{
    private const string Site = "https://www.virustotal.com/";

    public FileCheckView()
    {
        InitializeComponent();
        Unloaded += (_, _) => KeyBox.Clear();
    }

    private FileCheckViewModel? Vm => DataContext as FileCheckViewModel;

    // ----- The key -----

    private void SaveKey_Click(object sender, RoutedEventArgs e) => SaveKey();

    private void KeyBox_EnterPressed(object? sender, EventArgs e) => SaveKey();

    private void SaveKey()
    {
        if (Vm is null) return;
        Vm.SaveKey(KeyBox.Password);
        if (Vm.KeyConfigured) KeyBox.Clear();
    }

    private void RemoveKey_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        var answer = MessageBox.Show(
            "Remove your VirusTotal key from this PC? You can add it again later.",
            "Remove key",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (answer == MessageBoxResult.Yes) Vm.RemoveKey();
    }

    // ----- Choosing a file -----

    private void ChooseButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Choose a file to check", CheckFileExists = true };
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

    private async void CheckButton_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) await Vm.CheckAsync();
    }

    private void ClearButton_Click(object sender, RoutedEventArgs e) => Vm?.ClearFile();

    private void ToggleVendors_Click(object sender, RoutedEventArgs e) => Vm?.ToggleVendors();

    // ----- Links -----

    private void OpenSite_Click(object sender, RoutedEventArgs e) => Open(Site);

    private void OpenReport_Click(object sender, RoutedEventArgs e)
    {
        string? url = Vm?.ReportUrl;
        if (url is not null && url.StartsWith(Site, StringComparison.Ordinal)) Open(url);
    }

    private static void Open(string url)
        => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
}
