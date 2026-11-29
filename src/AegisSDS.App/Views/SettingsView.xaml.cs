using System.Windows;
using System.Windows.Controls;
using AegisSDS.App.ViewModels;

namespace AegisSDS.App.Views;

public partial class SettingsView : UserControl
{
    public SettingsView()
    {
        InitializeComponent();
        // Never leave a typed key sitting in the box after leaving the page.
        Unloaded += (_, _) => SettingsKeyBox.Clear();
    }

    private SettingsViewModel? Vm => DataContext as SettingsViewModel;

    private void SaveKey_Click(object sender, RoutedEventArgs e) => SaveKey();

    private void SettingsKeyBox_EnterPressed(object? sender, EventArgs e) => SaveKey();

    private void SaveKey()
    {
        if (Vm is not null && Vm.SaveKey(SettingsKeyBox.Password)) SettingsKeyBox.Clear();
    }
}
