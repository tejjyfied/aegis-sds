using System.Windows;
using System.Windows.Controls;

namespace AegisSDS.App.Views;

/// <summary>
/// The confirmation for "Erase vault and start over". It cannot be skipped or turned off in any setting.
/// The red button only works once ERASE MY VAULT is typed exactly. Cancel has the focus.
/// </summary>
public partial class EraseVaultWindow : Window
{
    public const string ConfirmPhrase = "ERASE MY VAULT";

    public EraseVaultWindow(int backupCount, bool hasKeyFile)
    {
        InitializeComponent();

        KeyFileLine.Visibility = hasKeyFile ? Visibility.Visible : Visibility.Collapsed;
        if (backupCount > 0)
        {
            BackupsText.Text = backupCount == 1
                ? "Also erase the backup copy Aegis SDS made when it upgraded your vault (recommended)"
                : $"Also erase the {backupCount} backup copies Aegis SDS made when it upgraded your vault (recommended)";
        }
        else
        {
            BackupsCheck.Visibility = Visibility.Collapsed;
        }

        Loaded += (_, _) => CancelButton.Focus();
    }

    /// <summary>Whether to also erase the backup copies Aegis SDS made.</summary>
    public bool IncludeBackups => BackupsCheck.IsChecked == true;

    private void ConfirmBox_TextChanged(object sender, TextChangedEventArgs e)
        => EraseButton.IsEnabled = ConfirmBox.Text == ConfirmPhrase;

    private void EraseButton_Click(object sender, RoutedEventArgs e)
    {
        if (ConfirmBox.Text != ConfirmPhrase) return;
        DialogResult = true;
    }
}
