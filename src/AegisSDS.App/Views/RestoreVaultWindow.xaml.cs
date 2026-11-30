using System.IO;
using System.Windows;
using System.Windows.Input;
using AegisSDS.App.Services;
using AegisSDS.Core.Vault;

namespace AegisSDS.App.Views;

/// <summary>
/// Asks for the backup's master password (and key file) and runs the restore. The window stays open on a wrong
/// password so the person can try again; every wrong try still counts towards the lock-out.
/// </summary>
public partial class RestoreVaultWindow : Window
{
    private readonly Func<string, string?, Task<string?>> _restore;
    private readonly bool _needsKeyFile;
    private string? _keyFile;

    /// <param name="restore">Runs the restore. Returns null when it worked, otherwise the message to show.</param>
    public RestoreVaultWindow(string backupPath, VaultBackupInfo info, bool replacesVault, Func<string, string?, Task<string?>> restore)
    {
        InitializeComponent();
        _restore = restore;
        _needsKeyFile = info.NeedsKeyFile;

        FileText.Text = Path.GetFileName(backupPath);
        string logins = info.EntryCount == 1 ? "1 saved login" : $"{info.EntryCount} saved logins";
        InfoText.Text = $"{logins}, saved on {info.FileTimeUtc.ToLocalTime():d MMM yyyy, HH:mm}" +
                        (info.FormatVersion < VaultService.CurrentFormat ? ". An older format, it will be updated when restored." : ".");
        ReplaceBox.Visibility = replacesVault ? Visibility.Visible : Visibility.Collapsed;
        KeyFilePanel.Visibility = info.NeedsKeyFile ? Visibility.Visible : Visibility.Collapsed;
        ErrorLine.Text = "";

        Loaded += (_, _) => PasswordBox.FocusInput();
    }

    /// <summary>Enter in the password field moves to the Restore button instead of cancelling (Cancel is the default button).</summary>
    private void PasswordBox_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        RestoreButton.Focus();
    }

    private void ChooseKeyFile_Click(object sender, RoutedEventArgs e)
    {
        string? path = Dialogs.AskOpenPath("Choose the key file for this backup", "All files (*.*)|*.*");
        if (path is null) return;
        _keyFile = path;
        KeyFileText.Text = Path.GetFileName(path);
    }

    private async void RestoreButton_Click(object sender, RoutedEventArgs e)
    {
        ErrorLine.Text = "";
        if (PasswordBox.Password.Length == 0) { ErrorLine.Text = "Type the master password of the backup."; return; }
        if (_needsKeyFile && _keyFile is null) { ErrorLine.Text = "Choose the key file for this backup."; return; }

        RestoreButton.IsEnabled = false;
        CancelButton.IsEnabled = false;
        RestoreButton.Content = "Checking…";
        try
        {
            string? error = await _restore(PasswordBox.Password, _keyFile);
            if (error is null)
            {
                PasswordBox.Clear();
                DialogResult = true;
                return;
            }
            ErrorLine.Text = error;
            PasswordBox.Clear();
            PasswordBox.FocusInput();
        }
        finally
        {
            RestoreButton.Content = "Restore";
            RestoreButton.IsEnabled = true;
            CancelButton.IsEnabled = true;
        }
    }
}
