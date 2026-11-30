using System.Windows;

namespace AegisSDS.App.Services;

/// <summary>
/// Plain confirmation boxes. Every question that could make things less safe, or delete something,
/// starts with "No" / "Cancel" selected so pressing Enter by habit does nothing harmful.
/// </summary>
public static class Dialogs
{
    private static Window? Owner => Application.Current?.MainWindow;

    /// <summary>Asks before a change that is less safe than recommended. Default answer: No.</summary>
    public static bool ConfirmLessSafe(string settingTitle, string warning) =>
        Ask($"{warning}\n\nAre you sure you want to change \"{settingTitle}\"?",
            "This is less safe", MessageBoxImage.Warning);

    /// <summary>Yes / No question with No selected by default.</summary>
    public static bool Ask(string message, string title, MessageBoxImage icon = MessageBoxImage.Question)
    {
        var result = Owner is null
            ? MessageBox.Show(message, title, MessageBoxButton.YesNo, icon, MessageBoxResult.No)
            : MessageBox.Show(Owner, message, title, MessageBoxButton.YesNo, icon, MessageBoxResult.No);
        return result == MessageBoxResult.Yes;
    }

    /// <summary>Shows the save dialog. Returns the chosen path, or null if cancelled.</summary>
    public static string? AskSavePath(string title, string filter, string fileName)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog { Title = title, Filter = filter, FileName = fileName };
        return (Owner is null ? dialog.ShowDialog() : dialog.ShowDialog(Owner)) == true ? dialog.FileName : null;
    }

    /// <summary>Shows the open dialog. Returns the chosen path, or null if cancelled.</summary>
    public static string? AskOpenPath(string title, string filter = "All files (*.*)|*.*")
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = title, Filter = filter, CheckFileExists = true };
        return (Owner is null ? dialog.ShowDialog() : dialog.ShowDialog(Owner)) == true ? dialog.FileName : null;
    }

    /// <summary>Shows the folder picker. Returns the folder, or null if cancelled.</summary>
    public static string? AskFolder(string title)
    {
        var dialog = new Microsoft.Win32.OpenFolderDialog { Title = title, Multiselect = false };
        return (Owner is null ? dialog.ShowDialog() : dialog.ShowDialog(Owner)) == true ? dialog.FolderName : null;
    }

    /// <summary>
    /// The "Erase vault" confirmation: the person must type ERASE MY VAULT. Cancel has the focus.
    /// Returns null if cancelled, otherwise whether to also erase Aegis-made backup copies.
    /// </summary>
    public static bool? ConfirmEraseVault(int backupCount, bool hasKeyFile)
    {
        var window = new Views.EraseVaultWindow(backupCount, hasKeyFile) { Owner = Owner };
        return window.ShowDialog() == true ? window.IncludeBackups : null;
    }

    /// <summary>The restore window. True once a backup has been restored.</summary>
    public static bool RestoreVault(string backupPath, AegisSDS.Core.Vault.VaultBackupInfo info, bool replacesVault,
        Func<string, string?, Task<string?>> restore)
    {
        var window = new Views.RestoreVaultWindow(backupPath, info, replacesVault, restore) { Owner = Owner };
        return window.ShowDialog() == true;
    }

    /// <summary>The shredding confirmation (always shown). True only if the person confirmed.</summary>
    public static bool ConfirmShred(AegisSDS.Core.Files.ShredPlan plan, int passes, string storageNote)
    {
        var window = new Views.ShredConfirmWindow(plan, passes, storageNote) { Owner = Owner };
        return window.ShowDialog() == true;
    }

    /// <summary>"What about the original?" after a verified encrypt. Closing the window means Keep.</summary>
    public static ViewModels.AfterEncryptChoice AskAfterEncrypt(int count)
    {
        var window = new Views.AfterEncryptWindow(count) { Owner = Owner };
        return window.ShowDialog() == true ? window.Choice : ViewModels.AfterEncryptChoice.Keep;
    }

    public static void Info(string message, string title)
    {
        if (Owner is null) MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Information);
        else MessageBox.Show(Owner, message, title, MessageBoxButton.OK, MessageBoxImage.Information);
    }
}
