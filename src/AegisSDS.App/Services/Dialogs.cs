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

    public static void Info(string message, string title)
    {
        if (Owner is null) MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Information);
        else MessageBox.Show(Owner, message, title, MessageBoxButton.OK, MessageBoxImage.Information);
    }
}
