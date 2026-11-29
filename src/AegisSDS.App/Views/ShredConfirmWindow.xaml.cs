using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using AegisSDS.App.ViewModels;
using AegisSDS.Core.Files;

namespace AegisSDS.App.Views;

/// <summary>
/// The shredding confirmation. It is always shown and cannot be turned off in any setting.
/// One file: tick a box. Several files or any folder: type SHRED. Cancel has the focus.
/// </summary>
public partial class ShredConfirmWindow : Window
{
    public const string ConfirmWord = "SHRED";
    private readonly bool _typed;

    public ShredConfirmWindow(ShredPlan plan, int passes, string storageNote)
    {
        InitializeComponent();
        _typed = plan.NeedsTypedConfirmation;

        string files = plan.Files.Count == 1 ? "1 file" : $"{plan.Files.Count} files";
        string folders = plan.Folders.Count switch { 0 => "", 1 => " and 1 folder", int n => $" and {n} folders" };
        CountText.Text = $"{files}{folders}, {SizeFormat.Bytes(plan.TotalBytes)} in total.";

        var names = new StringBuilder();
        foreach (string name in plan.FirstNames(10)) names.AppendLine("•  " + name);
        if (plan.Files.Count > 10) names.AppendLine($"…and {plan.Files.Count - 10} more");
        foreach (string folder in plan.Folders.Take(3)) names.AppendLine("•  Folder: " + Path.GetFileName(folder));
        NamesText.Text = names.ToString().TrimEnd();

        var refused = new StringBuilder();
        if (plan.Refused.Count > 0)
            refused.Append("Will not be touched: " + string.Join("; ", plan.Refused.Take(3).Select(r => $"\"{Path.GetFileName(r.Path)}\" ({r.Reason})")) + ". ");
        if (plan.SkippedLinks.Count > 0)
            refused.Append($"{plan.SkippedLinks.Count} link(s) inside will be left alone (Aegis never follows links).");
        RefusedText.Text = refused.ToString();
        RefusedText.Visibility = refused.Length > 0 ? Visibility.Visible : Visibility.Collapsed;

        WarningText.Text = (plan.Files.Count == 1 ? "This permanently destroys the file." : "This permanently destroys these files.")
                           + " It does not go to the Recycle Bin and cannot be undone.";
        StorageText.Text = storageNote + " Shredding is a clean-up, not a guarantee.";
        PassesText.Text = passes == 1 ? "Each file is overwritten once with random data, then deleted."
                                      : $"Each file is overwritten {passes} times with random data, then deleted.";

        UnderstandCheck.Visibility = _typed ? Visibility.Collapsed : Visibility.Visible;
        TypePanel.Visibility = _typed ? Visibility.Visible : Visibility.Collapsed;
        Loaded += (_, _) => CancelButton.Focus();
    }

    private bool Confirmed => _typed ? ConfirmBox.Text == ConfirmWord : UnderstandCheck.IsChecked == true;

    private void Confirm_Changed(object sender, RoutedEventArgs e) => ShredButton.IsEnabled = Confirmed;

    private void ConfirmBox_TextChanged(object sender, TextChangedEventArgs e) => ShredButton.IsEnabled = Confirmed;

    private void ShredButton_Click(object sender, RoutedEventArgs e)
    {
        if (Confirmed) DialogResult = true;
    }
}
