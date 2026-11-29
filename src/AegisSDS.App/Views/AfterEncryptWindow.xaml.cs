using System.Windows;
using AegisSDS.App.ViewModels;

namespace AegisSDS.App.Views;

/// <summary>Asked after a verified encrypt when the setting is "Ask me each time". Keep is the default.</summary>
public partial class AfterEncryptWindow : Window
{
    public AfterEncryptWindow(int count)
    {
        InitializeComponent();
        HeadingText.Text = count == 1 ? "Encrypted and checked" : $"{count} files encrypted and checked";
        BodyText.Text = (count == 1
            ? "The encrypted copy works. But the readable original is still in its folder, where anyone using this PC can open it."
            : "The encrypted copies work. But the readable originals are still in their folders, where anyone using this PC can open them.")
            + " What should happen to " + (count == 1 ? "it?" : "them?");
        Loaded += (_, _) => KeepButton.Focus();
    }

    public AfterEncryptChoice Choice { get; private set; } = AfterEncryptChoice.Keep;

    private void Recycle_Click(object sender, RoutedEventArgs e)
    {
        Choice = AfterEncryptChoice.RecycleBin;
        DialogResult = true;
    }

    private void Shred_Click(object sender, RoutedEventArgs e)
    {
        Choice = AfterEncryptChoice.Shred;
        DialogResult = true;
    }
}
