using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace AegisSDS.App.Views;

/// <summary>A password field with a Show / Hide button. Starts hidden.</summary>
public partial class RevealPasswordBox : UserControl
{
    private bool _syncing;

    public event EventHandler? PasswordChanged;
    public event EventHandler? EnterPressed;

    public RevealPasswordBox()
    {
        InitializeComponent();
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) EnterPressed?.Invoke(this, EventArgs.Empty);
        };
    }

    public string Password
    {
        get => PwHidden.Password;
        set => PwHidden.Password = value ?? "";
    }

    /// <summary>Puts the cursor in the field (whichever of hidden or shown is visible).</summary>
    public void FocusInput()
    {
        if (Toggle.IsChecked == true) PwVisible.Focus();
        else PwHidden.Focus();
    }

    /// <summary>Empties the field and goes back to hidden.</summary>
    public void Clear()
    {
        Toggle.IsChecked = false;
        Password = "";
    }

    private void PwHidden_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (_syncing) return;
        _syncing = true;
        PwVisible.Text = PwHidden.Password;
        _syncing = false;
        PasswordChanged?.Invoke(this, EventArgs.Empty);
    }

    private void PwVisible_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncing) return;
        _syncing = true;
        PwHidden.Password = PwVisible.Text;
        _syncing = false;
        PasswordChanged?.Invoke(this, EventArgs.Empty);
    }

    private void Toggle_Changed(object sender, RoutedEventArgs e)
    {
        bool show = Toggle.IsChecked == true;
        PwVisible.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        PwHidden.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        Toggle.Content = show ? "Hide" : "Show";
    }
}
