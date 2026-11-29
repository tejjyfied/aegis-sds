using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using AegisSDS.App.Services;
using AegisSDS.App.ViewModels;
using AegisSDS.Core.Settings;
using Microsoft.Win32;

namespace AegisSDS.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => ApplyTitleBarColours();

        // Any user activity restarts the vault's inactivity timer.
        PreviewMouseDown += (_, _) => Vm?.Vault.Touch();
        PreviewKeyDown += (_, _) => Vm?.Vault.Touch();
        PreviewMouseWheel += (_, _) => Vm?.Vault.Touch();

        Loaded += (_, _) =>
        {
            if (Vm is { ShowWelcome: true }) WelcomeRecommended.Focus();
            if (Vm is not null) Vm.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(MainViewModel.Current)) ContentScroller.ScrollToTop();
            };
        };

        // Lock the vault when Windows locks or sleeps (if that setting is on).
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;

        // Leave nothing unlocked, and nothing on the clipboard, when the app closes.
        Closing += (_, _) => Vm?.Vault.Lock(LockReason.AppClosing);
        Closed += (_, _) =>
        {
            // SystemEvents are static, so always unsubscribe.
            SystemEvents.SessionSwitch -= OnSessionSwitch;
            SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        };
    }

    private MainViewModel? Vm => DataContext as MainViewModel;

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.ConsoleDisconnect or SessionSwitchReason.RemoteDisconnect)
            LockForWindows();
    }

    private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend) LockForWindows();
    }

    private void LockForWindows()
    {
        // These events arrive on a background thread.
        Dispatcher.BeginInvoke(() =>
        {
            if (AppServices.Current.Settings.Get<bool>(SettingIds.LockWithWindows))
                Vm?.Vault.Lock(LockReason.WindowsLocked);
        });
    }

    // Windows draws the title bar, so we ask the window manager (DWM) to colour it to match the theme.
    // Dark mode flag: Windows 10 1809+. Custom caption/border/text colours: Windows 11 only,
    // older versions just ignore them.
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE_OLD = 19;
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private const int DWMWA_BORDER_COLOR = 34;
    private const int DWMWA_CAPTION_COLOR = 35;
    private const int DWMWA_TEXT_COLOR = 36;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    private void ApplyTitleBarColours()
    {
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            bool light = ThemeService.IsLight;
            int dark = light ? 0 : 1;
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, sizeof(int));
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_OLD, ref dark, sizeof(int));

            // COLORREF is 0x00BBGGRR. Same as the window background and text colours of each theme.
            int caption = light ? 0x00F8F5F4 : 0x0015110F; // #F4F5F8 / #0F1115
            int text = light ? 0x00231D1A : 0x00F0EAE8;    // #1A1D23 / #E8EAF0
            DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, ref caption, sizeof(int));
            DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, ref caption, sizeof(int));
            DwmSetWindowAttribute(hwnd, DWMWA_TEXT_COLOR, ref text, sizeof(int));
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // Cosmetic only. The app works with the default title bar.
        }
    }
}
