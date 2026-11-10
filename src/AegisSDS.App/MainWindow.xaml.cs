using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using AegisSDS.App.ViewModels;

namespace AegisSDS.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => ApplyDarkTitleBar();

        // Any user activity restarts the vault's inactivity timer.
        PreviewMouseDown += (_, _) => Vm?.Vault.Touch();
        PreviewKeyDown += (_, _) => Vm?.Vault.Touch();
        PreviewMouseWheel += (_, _) => Vm?.Vault.Touch();

        // Leave nothing unlocked, and nothing on the clipboard, when the app closes.
        Closing += (_, _) => Vm?.Vault.Lock();
    }

    private MainViewModel? Vm => DataContext as MainViewModel;

    // Windows draws the title bar, so we ask the window manager (DWM) to colour it.
    // Dark mode flag: Windows 10 1809+. Custom caption/border/text colours: Windows 11 only,
    // older versions just ignore them and keep the dark title bar.
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE_OLD = 19;
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private const int DWMWA_BORDER_COLOR = 34;
    private const int DWMWA_CAPTION_COLOR = 35;
    private const int DWMWA_TEXT_COLOR = 36;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    private void ApplyDarkTitleBar()
    {
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            int on = 1;
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref on, sizeof(int));
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_OLD, ref on, sizeof(int));

            // COLORREF is 0x00BBGGRR.
            int caption = 0x0015110F; // #0F1115, same as the window background
            int text = 0x00F0EAE8;    // #E8EAF0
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
