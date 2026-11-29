using System.Windows;
using Microsoft.Win32;

namespace AegisSDS.App.Services;

/// <summary>
/// Loads the colour theme at start-up. The styles use the colours when they are first built,
/// so a theme change takes effect the next time the app opens.
/// </summary>
public static class ThemeService
{
    /// <summary>True once the light colours are in use.</summary>
    public static bool IsLight { get; private set; }

    /// <summary>Adds the colours and the shared styles to the app's resources. Call before any window is created.</summary>
    public static void Apply(Application app, string theme)
    {
        IsLight = theme switch
        {
            "Light" => true,
            "System" => WindowsUsesLightTheme(),
            _ => false,
        };

        var merged = app.Resources.MergedDictionaries;
        merged.Clear();
        // Colours first: the styles in Controls.xaml look them up.
        merged.Add(new ResourceDictionary { Source = Pack(IsLight ? "Themes/ColorsLight.xaml" : "Themes/Colors.xaml") });
        merged.Add(new ResourceDictionary { Source = Pack("Themes/Controls.xaml") });
    }

    private static Uri Pack(string path) => new($"pack://application:,,,/AegisSDS;component/{path}", UriKind.Absolute);

    private static bool WindowsUsesLightTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is int value && value != 0;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
