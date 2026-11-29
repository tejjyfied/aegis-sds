using System.Windows;
using System.Windows.Threading;
using AegisSDS.App.Services;
using AegisSDS.Core;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Settings;

namespace AegisSDS.App;

public partial class App : Application
{
    private AppServices? _services;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _services = new AppServices(AppPaths.Default);
        AppServices.Current = _services;
        ThemeService.Apply(this, _services.Settings.Get<string>(SettingIds.Theme));

        DispatcherUnhandledException += OnUnhandledException;
        _services.Write(ActivityCategory.App, "app.start", $"Aegis SDS {AppServices.Version} started.");

        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        if (_services is not null)
        {
            _services.Write(ActivityCategory.App, "app.exit", "Aegis SDS closed.");
            _services.Dispose();
        }
        base.OnExit(e);
    }

    /// <summary>
    /// Last line of defence: show a plain message instead of a crash. Only the kind of error is logged,
    /// never its message, because a message could contain a file path or other private detail.
    /// </summary>
    private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        _services?.Write(ActivityCategory.App, "app.error",
            $"Something went wrong ({e.Exception.GetType().Name}). The app kept running.", ActivitySeverity.Error);
        MessageBox.Show("Something went wrong, but your data is safe. If it keeps happening, restart Aegis SDS.",
            "Aegis SDS", MessageBoxButton.OK, MessageBoxImage.Warning);
        e.Handled = true;
    }
}
