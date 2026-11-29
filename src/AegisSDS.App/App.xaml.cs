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
    private Mutex? _single;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // One copy at a time: two copies writing the same vault, settings or log could damage them.
        // The name is per Windows user, so other people signed in to the same PC are not affected.
        _single = new Mutex(true, @"Local\AegisSDS-" + Environment.UserName, out bool first);
        if (!first)
        {
            MessageBox.Show("Aegis SDS is already open. Look for it on the taskbar.", "Aegis SDS",
                MessageBoxButton.OK, MessageBoxImage.Information);
            _single.Dispose();
            _single = null;
            Shutdown();
            return;
        }

        _services = new AppServices(AppPaths.Default);
        AppServices.Current = _services;
        ThemeService.Apply(this, _services.Settings.Get<string>(SettingIds.Theme));

        DispatcherUnhandledException += OnUnhandledException;
        // Errors on background work: logged the same way (kind only), so nothing private reaches the log.
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            _services?.Write(ActivityCategory.App, "app.error",
                $"A background task failed ({args.Exception.InnerException?.GetType().Name ?? "error"}).", ActivitySeverity.Error);
            args.SetObserved();
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            _services?.Write(ActivityCategory.App, "app.crash",
                $"Aegis SDS had to close because of an error ({args.ExceptionObject.GetType().Name}).", ActivitySeverity.Error);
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
        if (_single is not null)
        {
            _single.ReleaseMutex();
            _single.Dispose();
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
