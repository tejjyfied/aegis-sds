using AegisSDS.App.Services;
using AegisSDS.Core.Settings;

namespace AegisSDS.App.ViewModels;

public sealed class MainViewModel : ViewModelBase
{
    private readonly AppServices _app;
    private readonly Dictionary<string, ViewModelBase> _pages;
    private string _currentKey = "vault";
    private bool _showWelcome;

    public MainViewModel() : this(AppServices.Current) { }

    public MainViewModel(AppServices app)
    {
        _app = app;
        Vault = new VaultViewModel(app);
        Files = new FilesViewModel(app);
        Scanner = new ScannerViewModel(app);
        Dashboard = new DashboardViewModel(app, Vault);
        ActivityLog = new ActivityLogViewModel(app);
        Settings = new SettingsViewModel(app);

        Scanner.FileCheck.OpenSettings = () => Navigate("settings");
        Settings.Vault = Vault;

        _pages = new Dictionary<string, ViewModelBase>
        {
            ["vault"] = Vault,
            ["files"] = Files,
            ["scanner"] = Scanner,
            ["dashboard"] = Dashboard,
            ["activity"] = ActivityLog,
            ["settings"] = Settings,
        };

        NavigateCommand = new RelayCommand(p => { if (p is string key) Navigate(key); });
        UseRecommendedCommand = new RelayCommand(_ => FinishWelcome(openSettings: false));
        LetMeChooseCommand = new RelayCommand(_ => FinishWelcome(openSettings: true));

        _showWelcome = !app.Settings.Get<bool>(SettingIds.FirstRunDone);
    }

    public VaultViewModel Vault { get; }
    public FilesViewModel Files { get; }
    public ScannerViewModel Scanner { get; }
    public DashboardViewModel Dashboard { get; }
    public ActivityLogViewModel ActivityLog { get; }
    public SettingsViewModel Settings { get; }

    public ViewModelBase Current => _pages[_currentKey];

    /// <summary>The page shown, for highlighting it in the sidebar.</summary>
    public string CurrentKey => _currentKey;

    public RelayCommand NavigateCommand { get; }

    public void Navigate(string key)
    {
        if (!_pages.ContainsKey(key)) return;
        _currentKey = key;
        if (key == "dashboard") Dashboard.RefreshModules();
        if (key == "activity") ActivityLog.Reload();
        Raise(nameof(CurrentKey));
        Raise(nameof(Current));
    }

    // ----- First run -----

    /// <summary>The welcome screen, shown once on first start.</summary>
    public bool ShowWelcome { get => _showWelcome; private set => Set(ref _showWelcome, value); }

    public RelayCommand UseRecommendedCommand { get; }
    public RelayCommand LetMeChooseCommand { get; }

    private void FinishWelcome(bool openSettings)
    {
        _app.Settings.Set(SettingIds.FirstRunDone, true);
        ShowWelcome = false;
        if (openSettings) Navigate("settings");
    }
}
