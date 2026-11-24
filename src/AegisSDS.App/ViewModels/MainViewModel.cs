namespace AegisSDS.App.ViewModels;

public sealed class MainViewModel : ViewModelBase
{
    private readonly Dictionary<string, ViewModelBase> _pages;
    private ViewModelBase _current;

    public MainViewModel()
    {
        Vault = new VaultViewModel();
        Files = new FilesViewModel();
        Scanner = new ScannerViewModel();
        Dashboard = new DashboardViewModel(Scanner, Vault);

        _pages = new Dictionary<string, ViewModelBase>
        {
            ["vault"] = Vault,
            ["files"] = Files,
            ["scanner"] = Scanner,
            ["dashboard"] = Dashboard,
        };

        _current = Vault;
        NavigateCommand = new RelayCommand(p =>
        {
            if (p is string key && _pages.TryGetValue(key, out var page))
                Current = page;
        });
    }

    public VaultViewModel Vault { get; }
    public FilesViewModel Files { get; }
    public ScannerViewModel Scanner { get; }
    public DashboardViewModel Dashboard { get; }

    public ViewModelBase Current
    {
        get => _current;
        private set => Set(ref _current, value);
    }

    public RelayCommand NavigateCommand { get; }
}
