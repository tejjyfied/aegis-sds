namespace AegisSDS.App.ViewModels;

public sealed class MainViewModel : ViewModelBase
{
    private readonly Dictionary<string, ViewModelBase> _pages;
    private ViewModelBase _current;

    public MainViewModel()
    {
        Vault = new VaultViewModel();

        _pages = new Dictionary<string, ViewModelBase>
        {
            ["vault"] = Vault,
            ["files"] = new ModuleViewModel("File Encryption",
                "Encrypt and decrypt files with AES-256 and HMAC-SHA256 integrity checking."),
            ["scanner"] = new ModuleViewModel("Vulnerability Scanner",
                "Read-only checks of this PC's security settings."),
            ["dashboard"] = new ModuleViewModel("Security Dashboard",
                "Your overall security score with plain-language steps to improve it."),
        };

        _current = Vault;
        NavigateCommand = new RelayCommand(p =>
        {
            if (p is string key && _pages.TryGetValue(key, out var page))
                Current = page;
        });
    }

    public VaultViewModel Vault { get; }

    public ViewModelBase Current
    {
        get => _current;
        private set => Set(ref _current, value);
    }

    public RelayCommand NavigateCommand { get; }
}
