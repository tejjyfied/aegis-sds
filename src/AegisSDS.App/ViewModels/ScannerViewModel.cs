using AegisSDS.App.Services;

namespace AegisSDS.App.ViewModels;

/// <summary>
/// The Vulnerability Scanner page. It checks a single file for malware. The system settings checks
/// live on the Security Dashboard.
/// </summary>
public sealed class ScannerViewModel : ViewModelBase
{
    public ScannerViewModel(AppServices app) => FileCheck = new FileCheckViewModel(app);

    public FileCheckViewModel FileCheck { get; }
}
