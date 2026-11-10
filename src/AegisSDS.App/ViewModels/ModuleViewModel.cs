namespace AegisSDS.App.ViewModels;

/// <summary>Placeholder page model. Each module gets its own view model as it is built.</summary>
public sealed class ModuleViewModel : ViewModelBase
{
    public ModuleViewModel(string title, string subtitle)
    {
        Title = title;
        Subtitle = subtitle;
    }

    public string Title { get; }
    public string Subtitle { get; }
}
