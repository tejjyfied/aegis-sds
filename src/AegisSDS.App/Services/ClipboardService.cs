using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Threading;

namespace AegisSDS.App.Services;

/// <summary>Copies text to the clipboard and clears it again after a delay, if it is still ours.</summary>
public sealed class ClipboardService
{
    public const int ClearAfterSeconds = 30;

    private readonly DispatcherTimer _timer = new();
    private string? _copied;

    public ClipboardService()
    {
        _timer.Tick += (_, _) =>
        {
            _timer.Stop();
            ClearIfStillOurs();
        };
    }

    public bool CopyWithAutoClear(string text)
    {
        try
        {
            Clipboard.SetText(text);
        }
        catch (ExternalException)
        {
            return false; // another app is holding the clipboard
        }

        _copied = text;
        _timer.Stop();
        _timer.Interval = TimeSpan.FromSeconds(ClearAfterSeconds);
        _timer.Start();
        return true;
    }

    /// <summary>Clears the clipboard only if it still holds what we copied.</summary>
    public void ClearIfStillOurs()
    {
        _timer.Stop();
        if (_copied is null) return;
        try
        {
            if (Clipboard.ContainsText() && Clipboard.GetText() == _copied)
                Clipboard.Clear();
        }
        catch (ExternalException)
        {
            // best effort
        }
        _copied = null;
    }
}
