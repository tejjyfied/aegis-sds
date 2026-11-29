using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Threading;

namespace AegisSDS.App.Services;

/// <summary>
/// Copies text to the clipboard and clears it again after a delay, if it is still ours.
/// The copy is marked so Windows does not keep it in clipboard history (Windows key + V) or sync it to other devices.
/// </summary>
public sealed class ClipboardService
{
    private readonly DispatcherTimer _timer = new();
    private readonly Func<int> _clearAfterSeconds;
    private string? _copied;

    public ClipboardService(Func<int> clearAfterSeconds)
    {
        _clearAfterSeconds = clearAfterSeconds;
        _timer.Tick += (_, _) =>
        {
            _timer.Stop();
            ClearIfStillOurs();
        };
    }

    /// <summary>The current setting, in seconds.</summary>
    public int ClearAfterSeconds => Math.Max(1, _clearAfterSeconds());

    public bool CopyWithAutoClear(string text)
    {
        try
        {
            var data = new DataObject();
            data.SetText(text);
            // Documented Windows clipboard formats: a DWORD of 0 tells Windows not to keep this in history or the cloud.
            data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[] { 1, 0, 0, 0 }));
            data.SetData("CanIncludeInClipboardHistory", new MemoryStream(new byte[] { 0, 0, 0, 0 }));
            data.SetData("CanUploadToCloudClipboard", new MemoryStream(new byte[] { 0, 0, 0, 0 }));
            Clipboard.SetDataObject(data, copy: true);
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
