using System.IO;
using AegisSDS.App.Services;
using AegisSDS.Core.Activity;
using AegisSDS.Core.Files;
using AegisSDS.Core.Security;
using AegisSDS.Core.Settings;

namespace AegisSDS.App.ViewModels;

public sealed class FilesViewModel : ViewModelBase
{
    private readonly AppServices _app;

    private string _filePath = "";
    private string _errorMessage = "";
    private string _resultMessage = "";
    private string? _resultPath;
    private bool _busy;

    public FilesViewModel(AppServices app)
    {
        _app = app;
    }

    // ----- What the user picked -----

    public string FilePath => _filePath;
    public string FileName => Path.GetFileName(_filePath);
    public bool HasFile => _filePath.Length > 0;

    /// <summary>A file ending in .aegis is decrypted, anything else is encrypted. No mode switch to get wrong.</summary>
    public bool IsDecryptMode => HasFile && _filePath.EndsWith(FileEncryptionService.Extension, StringComparison.OrdinalIgnoreCase);
    public bool IsEncryptMode => HasFile && !IsDecryptMode;

    public string ActionText => IsDecryptMode ? "Decrypt file" : "Encrypt file";

    public string PlanText => !HasFile ? "" :
        IsDecryptMode
            ? $"Will be decrypted to: {Path.GetFileName(FileEncryptionService.SuggestDecryptedPath(_filePath))}"
            : $"Will be encrypted to: {Path.GetFileName(FileEncryptionService.SuggestEncryptedPath(_filePath))}. Your original file is kept.";

    /// <summary>Live strength feedback while the encryption password is typed.</summary>
    public StrengthViewModel Strength { get; } = new();

    public void UpdateStrength(string password)
    {
        if (IsEncryptMode)
            Strength.Update(password, new[] { Path.GetFileNameWithoutExtension(_filePath) });
        else
            Strength.Reset();
    }

    // ----- Messages -----

    public bool IsBusy
    {
        get => _busy;
        private set { if (Set(ref _busy, value)) Raise(nameof(IsNotBusy)); }
    }
    public bool IsNotBusy => !_busy;

    public string ErrorMessage { get => _errorMessage; private set => Set(ref _errorMessage, value); }
    public string ResultMessage { get => _resultMessage; private set => Set(ref _resultMessage, value); }
    public bool HasResult => _resultPath is not null;
    public string? ResultPath => _resultPath;

    // ----- Actions -----

    public void SetFile(string path)
    {
        ErrorMessage = "";
        ClearResult();
        Strength.Reset();

        if (!File.Exists(path))
        {
            ErrorMessage = "Please choose a file, not a folder.";
            return;
        }

        _filePath = path;
        RaiseFileChanged();
    }

    public void ClearFile()
    {
        _filePath = "";
        ErrorMessage = "";
        ClearResult();
        Strength.Reset();
        RaiseFileChanged();
    }

    /// <summary>Runs the encrypt or decrypt that matches the chosen file. Returns true on success.</summary>
    public async Task<bool> RunAsync(string password, string confirm, Func<string, bool> confirmOverwrite)
    {
        ErrorMessage = "";
        ClearResult();

        if (!HasFile)
        {
            ErrorMessage = "Choose a file first.";
            return false;
        }

        bool encrypt = IsEncryptMode;
        string source = _filePath;
        string destination = encrypt
            ? FileEncryptionService.SuggestEncryptedPath(source)
            : FileEncryptionService.SuggestDecryptedPath(source);

        if (encrypt)
        {
            var strength = PasswordStrength.Evaluate(password, new[] { Path.GetFileNameWithoutExtension(source) });
            if (!strength.IsAcceptable)
            {
                ErrorMessage = "That password is too easy to guess. " + strength.Message;
                return false;
            }
            if (password != confirm)
            {
                ErrorMessage = "The two passwords do not match. Check them carefully, because a typo here would lock the file for good.";
                return false;
            }
        }
        else if (string.IsNullOrEmpty(password))
        {
            ErrorMessage = "Enter the password.";
            return false;
        }

        bool overwrite = false;
        if (File.Exists(destination))
        {
            if (!confirmOverwrite(destination))
            {
                _app.Write(ActivityCategory.Files, encrypt ? "file.encrypt.cancelled" : "file.decrypt.cancelled",
                    $"{(encrypt ? "Encrypting" : "Decrypting")} {_app.LogName(source)} was cancelled (the output file already existed).");
                return false;
            }
            overwrite = true;
        }

        // A new service each time, so a changed "hashing strength" setting applies to the next file.
        var service = new FileEncryptionService(_app.Settings.Get<int>(SettingIds.KdfIterations));

        IsBusy = true;
        try
        {
            await Task.Run(() =>
            {
                if (encrypt) service.Encrypt(source, destination, password, overwrite);
                else service.Decrypt(source, destination, password, overwrite);
            });

            _app.Write(ActivityCategory.Files, encrypt ? "file.encrypted" : "file.decrypted",
                encrypt ? $"Encrypted {_app.LogName(source)}. The original was kept."
                        : $"Decrypted {_app.LogName(source)}.",
                ActivitySeverity.Success);

            _resultPath = destination;
            ResultMessage = (encrypt ? "Encrypted. Saved as " : "Decrypted. Saved as ") + Path.GetFileName(destination);
            Raise(nameof(HasResult));
            Raise(nameof(ResultPath));
            return true;
        }
        catch (InvalidDataException ex)
        {
            ErrorMessage = ex.Message;
            // A wrong password and a changed file look the same on purpose, so both are treated as a security event.
            bool wrongOrTampered = ex.Message.StartsWith("Wrong password", StringComparison.Ordinal);
            _app.Write(ActivityCategory.Files, wrongOrTampered ? "file.decrypt.wrongPassword" : "file.decrypt.invalid",
                wrongOrTampered
                    ? $"Could not decrypt {_app.LogName(source)}: wrong password, or the file was changed after it was encrypted."
                    : $"Could not decrypt {_app.LogName(source)}: it is not a valid Aegis file.",
                wrongOrTampered ? ActivitySeverity.Security : ActivitySeverity.Error);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = "Could not read or write the file: " + ex.Message;
            LogFailure(encrypt, source, ex);
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            LogFailure(encrypt, source, ex);
        }
        finally
        {
            IsBusy = false;
        }
        return false;
    }

    private void LogFailure(bool encrypt, string source, Exception ex) =>
        _app.Write(ActivityCategory.Files, encrypt ? "file.encrypt.failed" : "file.decrypt.failed",
            $"{(encrypt ? "Encrypting" : "Decrypting")} {_app.LogName(source)} failed ({ex.GetType().Name}).",
            ActivitySeverity.Error);

    private void RaiseFileChanged()
    {
        Raise(nameof(FilePath));
        Raise(nameof(FileName));
        Raise(nameof(HasFile));
        Raise(nameof(IsDecryptMode));
        Raise(nameof(IsEncryptMode));
        Raise(nameof(ActionText));
        Raise(nameof(PlanText));
    }

    private void ClearResult()
    {
        ResultMessage = "";
        _resultPath = null;
        Raise(nameof(HasResult));
        Raise(nameof(ResultPath));
    }
}
