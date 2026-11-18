using System.IO;
using AegisSDS.Core.Files;
using AegisSDS.Core.Security;

namespace AegisSDS.App.ViewModels;

public sealed class FilesViewModel : ViewModelBase
{
    private readonly FileEncryptionService _service = new();

    private string _filePath = "";
    private string _errorMessage = "";
    private string _resultMessage = "";
    private string? _resultPath;
    private bool _busy;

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
            if (!confirmOverwrite(destination)) return false;
            overwrite = true;
        }

        IsBusy = true;
        try
        {
            await Task.Run(() =>
            {
                if (encrypt) _service.Encrypt(source, destination, password, overwrite);
                else _service.Decrypt(source, destination, password, overwrite);
            });

            _resultPath = destination;
            ResultMessage = (encrypt ? "Encrypted. Saved as " : "Decrypted. Saved as ") + Path.GetFileName(destination);
            Raise(nameof(HasResult));
            Raise(nameof(ResultPath));
            return true;
        }
        catch (InvalidDataException ex)
        {
            ErrorMessage = ex.Message;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = "Could not read or write the file: " + ex.Message;
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
        return false;
    }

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
