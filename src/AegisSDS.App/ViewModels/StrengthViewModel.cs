using AegisSDS.Core.Security;

namespace AegisSDS.App.ViewModels;

/// <summary>Live strength feedback for one password field.</summary>
public sealed class StrengthViewModel : ViewModelBase
{
    private PasswordStrengthResult? _result;

    public void Update(string password, IEnumerable<string>? userWords = null)
    {
        _result = string.IsNullOrEmpty(password) ? null : PasswordStrength.Evaluate(password, userWords);
        Raise(nameof(HasResult));
        Raise(nameof(IsAcceptable));
        Raise(nameof(Fraction));
        Raise(nameof(Label));
        Raise(nameof(Message));
        Raise(nameof(Color));
    }

    public void Reset() => Update("");

    public bool HasResult => _result is not null;
    public bool IsAcceptable => _result?.IsAcceptable ?? false;
    public double Fraction => _result?.MeterFraction ?? 0;
    public string Label => _result?.Label ?? "";
    public string Message => _result?.Message ?? "";

    public string Color => _result is null ? "#2A2F3A" : _result.Level switch
    {
        StrengthLevel.VeryWeak => "#F2616B",
        StrengthLevel.Weak => "#F2616B",
        StrengthLevel.Fair => "#F2B84B",
        StrengthLevel.Good => "#7BD88F",
        _ => "#22C58B"
    };
}
