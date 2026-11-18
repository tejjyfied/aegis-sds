using System.Text;

namespace AegisSDS.Core.Security;

public enum StrengthLevel
{
    VeryWeak = 0,
    Weak = 1,
    Fair = 2,
    Good = 3,
    Strong = 4
}

public sealed record PasswordStrengthResult(
    double EntropyBits,
    StrengthLevel Level,
    bool IsAcceptable,
    string Label,
    string? Warning,
    IReadOnlyList<string> Suggestions)
{
    /// <summary>0 to 1, for a strength bar.</summary>
    public double MeterFraction => Math.Clamp(EntropyBits / PasswordStrength.StrongBits, 0, 1);

    /// <summary>One short sentence for the user: what is wrong, then what to do about it.</summary>
    public string Message
    {
        get
        {
            string first = Suggestions.Count > 0 ? Suggestions[0] : "";
            if (Warning is null) return first;
            return first.Length == 0 ? Warning : Warning + " " + first;
        }
    }
}

/// <summary>
/// Pattern-aware password strength estimate, used instead of a fixed minimum length.
///
/// The estimate is the cheapest way an attacker could "build" the password, found by dynamic programming:
/// each stretch of the password is priced as the cheapest of: plain random characters, a very common password,
/// an everyday word, a word the caller supplied (e.g. the file name), a repeat, a sequence such as 1234 or abcd,
/// a keyboard run such as qwerty, or a year. Capital letters and look-alike swaps (a to @, o to 0) add only
/// a bit each, because attackers try them first.
///
/// This follows the direction of NIST SP 800-63B (favour length, block common passwords, no forced
/// composition rules) and the approach of zxcvbn (Wheeler, 2016). It is an estimate, not a guarantee.
/// </summary>
public static class PasswordStrength
{
    public const int AbsoluteMinLength = 8;
    public const double RequiredBits = 50;
    public const double StrongBits = 64;

    private const int MaxEvaluated = 128;
    private const int MaxWordLength = 24;
    private const double WordBits = 13;

    private enum Kind { Brute, Common, Word, User, Repeat, Sequence, Keyboard, Year }

    private readonly record struct Step(Kind Kind, string Text);

    // Declared before the dictionaries because building them uses Normalize.
    private static readonly Dictionary<char, char> Leet = new()
    {
        ['@'] = 'a', ['4'] = 'a', ['3'] = 'e', ['0'] = 'o', ['$'] = 's', ['5'] = 's', ['7'] = 't', ['1'] = 'l'
    };

    private static readonly string[] KeyboardRows = { "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890" };

    private static readonly Dictionary<string, int> CommonRank = BuildCommon();
    private static readonly HashSet<string> Words = BuildWords();

    public static PasswordStrengthResult Evaluate(string? password, IEnumerable<string>? userWords = null)
    {
        if (string.IsNullOrEmpty(password))
            return new PasswordStrengthResult(0, StrengthLevel.VeryWeak, false, "", null, new[] { "Enter a password." });

        string pw = password.Length > MaxEvaluated ? password[..MaxEvaluated] : password;
        double bits = Estimate(pw, userWords, out List<Step> steps);

        StrengthLevel level = bits switch
        {
            < 28 => StrengthLevel.VeryWeak,
            < 40 => StrengthLevel.Weak,
            < RequiredBits => StrengthLevel.Fair,
            < StrongBits => StrengthLevel.Good,
            _ => StrengthLevel.Strong
        };

        bool acceptable = password.Length >= AbsoluteMinLength && bits >= RequiredBits;
        if (!acceptable && level >= StrengthLevel.Good) level = StrengthLevel.Fair;

        string? warning = null;
        var suggestions = new List<string>();
        if (!acceptable)
        {
            warning = BuildWarning(steps);
            if (password.Length < AbsoluteMinLength)
                suggestions.Add($"Use at least {AbsoluteMinLength} characters.");
            suggestions.Add("Make it longer. Several unrelated words, like a short sentence, work well.");
        }

        string label = level switch
        {
            StrengthLevel.VeryWeak => "Very weak",
            StrengthLevel.Weak => "Weak",
            StrengthLevel.Fair => "Fair",
            StrengthLevel.Good => "Good",
            _ => "Strong"
        };

        return new PasswordStrengthResult(bits, level, acceptable, label, warning, suggestions);
    }

    // ---------- Estimation ----------

    private static double Estimate(string pw, IEnumerable<string>? userWords, out List<Step> steps)
    {
        int n = pw.Length;
        double brute = Math.Log2(PoolSize(pw));
        string norm = Normalize(pw);
        string lower = pw.ToLowerInvariant();
        HashSet<string> user = PrepareUserWords(userWords);

        double[] best = new double[n + 1];
        int[] prev = new int[n + 1];
        Kind[] prevKind = new Kind[n + 1];
        Array.Fill(best, double.PositiveInfinity);
        best[0] = 0;

        void Relax(int from, int to, double cost, Kind kind)
        {
            double c = best[from] + cost;
            if (c < best[to])
            {
                best[to] = c;
                prev[to] = from;
                prevKind[to] = kind;
            }
        }

        for (int i = 1; i <= n; i++)
        {
            Relax(i - 1, i, brute, Kind.Brute);

            for (int j = 0; j <= i - 3; j++)
            {
                int len = i - j;

                if (len <= MaxWordLength)
                {
                    string sub = norm.Substring(j, len);
                    if (CommonRank.TryGetValue(sub, out int rank))
                        Relax(j, i, Math.Log2(rank + 1) + 1 + Mods(pw, j, len), Kind.Common);
                    if (Words.Contains(sub))
                        Relax(j, i, WordBits + Mods(pw, j, len), Kind.Word);
                    if (user.Contains(sub))
                        Relax(j, i, 2 + Mods(pw, j, len), Kind.User);
                }

                if (IsSingleRepeat(pw, j, len))
                    Relax(j, i, brute + Math.Log2(len), Kind.Repeat);
                else if (TryBlockRepeat(pw, j, len, out int block))
                    Relax(j, i, block * brute + Math.Log2((double)len / block), Kind.Repeat);

                if (IsSequence(pw, j, len))
                    Relax(j, i, 5 + Math.Log2(len) + 1, Kind.Sequence);

                if (IsKeyboardWalk(lower, j, len))
                    Relax(j, i, 6 + Math.Log2(len) + 1, Kind.Keyboard);

                if (len == 4 && IsYear(pw, j))
                    Relax(j, i, 7, Kind.Year);
            }
        }

        steps = new List<Step>();
        for (int pos = n; pos > 0; pos = prev[pos])
        {
            int from = prev[pos];
            steps.Add(new Step(prevKind[pos], pw.Substring(from, pos - from)));
        }
        steps.Reverse();

        return best[n];
    }

    private static string? BuildWarning(List<Step> steps)
    {
        if (steps.Count == 1 && steps[0].Kind == Kind.Common)
            return "This is a very common password.";

        foreach (var s in steps)
        {
            switch (s.Kind)
            {
                case Kind.Common: return $"\"{s.Text}\" is a very common password.";
                case Kind.Keyboard: return "Keyboard patterns like \"qwerty\" are easy to guess.";
                case Kind.Sequence: return "Sequences like \"1234\" or \"abcd\" are easy to guess.";
                case Kind.Repeat: return "Repeated characters are easy to guess.";
                case Kind.User: return "It contains a word from the file name, which is easy to guess.";
                case Kind.Year: return "Years and dates are easy to guess.";
            }
        }
        return null;
    }

    // ---------- Pattern helpers ----------

    private static int PoolSize(string pw)
    {
        bool lower = false, upper = false, digit = false, symbol = false, other = false;
        foreach (char c in pw)
        {
            if (c >= 'a' && c <= 'z') lower = true;
            else if (c >= 'A' && c <= 'Z') upper = true;
            else if (c >= '0' && c <= '9') digit = true;
            else if (c <= 127) symbol = true;
            else other = true;
        }

        int pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
        return pool == 0 ? 26 : pool;
    }

    private static string Normalize(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            char lc = char.ToLowerInvariant(c);
            sb.Append(Leet.TryGetValue(lc, out char mapped) ? mapped : lc);
        }
        return sb.ToString();
    }

    /// <summary>Capitals and look-alike swaps each add about one bit.</summary>
    private static double Mods(string pw, int start, int len)
    {
        bool caps = false, leet = false;
        for (int k = start; k < start + len; k++)
        {
            if (char.IsUpper(pw[k])) caps = true;
            if (Leet.ContainsKey(pw[k])) leet = true;
        }
        return (caps ? 1 : 0) + (leet ? 1 : 0);
    }

    private static bool IsSingleRepeat(string pw, int start, int len)
    {
        for (int k = 1; k < len; k++)
            if (pw[start + k] != pw[start]) return false;
        return true;
    }

    private static bool TryBlockRepeat(string pw, int start, int len, out int block)
    {
        for (block = 2; block <= 3; block++)
        {
            if (len < 4 || len % block != 0 || len / block < 2) continue;

            bool ok = true;
            for (int k = block; k < len && ok; k++)
                ok = pw[start + k] == pw[start + (k % block)];
            if (ok) return true;
        }
        block = 0;
        return false;
    }

    private static bool IsSequence(string pw, int start, int len)
    {
        char first = char.ToLowerInvariant(pw[start]);
        bool letters = first >= 'a' && first <= 'z';
        bool digits = first >= '0' && first <= '9';
        if (!letters && !digits) return false;

        int delta = char.ToLowerInvariant(pw[start + 1]) - first;
        if (delta != 1 && delta != -1) return false;

        for (int k = 1; k < len; k++)
        {
            char prev = char.ToLowerInvariant(pw[start + k - 1]);
            char cur = char.ToLowerInvariant(pw[start + k]);
            bool curLetter = cur >= 'a' && cur <= 'z';
            bool curDigit = cur >= '0' && cur <= '9';
            if (letters ? !curLetter : !curDigit) return false;
            if (cur - prev != delta) return false;
        }
        return true;
    }

    private static bool IsKeyboardWalk(string lower, int start, int len)
    {
        string sub = lower.Substring(start, len);
        char[] arr = sub.ToCharArray();
        Array.Reverse(arr);
        string rev = new string(arr);

        foreach (string row in KeyboardRows)
            if (row.Contains(sub, StringComparison.Ordinal) || row.Contains(rev, StringComparison.Ordinal))
                return true;
        return false;
    }

    private static bool IsYear(string pw, int start)
    {
        for (int k = 0; k < 4; k++)
            if (pw[start + k] < '0' || pw[start + k] > '9') return false;

        return (pw[start] == '1' && pw[start + 1] == '9') || (pw[start] == '2' && pw[start + 1] == '0');
    }

    // ---------- Dictionaries ----------

    private static Dictionary<string, int> BuildCommon()
    {
        var map = new Dictionary<string, int>();
        string[] entries = WordLists.CommonPasswords.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < entries.Length; i++)
        {
            string key = Normalize(entries[i]);
            if (key.Length >= 3) map.TryAdd(key, i + 1);
        }
        return map;
    }

    private static HashSet<string> BuildWords()
    {
        var set = new HashSet<string>();
        foreach (string w in WordLists.Words.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            string key = Normalize(w);
            if (key.Length >= 3) set.Add(key);
        }
        return set;
    }

    private static HashSet<string> PrepareUserWords(IEnumerable<string>? userWords)
    {
        var set = new HashSet<string>();
        if (userWords is null) return set;

        foreach (string? raw in userWords)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;

            string whole = Normalize(raw.Trim());
            if (whole.Length >= 3) set.Add(whole);

            foreach (string token in raw.Split(new[] { ' ', '-', '_', '.', ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string key = Normalize(token);
                if (key.Length >= 3) set.Add(key);
            }
        }
        return set;
    }
}
