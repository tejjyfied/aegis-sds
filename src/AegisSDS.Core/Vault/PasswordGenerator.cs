using System.Security.Cryptography;

namespace AegisSDS.Core.Vault;

/// <summary>Generates random passwords with a cryptographically secure RNG.</summary>
public static class PasswordGenerator
{
    // Look-alike characters (l, I, O, 0, 1) are left out so passwords are easy to read and type.
    private const string Lower = "abcdefghijkmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Digits = "23456789";
    private const string Symbols = "!@#$%^&*-_=+?";

    public const int MinLength = 12;
    public const int MaxLength = 128;

    public static string Generate(int length = 20)
    {
        if (length < MinLength || length > MaxLength)
            throw new ArgumentOutOfRangeException(nameof(length));

        string[] sets = { Lower, Upper, Digits, Symbols };
        string all = string.Concat(sets);
        char[] chars = new char[length];

        // One from every set, the rest from the full alphabet, then shuffle.
        for (int i = 0; i < sets.Length; i++)
            chars[i] = sets[i][RandomNumberGenerator.GetInt32(sets[i].Length)];
        for (int i = sets.Length; i < length; i++)
            chars[i] = all[RandomNumberGenerator.GetInt32(all.Length)];

        for (int i = length - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }
}
