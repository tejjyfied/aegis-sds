using AegisSDS.Core.Security;
using AegisSDS.Core.Vault;
using Xunit;

namespace AegisSDS.Tests;

public class PasswordStrengthTests
{
    [Theory]
    [InlineData("")]
    [InlineData("password")]
    [InlineData("Password123")]
    [InlineData("P@ssw0rd!")]
    [InlineData("123456789")]
    [InlineData("qwertyuiop")]
    [InlineData("1q2w3e4r")]
    [InlineData("abcdefghij")]
    [InlineData("aaaaaaaaaaaaaaaa")]
    [InlineData("abababababab")]
    [InlineData("iloveyou2024")]
    [InlineData("sayang123")]
    public void CommonAndPatternPasswords_AreNotAcceptable(string pw)
        => Assert.False(PasswordStrength.Evaluate(pw).IsAcceptable);

    [Theory]
    [InlineData("password", StrengthLevel.VeryWeak)]
    [InlineData("123456789", StrengthLevel.VeryWeak)]
    [InlineData("qwertyuiop", StrengthLevel.VeryWeak)]
    public void VeryCommonPasswords_AreVeryWeak(string pw, StrengthLevel expected)
        => Assert.Equal(expected, PasswordStrength.Evaluate(pw).Level);

    [Theory]
    [InlineData("m4$Tz9!kQp2#Vx")]
    [InlineData("t9#Rk2!vQm7Lx")]
    [InlineData("Qw8!zN3#pLr6vT")]
    public void LongRandomPasswords_AreAcceptable(string pw)
        => Assert.True(PasswordStrength.Evaluate(pw).IsAcceptable);

    [Fact]
    public void PassphraseOfUnrelatedWords_IsStrong()
    {
        var r = PasswordStrength.Evaluate("correct horse battery staple");
        Assert.True(r.IsAcceptable);
        Assert.Equal(StrengthLevel.Strong, r.Level);
    }

    [Fact]
    public void ShortRandomPassword_IsRejected_EvenWithMixedCharacters()
        => Assert.False(PasswordStrength.Evaluate("x9!Qz2$").IsAcceptable);

    [Fact]
    public void LookAlikeSwaps_DoNotHelp()
    {
        double plain = PasswordStrength.Evaluate("password").EntropyBits;
        double swapped = PasswordStrength.Evaluate("p@ssw0rd").EntropyBits;
        Assert.True(swapped < plain + 4, "swapping letters for symbols should add only a couple of bits");
    }

    [Fact]
    public void LongerRandomPassword_ScoresHigher()
        => Assert.True(
            PasswordStrength.Evaluate("m4$Tz9!kQp2#Vx7@Lw").EntropyBits >
            PasswordStrength.Evaluate("m4$Tz9!kQp2#Vx").EntropyBits);

    [Fact]
    public void WordFromUserContext_MakesPasswordWeaker()
    {
        double without = PasswordStrength.Evaluate("zorbaxq7!Kd").EntropyBits;
        double with = PasswordStrength.Evaluate("zorbaxq7!Kd", new[] { "zorbaxq" }).EntropyBits;
        Assert.True(with < without);
    }

    [Fact]
    public void WeakPassword_GetsAWarningAndAdvice()
    {
        var r = PasswordStrength.Evaluate("qwerty123");
        Assert.False(r.IsAcceptable);
        Assert.NotNull(r.Warning);
        Assert.NotEmpty(r.Suggestions);
        Assert.NotEqual("", r.Message);
    }

    [Fact]
    public void AcceptablePassword_HasNoWarning()
    {
        var r = PasswordStrength.Evaluate("m4$Tz9!kQp2#Vx");
        Assert.Null(r.Warning);
        Assert.Empty(r.Suggestions);
    }

    [Fact]
    public void Null_DoesNotThrow_AndIsNotAcceptable()
        => Assert.False(PasswordStrength.Evaluate(null).IsAcceptable);

    [Fact]
    public void VeryLongInput_IsHandled()
        => Assert.True(PasswordStrength.Evaluate(new string('x', 5000) + "Q9!").EntropyBits >= 0);

    [Fact]
    public void MeterFraction_StaysBetweenZeroAndOne()
    {
        foreach (string pw in new[] { "a", "password", "m4$Tz9!kQp2#Vx7@Lw", "correct horse battery staple" })
        {
            double f = PasswordStrength.Evaluate(pw).MeterFraction;
            Assert.InRange(f, 0.0, 1.0);
        }
    }

    [Fact]
    public void GeneratedPasswords_AreAlwaysAcceptable()
    {
        for (int i = 0; i < 200; i++)
            Assert.True(PasswordStrength.Evaluate(PasswordGenerator.Generate(16)).IsAcceptable);
    }
}
