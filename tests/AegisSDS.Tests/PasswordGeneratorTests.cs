using AegisSDS.Core.Vault;
using Xunit;

namespace AegisSDS.Tests;

public class PasswordGeneratorTests
{
    [Theory]
    [InlineData(12)]
    [InlineData(20)]
    [InlineData(64)]
    public void Generate_HasRequestedLength(int length)
        => Assert.Equal(length, PasswordGenerator.Generate(length).Length);

    [Fact]
    public void Generate_ContainsEveryCharacterClass()
    {
        for (int i = 0; i < 50; i++)
        {
            string p = PasswordGenerator.Generate(12);
            Assert.Contains(p, c => char.IsLower(c));
            Assert.Contains(p, c => char.IsUpper(c));
            Assert.Contains(p, c => char.IsDigit(c));
            Assert.Contains(p, c => !char.IsLetterOrDigit(c));
        }
    }

    [Fact]
    public void Generate_ProducesDifferentValues()
        => Assert.NotEqual(PasswordGenerator.Generate(), PasswordGenerator.Generate());

    [Theory]
    [InlineData(11)]
    [InlineData(129)]
    public void Generate_OutOfRangeLength_Throws(int length)
        => Assert.Throws<ArgumentOutOfRangeException>(() => PasswordGenerator.Generate(length));
}
