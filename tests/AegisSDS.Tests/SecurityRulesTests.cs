using AegisSDS.Core.Settings;
using Xunit;

namespace AegisSDS.Tests;

/// <summary>
/// The project's security rules, checked against the source code itself so they cannot quietly be broken later.
/// These read the .cs files in src, so they run from a normal checkout.
/// </summary>
public class SecurityRulesTests
{
    private static readonly string SrcFolder = FindSrc();

    private static string FindSrc()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "AegisSDS.sln"))) dir = dir.Parent;
        return dir is null ? "" : Path.Combine(dir.FullName, "src");
    }

    private static IEnumerable<(string File, string Text)> Sources() =>
        Directory.EnumerateFiles(SrcFolder, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)
                     && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar))
            .Select(f => (Path.GetRelativePath(SrcFolder, f).Replace('\\', '/'), File.ReadAllText(f)));

    private static List<string> FilesUsing(string token) =>
        Sources().Where(s => s.Text.Contains(token, StringComparison.Ordinal)).Select(s => s.File).Order().ToList();

    [Fact]
    public void SourceFolderIsFound()
        => Assert.True(Directory.Exists(SrcFolder), "Could not find src next to AegisSDS.sln");

    [Theory]
    [InlineData("new HttpListener")]
    [InlineData("new TcpListener")]
    [InlineData("new UdpClient")]
    [InlineData("new Socket(")]
    [InlineData("new ClientWebSocket")]
    [InlineData("new NamedPipeServerStream")]
    public void NothingListensForConnections(string token)
        => Assert.Empty(FilesUsing(token));

    [Fact]
    public void OnlyTheVirusTotalCheckUsesTheInternet()
        => Assert.Equal(new[] { "AegisSDS.App/ViewModels/FileCheckViewModel.cs", "AegisSDS.Core/Malware/VirusTotalClient.cs" },
                        FilesUsing("HttpClient"));

    [Fact]
    public void ProgramsAreOnlyStartedFromKnownPlaces()
        => Assert.Equal(new[]
        {
            "AegisSDS.App/ViewModels/DashboardViewModel.cs",   // allowlisted Windows pages only
            "AegisSDS.App/ViewModels/SettingsViewModel.cs",    // Explorer on the data folder
            "AegisSDS.App/Views/FileCheckView.xaml.cs",        // the VirusTotal web page
            "AegisSDS.App/Views/FilesView.xaml.cs",            // Explorer on a result file
        }, FilesUsing("Process.Start"));

    [Fact]
    public void TheDashboardNeverRunsCommands()
    {
        var text = Sources().Where(s => s.File.Contains("/Scanning/") || s.File.Contains("/Dashboard/") || s.File.EndsWith("DashboardViewModel.cs"))
                            .Select(s => s.Text);
        Assert.All(text, t =>
        {
            Assert.DoesNotContain("powershell.exe", t, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("cmd.exe", t, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("SetValue(", t);          // never writes the registry
            Assert.DoesNotContain("InvokeMethod(", t);      // never calls WMI methods that change things
        });
    }

    [Fact]
    public void ThereIsNoPasswordRecoveryOrChange()
    {
        foreach (var token in new[] { "ChangeMasterPassword", "ResetPassword", "RecoveryCode", "SecurityQuestion" })
            Assert.Empty(FilesUsing(token));
    }

    [Fact]
    public void RandomNumbersForSecretsComeFromTheCryptoGenerator()
        => Assert.Empty(FilesUsing("new Random("));

    [Fact]
    public void KeyDerivationCannotBeSetBelow600000()
    {
        var def = SettingCatalog.Find(SettingIds.KdfIterations)!;
        Assert.Equal(600_000, SettingCatalog.MinimumIterations);
        // A choice setting: only the listed values are accepted, and none is below the floor.
        Assert.All(def.Options, o => Assert.True((int)o.Value >= 600_000));
        Assert.NotNull(def.Check(1_000));
        Assert.NotNull(def.Check(599_999));
        Assert.Null(def.Check(600_000));
    }
}
