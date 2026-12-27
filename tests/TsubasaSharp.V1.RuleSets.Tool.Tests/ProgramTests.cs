using System.Security.Cryptography;
using System.Text.Json;
using Xunit;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests;

public sealed class ProgramTests
{
    [Fact]
    public void Run_HelpAndVersionWriteToStandardOutput()
    {
        var help = Invoke(["--help"]);
        Assert.Equal(0, help.ExitCode);
        Assert.Contains("Usage: TsubasaSharp.V1.RuleSets.Tool document --source <dir> --output <dir> --release <label>", help.Output);
        Assert.Contains("Build the self-owned RuleDocument intermediate bundle", help.Output);
        Assert.Equal(string.Empty, help.Error);

        var version = Invoke(["--version"]);
        Assert.Equal(0, version.ExitCode);
        Assert.Equal("TsubasaSharp.V1.RuleSets.Tool 0.1.0", version.Output.Trim());
        Assert.Equal(string.Empty, version.Error);
    }

    [Theory]
    [MemberData(nameof(UsageErrorCases))]
    public void Run_UsageErrorsReturnTwoWithoutTouchingTheFilesystem(string[] arguments, string expectedMessage)
    {
        using var temp = new TemporaryDirectory();
        var expanded = arguments.Select(argument => argument.Replace("{root}", temp.Root)).ToArray();

        var result = Invoke(expanded);

        Assert.Equal(2, result.ExitCode);
        Assert.Equal(string.Empty, result.Output);
        Assert.Contains(expectedMessage, result.Error);
        Assert.Empty(Directory.GetFileSystemEntries(temp.Root));
    }

    public static TheoryData<string[], string> UsageErrorCases() => new()
    {
        { [], "a command is required" },
        { ["unknown"], "unknown command 'unknown'" },
        { ["document"], "missing required option --source" },
        { ["document", "--source", "{root}/src"], "missing required option --output" },
        { ["document", "--source", "{root}/src", "--output", "{root}/out"], "missing required option --release" },
        { ["document", "{root}/positional"], "unexpected argument" },
        { ["document", "--source"], "missing value for --source" },
        { ["document", "--bogus", "x"], "unknown option '--bogus'" },
        { ["document", "--source", "a", "--source", "b"], "duplicate option '--source'" },
        { ["document", "--source=", "--output", "o", "--release", "r"], "missing required option --source" },
        { ["document", "--source", "s", "--output", "o", "--release", "has space"], "invalid --release label" },
    };

    [Fact]
    public void Run_DocumentBuildsAndWritesTheBundleWithBothOptionForms()
    {
        using var temp = new TemporaryDirectory();
        var source = temp.Combine("source");
        var output = temp.Combine("output");
        TestBundleFixture.CreateSource(source);

        var result = Invoke(["document", "--source", source, "--output=" + output, "--release", "release-cli"]);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.Error);
        Assert.Contains("RuleDocument intermediate bundle written to", result.Output);
        Assert.Contains("Sets: 2; rules: 3; entries: 6; single-value fields normalized: 2", result.Output);
        var manifestBytes = File.ReadAllBytes(Path.Combine(output, "manifest.json"));
        var manifestSha = Convert.ToHexStringLower(SHA256.HashData(manifestBytes));
        Assert.Contains("Manifest: manifest.json sha256=" + manifestSha, result.Output);
        using var manifest = JsonDocument.Parse(manifestBytes);
        var root = manifest.RootElement;
        Assert.Equal("release-cli", root.GetProperty("source").GetProperty("releaseLabel").GetString());
        Assert.Equal(2, root.GetProperty("sets").GetArrayLength());
        foreach (var set in root.GetProperty("sets").EnumerateArray())
        {
            var document = set.GetProperty("document");
            var documentPath = Path.Combine(output, document.GetProperty("path").GetString()!.Replace('/', Path.DirectorySeparatorChar));
            Assert.True(File.Exists(documentPath), documentPath);
            var documentBytes = File.ReadAllBytes(documentPath);
            Assert.Equal(document.GetProperty("sha256").GetString(), Convert.ToHexStringLower(SHA256.HashData(documentBytes)));
            Assert.Equal(document.GetProperty("bytes").GetInt64(), documentBytes.Length);
        }
    }

    [Fact]
    public void Run_IOFailureReturnsOneWithDiagnosticOnStandardError()
    {
        using var temp = new TemporaryDirectory();
        var source = temp.Combine("source");
        var outputFile = temp.Combine("output-is-a-file");
        TestBundleFixture.CreateSource(source);
        File.WriteAllText(outputFile, "existing");

        var result = Invoke(["document", "--source", source, "--output", outputFile, "--release", "release-cli"]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal(string.Empty, result.Output);
        Assert.StartsWith("error: ", result.Error);
        Assert.Equal("existing", File.ReadAllText(outputFile));
    }

    [Fact]
    public void Run_FormatFailuresReturnOneAndDoNotCreateOutput()
    {
        using var temp = new TemporaryDirectory();
        var source = temp.Combine("source");
        var output = temp.Combine("output");
        TestBundleFixture.CreateSource(source);
        File.AppendAllText(Path.Combine(source, "set-one.json"), "\n");

        var result = Invoke(["document", "--source", source, "--output", output, "--release", "release-cli"]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal(string.Empty, result.Output);
        Assert.Contains("error: ", result.Error);
        Assert.Contains("SHA-256 mismatch for set-one", result.Error);
        Assert.False(Directory.Exists(output));
    }

    private static (int ExitCode, string Output, string Error) Invoke(string[] arguments)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = Program.Run(arguments, output, error);
        return (exitCode, output.ToString(), error.ToString());
    }
}
