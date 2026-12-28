using System.Text;
using TsubasaSharp.V1.RuleSets.Tool.V5;
using Xunit;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests.V5;

public sealed class V5CliTests
{
    private static (int ExitCode, string Output, string Error) Run(string[] args, SourceReleasePin? pin = null)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = Program.Run(args, output, error, pin);
        return (exitCode, output.ToString(), error.ToString());
    }

    [Fact]
    public void Help_DescribesTheControlledV5ProducerWithoutNetworkOptions()
    {
        var result = Run(["--help"]);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("build-v5 --source <dir> --output <dir>", result.Output);
        Assert.Contains("Controlled, offline producer for the one pinned upstream source snapshot", result.Output);
        Assert.Contains("LICENSE,\n  NOTICE.md, and manifest.json", result.Output.Replace("\r\n", "\n"));
        Assert.DoesNotContain("http://", result.Output);
        Assert.DoesNotContain("https://", result.Output);
        Assert.Equal(string.Empty, result.Error);
    }

    [Fact]
    public void BuildV5_RejectsUsageErrorsBeforeTouchingSourceOrOutput()
    {
        using var temporary = new TemporaryDirectory();
        var missingSource = temporary.Combine("missing-source");
        var output = temporary.Combine("output");
        var cases = new string[][]
        {
            ["build-v5"],
            ["build-v5", "--source", missingSource],
            ["build-v5", "--output", output],
            ["build-v5", "--source"],
            ["build-v5", "--source", missingSource, "--output", output, "--release", "v20261227"],
            ["build-v5", "--source", missingSource, "--output", output, "--url", "https://example.invalid/release"],
            ["build-v5", "--source", missingSource, "--source", missingSource, "--output", output],
            ["build-v5", "--source", missingSource, "--output", output, "extra"],
            ["build-v5", "--source=" + string.Empty, "--output", output],
            ["build-v5", "--source", missingSource, "--output=" + string.Empty],
            ["build-v5", "--source", "--output", output],
        };

        foreach (var args in cases)
        {
            var result = Run(args);
            Assert.Equal(2, result.ExitCode);
            Assert.Equal(string.Empty, result.Output);
            Assert.StartsWith("error: ", result.Error);
            Assert.Contains("Run 'TsubasaSharp.V1.RuleSets.Tool --help' for usage.", result.Error);
        }
        Assert.False(Directory.Exists(missingSource));
        Assert.False(Directory.Exists(output));
        Assert.Empty(Directory.GetFileSystemEntries(temporary.Root));
    }

    [Fact]
    public void BuildV5_WithInjectedSyntheticPinWritesArtifactsAndReportsCounts()
    {
        using var temporary = new TemporaryDirectory();
        var sourceDirectory = temporary.Combine("source");
        var outputDirectory = temporary.Combine("built");
        var pin = V5TestFixture.Create(sourceDirectory);
        var expected = V5CanonicalPipeline.Build(sourceDirectory, pin);

        var result = Run(["build-v5", "--source", sourceDirectory, "--output=" + outputDirectory], pin);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.Error);
        Assert.Contains("Canonical SRS v5 bundle written to " + Path.GetFullPath(outputDirectory), result.Output);
        var expectedSummary = $"Sets: {expected.Sets.Count}; rules: {expected.Sets.Sum(set => set.Source.Statistics.Rules)}; conditions: {expected.Sets.Sum(set => set.Source.Statistics.Conditions)}; entries: {expected.Sets.Sum(set => set.Source.Statistics.Entries)}; output bytes: {expected.Sets.Sum(set => set.OutputBytes.Length)}";
        Assert.Contains(expectedSummary, result.Output);
        Assert.Contains("Sets: 2; rules: 3; conditions: 5; entries: 6; output bytes: 100", result.Output);
        Assert.Contains("Manifest: manifest.json sha256=" + expected.ManifestSha256, result.Output);
        Assert.True(File.Exists(Path.Combine(outputDirectory, "set-one.srs")));
        Assert.True(File.Exists(Path.Combine(outputDirectory, "set-two.srs")));
        Assert.True(File.Exists(Path.Combine(outputDirectory, "LICENSE")));
        Assert.True(File.Exists(Path.Combine(outputDirectory, "NOTICE.md")));
        Assert.True(File.Exists(Path.Combine(outputDirectory, "manifest.json")));
        Assert.Equal(expected.ManifestBytes, File.ReadAllBytes(Path.Combine(outputDirectory, "manifest.json")));
        Assert.Equal(expected.Sets[0].OutputBytes, File.ReadAllBytes(Path.Combine(outputDirectory, "set-one.srs")));
        Assert.Equal(expected.Sets[1].OutputBytes, File.ReadAllBytes(Path.Combine(outputDirectory, "set-two.srs")));
        Assert.False(File.Exists(Path.Combine(outputDirectory, V5TestFixture.ReleaseMetadataFileName)));
    }

    [Fact]
    public void BuildV5_TamperedLicenseFailsWithNoPublishedOutput()
    {
        using var temporary = new TemporaryDirectory();
        var sourceDirectory = temporary.Combine("source");
        var outputDirectory = temporary.Combine("built");
        var pin = V5TestFixture.Create(sourceDirectory);
        File.AppendAllText(Path.Combine(sourceDirectory, "LICENSE"), "tampered");

        var result = Run(["build-v5", "--source", sourceDirectory, "--output", outputDirectory], pin);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal(string.Empty, result.Output);
        Assert.StartsWith("error: source license SHA-256 mismatch", result.Error);
        Assert.False(Directory.Exists(outputDirectory));
    }

    [Fact]
    public void BuildV5_MissingSourceDirectoryFailsWithoutPublishingOutput()
    {
        using var temporary = new TemporaryDirectory();
        var outputDirectory = temporary.Combine("built");
        var result = Run(["build-v5", "--source", temporary.Combine("does-not-exist"), "--output", outputDirectory], V5TestFixture.Create(Path.Combine(temporary.Root, "unused-source")));

        Assert.Equal(1, result.ExitCode);
        Assert.Equal(string.Empty, result.Output);
        Assert.StartsWith("error: ", result.Error);
        Assert.False(Directory.Exists(outputDirectory));
    }
}
