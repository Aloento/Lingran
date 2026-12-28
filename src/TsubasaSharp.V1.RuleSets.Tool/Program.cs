using System.Globalization;
using TsubasaSharp.V1.RuleSets.Tool.Pipeline;
using TsubasaSharp.V1.RuleSets.Tool.V5;

namespace TsubasaSharp.V1.RuleSets.Tool;

internal static class Program
{
    private const string Usage = """
        Usage: TsubasaSharp.V1.RuleSets.Tool document --source <dir> --output <dir> --release <label>
               TsubasaSharp.V1.RuleSets.Tool build-v5 --source <dir> --output <dir>

        Build the self-owned RuleDocument intermediate bundle from a pinned source JSON bundle.
        The manifest is verified against every source JSON hash before any output is written.

        Options for document:
          --source <dir>     Directory containing manifest.json and <set-id>.json source files.
          --output <dir>     Directory to receive documents/ and the generated manifest.json.
          --release <label>  Release label recorded in the generated manifest (no whitespace).

        build-v5 --source <dir> --output <dir>
          Controlled, offline producer for the one pinned upstream source snapshot. It verifies
          the source manifest, all 16 source JSON hashes, the legal files, and the release
          metadata before encoding canonical SRS v5 files. It writes 16 .srs files, LICENSE,
          NOTICE.md, and manifest.json. The release pin is built in; there is no URL option.
        """;

    private static int Main(string[] args) => Run(args, Console.Out, Console.Error);

    internal static int Run(string[] args, TextWriter output, TextWriter error, SourceReleasePin? buildV5Pin = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        if (args.Length == 0)
        {
            return UsageError(error, "a command is required");
        }

        if (args[0] is "--help" or "-h" or "help")
        {
            output.WriteLine(Usage);
            return 0;
        }

        if (args[0] == "--version")
        {
            output.WriteLine(ToolInfo.Name + " " + ToolInfo.Version);
            return 0;
        }

        if (string.Equals(args[0], "build-v5", StringComparison.Ordinal))
        {
            return RunBuildV5(args, output, error, buildV5Pin ?? SourceReleasePin.Production);
        }

        if (!string.Equals(args[0], "document", StringComparison.Ordinal))
        {
            return UsageError(error, "unknown command '" + args[0] + "'");
        }

        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var index = 1; index < args.Length; index++)
        {
            var argument = args[index];
            if (!argument.StartsWith("--", StringComparison.Ordinal))
            {
                return UsageError(error, "unexpected argument '" + argument + "'");
            }

            string name;
            string value;
            var equalsIndex = argument.IndexOf('=');
            if (equalsIndex > 0)
            {
                name = argument[..equalsIndex];
                value = argument[(equalsIndex + 1)..];
            }
            else
            {
                name = argument;
                if (index + 1 >= args.Length)
                {
                    return UsageError(error, "missing value for " + name);
                }

                value = args[++index];
            }

            if (name is not ("--source" or "--output" or "--release"))
            {
                return UsageError(error, "unknown option '" + name + "'");
            }

            if (!options.TryAdd(name, value))
            {
                return UsageError(error, "duplicate option '" + name + "'");
            }
        }

        foreach (var required in new[] { "--source", "--output", "--release" })
        {
            if (!options.TryGetValue(required, out var value) || string.IsNullOrWhiteSpace(value))
            {
                return UsageError(error, "missing required option " + required);
            }
        }

        var sourceDirectory = options["--source"];
        var outputDirectory = options["--output"];
        var releaseLabel = options["--release"];
        if (!ReleaseLabelSyntax.IsValid(releaseLabel))
        {
            return UsageError(error, "invalid --release label (non-empty, at most 128 characters, no whitespace or control characters)");
        }

        try
        {
            var bundle = RuleDocumentPipeline.Build(sourceDirectory, releaseLabel);
            RuleDocumentPipeline.WriteOutput(bundle, outputDirectory);

            var rules = 0;
            long entries = 0;
            var normalized = 0;
            foreach (var set in bundle.Sets)
            {
                rules += set.Statistics.Rules;
                entries += set.Statistics.Entries;
                normalized += set.Statistics.SingleValueFieldsNormalized;
            }

            output.WriteLine(FormattableString.Invariant($"RuleDocument intermediate bundle written to {Path.GetFullPath(outputDirectory)}"));
            output.WriteLine(FormattableString.Invariant($"Sets: {bundle.Sets.Count}; rules: {rules}; entries: {entries}; single-value fields normalized: {normalized}"));
            output.WriteLine(FormattableString.Invariant($"Manifest: {RuleFormatProfile.ManifestFileName} sha256={bundle.ManifestSha256}"));
            return 0;
        }
        catch (RuleFormatException exception)
        {
            error.WriteLine("error: " + exception.Message);
            return 1;
        }
        catch (IOException exception)
        {
            error.WriteLine("error: " + exception.Message);
            return 1;
        }
        catch (UnauthorizedAccessException exception)
        {
            error.WriteLine("error: " + exception.Message);
            return 1;
        }
        catch (ArgumentException exception)
        {
            error.WriteLine("error: " + exception.Message);
            return 2;
        }
    }

    private static int RunBuildV5(string[] args, TextWriter output, TextWriter error, SourceReleasePin pin)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var index = 1; index < args.Length; index++)
        {
            var argument = args[index];
            if (!argument.StartsWith("--", StringComparison.Ordinal))
            {
                return UsageError(error, "unexpected argument '" + argument + "'");
            }

            string name;
            string value;
            var equalsIndex = argument.IndexOf('=');
            if (equalsIndex > 0)
            {
                name = argument[..equalsIndex];
                value = argument[(equalsIndex + 1)..];
            }
            else
            {
                name = argument;
                if (index + 1 >= args.Length)
                {
                    return UsageError(error, "missing value for " + name);
                }

                value = args[++index];
            }

            if (name is not ("--source" or "--output"))
            {
                return UsageError(error, "unknown option '" + name + "'");
            }

            if (!options.TryAdd(name, value))
            {
                return UsageError(error, "duplicate option '" + name + "'");
            }
        }

        foreach (var required in new[] { "--source", "--output" })
        {
            if (!options.TryGetValue(required, out var value) || string.IsNullOrWhiteSpace(value))
            {
                return UsageError(error, "missing required option " + required);
            }
        }

        try
        {
            var bundle = V5CanonicalPipeline.Build(options["--source"], pin);
            V5CanonicalPipeline.WriteOutput(bundle, options["--output"]);

            var rules = 0;
            var conditions = 0;
            long entries = 0;
            long bytes = 0;
            foreach (var set in bundle.Sets)
            {
                rules += set.Source.Statistics.Rules;
                conditions += set.Source.Statistics.Conditions;
                entries += set.Source.Statistics.Entries;
                bytes += set.OutputBytes.LongLength;
            }

            output.WriteLine(FormattableString.Invariant($"Canonical SRS v5 bundle written to {Path.GetFullPath(options["--output"])}"));
            output.WriteLine(FormattableString.Invariant($"Sets: {bundle.Sets.Count}; rules: {rules}; conditions: {conditions}; entries: {entries}; output bytes: {bytes}"));
            output.WriteLine(FormattableString.Invariant($"Manifest: {RuleFormatProfile.ManifestFileName} sha256={bundle.ManifestSha256}"));
            return 0;
        }
        catch (RuleFormatException exception)
        {
            error.WriteLine("error: " + exception.Message);
            return 1;
        }
        catch (IOException exception)
        {
            error.WriteLine("error: " + exception.Message);
            return 1;
        }
        catch (UnauthorizedAccessException exception)
        {
            error.WriteLine("error: " + exception.Message);
            return 1;
        }
        catch (ArgumentException exception)
        {
            error.WriteLine("error: " + exception.Message);
            return 2;
        }
    }

    private static int UsageError(TextWriter error, string message)
    {
        error.WriteLine("error: " + message);
        error.WriteLine("Run 'TsubasaSharp.V1.RuleSets.Tool --help' for usage.");
        return 2;
    }
}
