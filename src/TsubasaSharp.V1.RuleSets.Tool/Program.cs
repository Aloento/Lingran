using System.Globalization;
using TsubasaSharp.V1.RuleSets.Tool.Pipeline;

namespace TsubasaSharp.V1.RuleSets.Tool;

internal static class Program
{
    private const string Usage = """
        Usage: TsubasaSharp.V1.RuleSets.Tool document --source <dir> --output <dir> --release <label>

        Build the self-owned RuleDocument intermediate bundle from a pinned source JSON bundle.
        The manifest is verified against every source JSON hash before any output is written.

        Options:
          --source <dir>     Directory containing manifest.json and <set-id>.json source files.
          --output <dir>     Directory to receive documents/ and the generated manifest.json.
          --release <label>  Release label recorded in the generated manifest (no whitespace).
        """;

    private static int Main(string[] args) => Run(args, Console.Out, Console.Error);

    internal static int Run(string[] args, TextWriter output, TextWriter error)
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

    private static int UsageError(TextWriter error, string message)
    {
        error.WriteLine("error: " + message);
        error.WriteLine("Run 'TsubasaSharp.V1.RuleSets.Tool --help' for usage.");
        return 2;
    }
}
