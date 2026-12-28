namespace TsubasaSharp.V1.Cli;

/// <summary>A value-free CLI diagnostic. Messages and paths are rendered as single lines.</summary>
internal sealed record CliDiagnostic(string Code, string Path, string Message);

internal static class CliOutput
{
    internal static string SingleLine(string value) =>
        value.Replace('\r', ' ').Replace('\n', ' ');

    internal static void Error(TextWriter writer, string code, string path, string message)
    {
        writer.WriteLine($"error: {SingleLine(code)} [{SingleLine(path)}]: {SingleLine(message)}");
    }

    internal static void Warning(TextWriter writer, string code, string path, string message)
    {
        writer.WriteLine($"warning: {SingleLine(code)} [{SingleLine(path)}]: {SingleLine(message)}");
    }
}
