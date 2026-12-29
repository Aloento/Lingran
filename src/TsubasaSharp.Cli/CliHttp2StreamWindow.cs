namespace TsubasaSharp.Cli;

/// <summary>
/// The CLI-owned opt-in for the .NET HTTP/2 per-stream receive window. The runtime reads its
/// flow-control ceiling from the process environment the first time it initializes the HTTP/2
/// flow-control implementation (a <see cref="System.Net.Http.SocketsHttpHandler"/> owns that
/// initialization). The CLI owns its process and applies the explicit 32 MiB choice at its
/// entry, before any host composition. The libraries keep their 16 MiB default and never read
/// or mutate process state.
/// </summary>
internal static class CliHttp2StreamWindow
{
    internal const int DefaultMib = 16;
    internal const int OptInMib = 32;
    internal const int BytesPerMib = 1024 * 1024;
    internal const string OptInEnvironmentValue = "33554432";

    internal const string RuntimeCeilingEnvironmentVariable =
        "DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE";

    /// <summary>Parses the exact operator spelling. Unknown values are rejected, never clamped.</summary>
    internal static bool TryParseMib(string? value, out int mib)
    {
        switch (value)
        {
            case "16":
                mib = DefaultMib;
                return true;
            case "32":
                mib = OptInMib;
                return true;
            default:
                mib = 0;
                return false;
        }
    }

    internal static int BytesFromMib(int mib) => mib switch
    {
        DefaultMib => DefaultMib * BytesPerMib,
        OptInMib => OptInMib * BytesPerMib,
        _ => throw new ArgumentOutOfRangeException(nameof(mib), mib, "The HTTP/2 stream window must be 16 or 32 MiB."),
    };
}

/// <summary>
/// Owns the process-environment override for one explicit 32 MiB CLI entry. The 16 MiB arm
/// returns a no-op scope without reading or assigning the variable, leaving any operator value
/// untouched. Disposing restores the pre-existing value (including null) so repeated in-process
/// CLI calls stay independent; a real CLI process simply exits after its one command.
/// </summary>
internal sealed class CliHttp2StreamWindowScope : IDisposable
{
    private readonly string? _originalValue;
    private readonly bool _changed;

    private CliHttp2StreamWindowScope(string? originalValue, bool changed)
    {
        _originalValue = originalValue;
        _changed = changed;
    }

    internal bool Changed => _changed;

    internal static CliHttp2StreamWindowScope Enter(int mib)
    {
        if (mib == CliHttp2StreamWindow.DefaultMib)
            return new CliHttp2StreamWindowScope(null, changed: false);
        if (mib != CliHttp2StreamWindow.OptInMib)
            throw new ArgumentOutOfRangeException(nameof(mib), mib, "The HTTP/2 stream window must be 16 or 32 MiB.");

        string? original = Environment.GetEnvironmentVariable(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable);
        if (string.Equals(original, CliHttp2StreamWindow.OptInEnvironmentValue, StringComparison.Ordinal))
            return new CliHttp2StreamWindowScope(original, changed: false);

        Environment.SetEnvironmentVariable(
            CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable,
            CliHttp2StreamWindow.OptInEnvironmentValue);
        return new CliHttp2StreamWindowScope(original, changed: true);
    }

    public void Dispose()
    {
        if (_changed)
            Environment.SetEnvironmentVariable(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, _originalValue);
    }
}
