namespace Lingran.Nodes;

/// <summary>Raised when Lingran input violates the versioned schema. Messages contain a code and a JSON path, never input values.</summary>
public sealed class LingranFormatException : FormatException
{
    /// <summary>Creates a schema exception from a fixed machine-readable code and JSON path.</summary>
    public LingranFormatException(string code, string path)
        : base($"Lingran input is invalid ({code}) at {path}.")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        Code = code;
        Path = path;
    }

    /// <summary>Machine-readable error code without input data.</summary>
    public string Code { get; }

    /// <summary>JSON path of the rejected field.</summary>
    public string Path { get; }
}
