namespace TsubasaSharp.V1.Nodes;

/// <summary>Raised when TS1 input violates the versioned schema. Messages contain a code and a JSON path, never input values.</summary>
public sealed class Ts1FormatException : FormatException
{
    /// <summary>Creates a schema exception from a fixed machine-readable code and JSON path.</summary>
    public Ts1FormatException(string code, string path)
        : base($"TS1 input is invalid ({code}) at {path}.")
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
