namespace TsubasaSharp.Mesh;

/// <summary>Malformed, truncated or out-of-limit mesh wire data.</summary>
public sealed class MeshFormatException : Exception
{
    public MeshFormatException(string message) : base(message) { }
    public MeshFormatException(string message, Exception innerException) : base(message, innerException) { }
}
