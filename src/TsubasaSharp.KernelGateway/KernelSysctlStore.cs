using System.Text;

namespace TsubasaSharp.KernelGateway;

public interface IKernelSysctlStore
{
    string? Read(string name);
    void Write(string name, string value);
}

/// <summary>Reads and writes /proc/sys entries; only safe sysctl path characters are accepted.</summary>
public sealed class ProcSysctlStore : IKernelSysctlStore
{
    private readonly string _root;

    public ProcSysctlStore(string root = "/proc/sys")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        _root = root;
    }

    private string PathFor(string name)
    {
        if (string.IsNullOrEmpty(name) || name[0] == '.' || name[^1] == '.') throw new ArgumentException("Invalid sysctl name.", nameof(name));
        foreach (char c in name)
            if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '.' && c != '-') throw new ArgumentException("Invalid sysctl name.", nameof(name));
        return Path.Combine(_root, name.Replace('.', Path.DirectorySeparatorChar));
    }

    public string? Read(string name)
    {
        string path = PathFor(name);
        try { return File.ReadAllText(path).Trim(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    public void Write(string name, string value)
    {
        string path = PathFor(name);
        try { File.WriteAllText(path, value, Encoding.ASCII); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new KernelGatewayException($"Failed to write sysctl {name}: {ex.Message}", ex);
        }
    }
}
