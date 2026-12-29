using System.Text;

namespace TsubasaSharp.V1.SystemTuning.Tests;

/// <summary>In-memory Linux procfs/sysctl/state adapter. No real host path is ever touched.</summary>
internal sealed class InMemoryTcpAutotuneFileSystem : ITcpAutotuneFileSystem
{
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);
    private readonly Dictionary<string, byte[]> _files = new(StringComparer.Ordinal);
    private readonly HashSet<string> _directories = new(StringComparer.Ordinal);

    internal int Reads { get; private set; }
    internal int Writes { get; private set; }
    internal int Deletes { get; private set; }
    internal int Creates { get; private set; }
    internal int TotalMutations => Writes + Deletes + Creates;
    internal bool ReadOnly { get; set; }
    internal Func<string, TcpAutotuneIoStatus?>? WriteInPlaceBehavior { get; set; }
    internal Func<string, TcpAutotuneIoStatus?>? WriteAtomicBehavior { get; set; }
    internal Func<string, TcpAutotuneIoStatus?>? DeleteBehavior { get; set; }
    internal Action<string>? AfterWrite { get; set; }

    public TcpAutotuneFileRead Read(string path, int maximumBytes)
    {
        Reads++;
        if (!_files.TryGetValue(path, out byte[]? value))
            return new TcpAutotuneFileRead(TcpAutotuneIoStatus.Missing, null);
        if (value.Length > maximumBytes)
            return new TcpAutotuneFileRead(TcpAutotuneIoStatus.TooLarge, null);
        return new TcpAutotuneFileRead(TcpAutotuneIoStatus.Success, value.ToArray());
    }

    public TcpAutotuneIoStatus WriteAtomic(string path, ReadOnlySpan<byte> content)
    {
        Writes++;
        if (ReadOnly)
            return TcpAutotuneIoStatus.ReadOnly;
        TcpAutotuneIoStatus? failure = WriteAtomicBehavior?.Invoke(path);
        if (failure is TcpAutotuneIoStatus status)
            return status;
        _files[path] = content.ToArray();
        AfterWrite?.Invoke(path);
        return TcpAutotuneIoStatus.Success;
    }

    public TcpAutotuneIoStatus WriteInPlace(string path, ReadOnlySpan<byte> content)
    {
        Writes++;
        if (ReadOnly)
            return TcpAutotuneIoStatus.ReadOnly;
        TcpAutotuneIoStatus? failure = WriteInPlaceBehavior?.Invoke(path);
        if (failure is TcpAutotuneIoStatus status)
            return status;
        _files[path] = content.ToArray();
        AfterWrite?.Invoke(path);
        return TcpAutotuneIoStatus.Success;
    }

    public TcpAutotuneIoStatus Delete(string path)
    {
        Deletes++;
        if (ReadOnly)
            return TcpAutotuneIoStatus.ReadOnly;
        TcpAutotuneIoStatus? failure = DeleteBehavior?.Invoke(path);
        if (failure is TcpAutotuneIoStatus status)
            return status;
        return _files.Remove(path) ? TcpAutotuneIoStatus.Success : TcpAutotuneIoStatus.Missing;
    }

    public TcpAutotuneIoStatus CreateDirectory(string path)
    {
        Creates++;
        if (ReadOnly)
            return TcpAutotuneIoStatus.ReadOnly;
        _directories.Add(path);
        return TcpAutotuneIoStatus.Success;
    }

    internal void Seed(string path, string text) => _files[path] = Utf8.GetBytes(text);

    internal void SeedBytes(string path, byte[] content) => _files[path] = content.ToArray();

    internal string? Text(string path) => _files.TryGetValue(path, out byte[]? value) ? Utf8.GetString(value) : null;

    internal byte[]? Bytes(string path) => _files.TryGetValue(path, out byte[]? value) ? value.ToArray() : null;

    internal bool Exists(string path) => _files.ContainsKey(path);

    /// <summary>Simulates an unrelated writer; does not count as a library mutation.</summary>
    internal void ForeignWrite(string path, string text) => _files[path] = Utf8.GetBytes(text);

    internal bool HasDirectory(string path) => _directories.Contains(path);
}

internal sealed class FixedTimeProvider : TimeProvider
{
    private static readonly DateTimeOffset FixedTime = new(2026, 12, 29, 4, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => FixedTime;
}

internal sealed class TestEnvironment
{
    internal const string Wmem = "4096 16384 4194304";
    internal const string Rmem = "4096 131072 6291456";
    internal const string DesiredWmem = "4096 16384 33554432";
    internal const string DesiredRmem = "4096 131072 33554432";

    internal TestEnvironment()
    {
        var paths = new TcpAutotunePaths
        {
            Ipv4ProcDirectory = "/virtual/proc/net/ipv4",
            DropInFile = "/virtual/etc/sysctl.d/90-tsubasa-tcp-autotune.conf",
            StateDirectory = "/virtual/var/lib/tsubasa-sharp/tcp-autotune",
        };
        Paths = paths;
        FileSystem.Seed(paths.WmemFile, Wmem + "\n");
        FileSystem.Seed(paths.RmemFile, Rmem + "\n");
        Environment = new TcpAutotuneEnvironment
        {
            IsLinux = true,
            IsAdministrator = true,
            FileSystem = FileSystem,
            Paths = paths,
            Time = new FixedTimeProvider(),
        };
        Manager = new TcpAutotuneManager(Environment);
    }

    internal InMemoryTcpAutotuneFileSystem FileSystem { get; } = new();
    internal TcpAutotunePaths Paths { get; }
    internal TcpAutotuneEnvironment Environment { get; }
    internal TcpAutotuneManager Manager { get; }
}
