namespace TsubasaSharp.V1.Tun.Tests;

/// <summary>In-memory seam for WindowsTunDevice tests. It is never a Windows TUN or a Wintun integration test.</summary>
internal sealed class ScriptedWindowsTunBackend : TsubasaSharp.V1.Tun.Windows.IWindowsTunBackend
{
    public Func<Memory<byte>, CancellationToken, ValueTask<int>>? OnRead { get; set; }
    public Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask>? OnWrite { get; set; }
    public List<byte[]> Writes { get; } = [];
    public int ReadCalls;
    public int WriteCalls;
    public int DisposeCalls;

    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref ReadCalls);
        return OnRead is null ? new ValueTask<int>(0) : OnRead(buffer, cancellationToken);
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref WriteCalls);
        Writes.Add(packet.ToArray());
        return OnWrite is null ? ValueTask.CompletedTask : OnWrite(packet, cancellationToken);
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref DisposeCalls);
        return ValueTask.CompletedTask;
    }

    public void Dispose()
    {
        Interlocked.Increment(ref DisposeCalls);
    }
}
