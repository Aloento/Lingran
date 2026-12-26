using System.Net;
using System.Net.Sockets;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class BlockingDatagramPumpTests
{
    [Fact]
    public async Task Pump_ReceivesDatagramsAndTicksOnDedicatedThreads_ThenStops()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        socket.ReceiveTimeout = 100;
        var local = (IPEndPoint)socket.LocalEndPoint!;
        var received = new System.Collections.Concurrent.ConcurrentQueue<byte[]>();
        int ticks = 0;
        var firstDatagram = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pump = new BlockingDatagramPump("test",
            (Span<byte> buffer, out EndPoint remote) =>
            {
                EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
                int n = socket.ReceiveFrom(buffer, SocketFlags.None, ref sender);
                remote = sender;
                return n;
            },
            (ReadOnlySpan<byte> datagram, EndPoint remote) =>
            {
                received.Enqueue(datagram.ToArray());
                firstDatagram.TrySetResult();
            },
            5,
            () => Interlocked.Increment(ref ticks),
            _ => { });
        pump.Start();
        using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        sender.SendTo(new byte[] { 1, 2, 3, 4 }, local);
        sender.SendTo(new byte[] { 5, 6 }, local);
        await firstDatagram.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (received.Count < 2 && DateTime.UtcNow < deadline) await Task.Delay(10);
        Assert.Equal(2, received.Count);
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, received.TryDequeue(out byte[]? first) ? first : null);
        Assert.Equal(new byte[] { 5, 6 }, received.TryDequeue(out byte[]? second) ? second : null);
        var tickDeadline = DateTime.UtcNow.AddSeconds(5);
        while (Volatile.Read(ref ticks) < 1 && DateTime.UtcNow < tickDeadline) await Task.Delay(5);
        Assert.True(Volatile.Read(ref ticks) >= 1);
        pump.Stop();
        await pump.Completed.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Pump_ReportsCallbackFaultOnceAndStopsBothLoops()
    {
        int faults = 0;
        var reported = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pump = new BlockingDatagramPump("fault",
            (Span<byte> buffer, out EndPoint remote) => { remote = new IPEndPoint(IPAddress.Loopback, 1); return 0; },
            (ReadOnlySpan<byte> datagram, EndPoint remote) => { },
            5,
            () => throw new InvalidOperationException("tick failed"),
            _ => { Interlocked.Increment(ref faults); reported.TrySetResult(); });
        pump.Start();
        await reported.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await pump.Completed.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, faults);
        Assert.IsType<InvalidOperationException>(pump.Fault);
    }
}