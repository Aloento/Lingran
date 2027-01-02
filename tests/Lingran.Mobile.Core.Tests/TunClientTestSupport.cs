using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Entry;
using Lingran.L3;
using Lingran.Mobile.Core.Tun;

namespace Lingran.Mobile.Core.Tests;

internal static class TunTestPackets
{
    public static byte[] BuildUdpPayload(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, ReadOnlySpan<byte> payload)
    {
        byte[] udp = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), (ushort)sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), (ushort)destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), (ushort)udp.Length);
        payload.CopyTo(udp.AsSpan(8));
        ushort checksum = TransportChecksum(source, destination, 17, udp);
        if (checksum == 0) checksum = 0xFFFF;
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6, 2), checksum);
        return udp;
    }

    public static byte[] BuildIpv4Udp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, ReadOnlySpan<byte> payload) =>
        BuildIpv4(17, source, destination, BuildUdpPayload(source, sourcePort, destination, destinationPort, payload));

    public static byte[] BuildIpv6Udp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort, ReadOnlySpan<byte> payload) =>
        BuildIpv6(17, source, destination, BuildUdpPayload(source, sourcePort, destination, destinationPort, payload));

    public static byte[] BuildIpv4Tcp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort)
    {
        byte[] tcp = new byte[20];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0, 2), (ushort)sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2, 2), (ushort)destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4, 4), 1);
        tcp[12] = 0x50;
        tcp[13] = 0x02;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14, 2), 0xFFFF);
        ushort checksum = TransportChecksum(source, destination, 6, tcp);
        if (checksum == 0) checksum = 0xFFFF;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(16, 2), checksum);
        return BuildIpv4(6, source, destination, tcp);
    }

    public static byte[] BuildIpv4(byte protocol, IPAddress source, IPAddress destination, ReadOnlySpan<byte> payload)
    {
        byte[] packet = new byte[20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 0x4000);
        packet[8] = 64;
        packet[9] = protocol;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        payload.CopyTo(packet.AsSpan(20));
        packet[10] = 0; packet[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), Checksum(packet.AsSpan(0, 20)));
        return packet;
    }

    public static byte[] BuildIpv6(byte nextHeader, IPAddress source, IPAddress destination, ReadOnlySpan<byte> payload)
    {
        byte[] packet = new byte[40 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)payload.Length);
        packet[6] = nextHeader;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        payload.CopyTo(packet.AsSpan(40));
        return packet;
    }

    public static void AssertUdpReply(ReadOnlySpan<byte> packet, bool ipv6, IPAddress source, int sourcePort, IPAddress destination, int destinationPort, ReadOnlySpan<byte> payload)
    {
        int headerLength = ipv6 ? 40 : 20;
        int expectedLength = headerLength + 8 + payload.Length;
        if (packet.Length != expectedLength) throw new Xunit.Sdk.XunitException($"Expected {expectedLength} bytes, got {packet.Length}.");
        if (ipv6)
        {
            if ((packet[0] >> 4) != 6 || packet[6] != 17) throw new Xunit.Sdk.XunitException("IPv6 UDP header mismatch.");
            if (BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2)) != payload.Length + 8) throw new Xunit.Sdk.XunitException("IPv6 payload length mismatch.");
            if (!source.GetAddressBytes().AsSpan().SequenceEqual(packet.Slice(8, 16)) || !destination.GetAddressBytes().AsSpan().SequenceEqual(packet.Slice(24, 16))) throw new Xunit.Sdk.XunitException("IPv6 endpoints mismatch.");
        }
        else
        {
            if ((packet[0] >> 4) != 4 || packet[9] != 17) throw new Xunit.Sdk.XunitException("IPv4 UDP header mismatch.");
            if (Checksum(packet.Slice(0, 20)) != 0) throw new Xunit.Sdk.XunitException("IPv4 header checksum mismatch.");
            if (!source.GetAddressBytes().AsSpan().SequenceEqual(packet.Slice(12, 4)) || !destination.GetAddressBytes().AsSpan().SequenceEqual(packet.Slice(16, 4))) throw new Xunit.Sdk.XunitException("IPv4 endpoints mismatch.");
        }
        ReadOnlySpan<byte> udp = packet.Slice(headerLength);
        if (BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(0, 2)) != sourcePort || BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(2, 2)) != destinationPort)
            throw new Xunit.Sdk.XunitException("UDP ports mismatch.");
        if (BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(4, 2)) != udp.Length) throw new Xunit.Sdk.XunitException("UDP length mismatch.");
        if (TransportChecksum(source, destination, 17, udp) != 0) throw new Xunit.Sdk.XunitException("UDP checksum mismatch.");
        if (!payload.SequenceEqual(udp.Slice(8))) throw new Xunit.Sdk.XunitException("UDP payload mismatch.");
    }

    public static ushort Checksum(ReadOnlySpan<byte> data)
    {
        uint sum = AddWords(0, data);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    public static ushort TransportChecksum(IPAddress source, IPAddress destination, byte nextHeader, ReadOnlySpan<byte> data)
    {
        Span<byte> header = stackalloc byte[40];
        int length = 0;
        source.GetAddressBytes().CopyTo(header); length += source.GetAddressBytes().Length;
        destination.GetAddressBytes().CopyTo(header.Slice(length)); length += destination.GetAddressBytes().Length;
        if (source.AddressFamily == AddressFamily.InterNetwork)
        {
            header[length++] = 0; header[length++] = nextHeader;
            BinaryPrimitives.WriteUInt16BigEndian(header.Slice(length, 2), (ushort)data.Length); length += 2;
        }
        else
        {
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(length, 4), (uint)data.Length); length += 4;
            header[length++] = 0; header[length++] = 0; header[length++] = 0; header[length++] = nextHeader;
        }
        uint sum = AddWords(0, header.Slice(0, length));
        sum = AddWords(sum, data);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static uint AddWords(uint sum, ReadOnlySpan<byte> data)
    {
        int index = 0;
        for (; index + 1 < data.Length; index += 2) sum += (uint)((data[index] << 8) | data[index + 1]);
        if (index < data.Length) sum += (uint)(data[index] << 8);
        return sum;
    }
}

internal sealed class TestTunDevice : IL3TunDevice
{
    private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _outbound = Channel.CreateUnbounded<byte[]>();
    private readonly CancellationTokenSource _disposeCts = new();
    private int _readCalls, _writeCalls, _disposeCalls;

    public TestTunDevice(int mtu = 1400) => Mtu = mtu;
    public string Name => "test-tun";
    public int Mtu { get; }
    public Exception? ReadFault { get; set; }
    public Task? ReadFaultGate { get; set; }
    public Exception? WriteFault { get; set; }
    public int ReadCalls => Volatile.Read(ref _readCalls);
    public int WriteCalls => Volatile.Read(ref _writeCalls);
    public int DisposeCalls => Volatile.Read(ref _disposeCalls);
    public TaskCompletionSource ReadEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource WriteEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public ValueTask EnqueueAsync(byte[] packet) => _inbound.Writer.WriteAsync(packet);

    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _readCalls);
        ReadEntered.TrySetResult();
        if (ReadFault is { } fault)
        {
            try
            {
                if (ReadFaultGate is { } gate) await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_disposeCts.IsCancellationRequested || cancellationToken.IsCancellationRequested)
            {
                return 0;
            }
            if (Volatile.Read(ref _disposeCalls) != 0) return 0;
            ReadFault = null;
            throw fault;
        }
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        try
        {
            if (!await _inbound.Reader.WaitToReadAsync(linked.Token).ConfigureAwait(false)) return 0;
            if (!_inbound.Reader.TryRead(out byte[]? packet)) return 0;
            if (Volatile.Read(ref _disposeCalls) != 0) return 0;
            if (packet.Length > buffer.Length) throw new IOException($"A {packet.Length}-byte packet does not fit the {buffer.Length}-byte read buffer.");
            packet.CopyTo(buffer.Span);
            return packet.Length;
        }
        catch (OperationCanceledException) when (_disposeCts.IsCancellationRequested || cancellationToken.IsCancellationRequested)
        {
            return 0;
        }
        catch (ChannelClosedException) { return 0; }
    }

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposeCalls) != 0) throw new ObjectDisposedException(nameof(TestTunDevice));
        WriteEntered.TrySetResult();
        if (WriteFault is { } fault) { WriteFault = null; throw fault; }
        Interlocked.Increment(ref _writeCalls);
        await _outbound.Writer.WriteAsync(packet.ToArray(), cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<byte[]> ReadWrittenAsync(TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(5));
        return await _outbound.Reader.ReadAsync(cts.Token).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeCalls, 1) == 0)
        {
            _disposeCts.Cancel();
            _inbound.Writer.TryComplete();
            _outbound.Writer.TryComplete();
        }
        return ValueTask.CompletedTask;
    }
}

internal sealed class TestUdpFlow : IEntryUdpFlow
{
    private readonly Channel<EntryDatagram?> _replies = Channel.CreateUnbounded<EntryDatagram?>();
    private readonly object _lock = new();
    private int _disposeCalls;
    public List<byte[]> Sent { get; } = [];
    public byte[]? ReplyOnSend { get; set; }
    public bool AutoReply { get; set; } = true;
    public int DisposeCalls => Volatile.Read(ref _disposeCalls);

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_lock)
        {
            Sent.Add(datagram.ToArray());
            if (AutoReply) _replies.Writer.TryWrite(new EntryDatagram((ReplyOnSend ?? []).ToArray()));
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default) => _replies.Reader.ReadAsync(cancellationToken);
    public void Enqueue(byte[] payload) => _replies.Writer.TryWrite(new EntryDatagram(payload));
    public void Complete() => _replies.Writer.TryComplete();

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposeCalls, 1);
        _replies.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}

internal sealed class TestDispatcher : IClientHostTunDispatcher
{
    private readonly object _lock = new();
    public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>>? UdpFactory { get; set; }
    public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>>? TcpFactory { get; set; }
    public Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>>? IcmpFactory { get; set; }
    public List<(IPEndPoint Source, IPEndPoint Destination)> UdpCalls { get; } = [];
    public List<(IPEndPoint Source, IPEndPoint Destination)> TcpCalls { get; } = [];
    public List<(IPEndPoint Source, IPAddress Destination)> IcmpCalls { get; } = [];

    public ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default)
    {
        lock (_lock) UdpCalls.Add((source, destination));
        if (UdpFactory is null)
            return ValueTask.FromException<IEntryUdpFlow>(new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "UDP dispatch is unavailable in this test."));
        return UdpFactory(source, destination, cancellationToken);
    }

    public ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default)
    {
        lock (_lock) TcpCalls.Add((source, destination));
        if (TcpFactory is null)
            return ValueTask.FromException<IEntryTcpFlow>(new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "TCP dispatch is unavailable in this test."));
        return TcpFactory(source, destination, cancellationToken);
    }

    public ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default)
    {
        lock (_lock) IcmpCalls.Add((source, destination));
        if (IcmpFactory is null)
            return ValueTask.FromException<IEntryIcmpFlow>(new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "ICMP dispatch is unavailable in this test."));
        return IcmpFactory(source, destination, cancellationToken);
    }
}

internal sealed class TestGlobalPlatform : IClientHostTunPlatform
{
    private int _establishCalls, _reassertCalls;
    public Func<MobileGlobalTunPlan, CancellationToken, ValueTask<IL3TunDevice>>? EstablishHandler { get; set; }
    public MobileGlobalTunPlan? LastPlan { get; private set; }
    public int EstablishCalls => Volatile.Read(ref _establishCalls);
    public int ReassertCalls => Volatile.Read(ref _reassertCalls);

    public ValueTask<IL3TunDevice> EstablishGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _establishCalls);
        LastPlan = plan;
        if (EstablishHandler is null)
            return ValueTask.FromException<IL3TunDevice>(new InvalidOperationException("No test TUN handler is configured."));
        return EstablishHandler(plan, cancellationToken);
    }

    public ValueTask ReassertGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _reassertCalls);
        return ValueTask.CompletedTask;
    }
}
