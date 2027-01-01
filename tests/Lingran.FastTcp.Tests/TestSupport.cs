using System.Net;
using Lingran.FastTcp;

namespace Lingran.FastTcp.Tests;

internal sealed class TestHarness : IDisposable
{
    private readonly List<byte[]> _outbox = [];

    public TestHarness(FastTcpOptions? options = null, uint initialSequenceNumber = 5000)
    {
        Options = options ?? new FastTcpOptions { EnableTimers = false };
        Stack = new FastTcpStack(Options, () => initialSequenceNumber, () => NowMs);
        Stack.OnPacketSend = packet => _outbox.Add(packet.ToArray());
        Listener = Stack.ListenAny();
    }

    public FastTcpOptions Options { get; }
    public FastTcpStack Stack { get; }
    public FastTcpListener Listener { get; }
    public long NowMs { get; set; }

    public List<FastTcpPacket> Deliver(byte[] rawPacket)
    {
        Stack.ProcessIncoming(rawPacket);
        return DrainOutbox();
    }

    public List<FastTcpPacket> Advance(long milliseconds)
    {
        NowMs += milliseconds;
        Stack.PollTimers(NowMs);
        return DrainOutbox();
    }

    public List<FastTcpPacket> DrainOutbox()
    {
        List<FastTcpPacket> packets = [];
        foreach (byte[] raw in _outbox)
        {
            if (!FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error))
            {
                throw new InvalidOperationException($"Emitted packet failed to parse: {error}");
            }

            packets.Add(packet);
        }

        _outbox.Clear();
        return packets;
    }

    public void Dispose()
    {
        Listener.Dispose();
        Stack.Dispose();
    }
}

internal sealed class TestClient
{
    public const string DefaultClientIp = "10.0.0.2";
    public const string DefaultServerIp = "203.0.113.10";

    private TestClient(
        TestHarness harness,
        IPAddress clientIp,
        IPAddress serverIp,
        int clientPort,
        int serverPort,
        bool windowScale,
        bool sack,
        int mss)
    {
        Harness = harness;
        ClientIp = clientIp;
        ServerIp = serverIp;
        ClientPort = clientPort;
        ServerPort = serverPort;
        PeerWindowScale = windowScale ? 7 : 0;
        UseSack = sack;
        Mss = mss;
    }

    public TestHarness Harness { get; }
    public IPAddress ClientIp { get; }
    public IPAddress ServerIp { get; }
    public int ClientPort { get; }
    public int ServerPort { get; }
    public int PeerWindowScale { get; }
    public bool UseSack { get; }
    public int Mss { get; }
    public uint Seq { get; set; }
    public uint Ack { get; set; }
    public uint ServerIss { get; set; }
    public int WindowBytes { get; set; } = 1 << 20;
    public FastTcpClient Accepted { get; private set; } = null!;
    public List<FastTcpPacket> LastPackets { get; private set; } = [];

    public ushort WindowField => (ushort)Math.Min(65535, WindowBytes >> PeerWindowScale);

    public static TestClient Connect(
        TestHarness harness,
        string clientIp = DefaultClientIp,
        string serverIp = DefaultServerIp,
        int clientPort = 40000,
        int serverPort = 443,
        bool windowScale = true,
        bool sack = true,
        uint clientIsn = 100,
        int mss = 1460,
        int windowBytes = 1 << 20)
    {
        TestClient client = new(
            harness,
            IPAddress.Parse(clientIp),
            IPAddress.Parse(serverIp),
            clientPort,
            serverPort,
            windowScale,
            sack,
            mss);
        client.WindowBytes = windowBytes;
        byte[] synOptions = FastTcpPacketWriter.BuildSynOptions(mss, windowScale ? 7 : -1, sack);
        byte[] syn = client.BuildRaw(FastTcpFlags.Syn, clientIsn, 0, [], synOptions, 65535);
        List<FastTcpPacket> synAckPackets = harness.Deliver(syn);
        if (synAckPackets.Count != 1)
        {
            throw new InvalidOperationException($"Expected one SYN-ACK, got {synAckPackets.Count}.");
        }

        FastTcpPacket synAck = synAckPackets[0];
        client.ServerIss = synAck.SequenceNumber;
        client.Ack = unchecked(synAck.SequenceNumber + 1);
        client.Seq = unchecked(clientIsn + 1);
        byte[] thirdAck = client.BuildRaw(FastTcpFlags.Ack, client.Seq, client.Ack, [], [], client.WindowField);
        List<FastTcpPacket> extra = harness.Deliver(thirdAck);
        if (extra.Count != 0)
        {
            throw new InvalidOperationException("Expected no response to the handshake ACK.");
        }

        client.Accepted = harness.Listener.AcceptAsync().AsTask().GetAwaiter().GetResult();
        client.LastPackets = synAckPackets;
        return client;
    }

    public byte[] BuildRaw(
        FastTcpFlags flags,
        uint sequence,
        uint acknowledgment,
        ReadOnlySpan<byte> payload,
        ReadOnlySpan<byte> options,
        ushort window)
        => FastTcpPacketWriter.Build(
            ClientIp,
            ClientPort,
            ServerIp,
            ServerPort,
            sequence,
            acknowledgment,
            flags,
            window,
            payload,
            options);

    public List<FastTcpPacket> SendRaw(FastTcpFlags flags, uint sequence, uint acknowledgment, ReadOnlySpan<byte> payload = default, ReadOnlySpan<byte> options = default, ushort? window = null)
    {
        LastPackets = Harness.Deliver(BuildRaw(flags, sequence, acknowledgment, payload, options, window ?? WindowField));
        return LastPackets;
    }

    public List<FastTcpPacket> SendAck(ushort? window = null, ReadOnlySpan<byte> options = default)
    {
        LastPackets = Harness.Deliver(BuildRaw(FastTcpFlags.Ack, Seq, Ack, [], options, window ?? WindowField));
        return LastPackets;
    }

    public List<FastTcpPacket> SendData(ReadOnlySpan<byte> data, int chunkSize = 0)
    {
        int size = chunkSize <= 0 ? Mss : chunkSize;
        List<FastTcpPacket> responses = [];
        int offset = 0;
        while (offset < data.Length)
        {
            int count = Math.Min(size, data.Length - offset);
            List<FastTcpPacket> packets = Harness.Deliver(BuildRaw(
                FastTcpFlags.Ack | FastTcpFlags.Psh,
                Seq,
                Ack,
                data.Slice(offset, count),
                [],
                WindowField));
            Seq = unchecked(Seq + (uint)count);
            responses.AddRange(packets);
            offset += count;
        }

        LastPackets = responses;
        return responses;
    }

    public List<FastTcpPacket> SendFin()
    {
        LastPackets = Harness.Deliver(BuildRaw(FastTcpFlags.Fin | FastTcpFlags.Ack, Seq, Ack, [], [], WindowField));
        Seq = unchecked(Seq + 1);
        return LastPackets;
    }

    public List<FastTcpPacket> Acknowledge(FastTcpPacket packet)
    {
        uint end = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length + (packet.HasFlag(FastTcpFlags.Fin) ? 1u : 0u));
        if (unchecked((int)(end - Ack)) > 0)
        {
            Ack = end;
        }

        return SendAck();
    }

    public List<FastTcpPacket> AcknowledgeAll(IEnumerable<FastTcpPacket> packets, bool send = true)
    {
        foreach (FastTcpPacket packet in packets)
        {
            if (packet.Payload.IsEmpty && !packet.HasFlag(FastTcpFlags.Fin))
            {
                continue;
            }

            uint end = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length + (packet.HasFlag(FastTcpFlags.Fin) ? 1u : 0u));
            if (unchecked((int)(end - Ack)) > 0)
            {
                Ack = end;
            }
        }

        return send ? SendAck() : [];
    }

    public byte[] ReadAcceptedExactly(int count)
    {
        byte[] buffer = new byte[count];
        int read = 0;
        while (read < count)
        {
            int got = Accepted.Stream.Read(buffer, read, count - read);
            if (got == 0)
            {
                throw new EndOfStreamException($"EOF after {read} of {count} bytes.");
            }

            read += got;
        }

        return buffer;
    }
}

internal static class TestUtil
{
    public static uint EndOf(FastTcpPacket packet)
        => unchecked(packet.SequenceNumber + (uint)packet.Payload.Length + (packet.HasFlag(FastTcpFlags.Syn) ? 1u : 0u) + (packet.HasFlag(FastTcpFlags.Fin) ? 1u : 0u));

    public static byte[] Concat(IEnumerable<FastTcpPacket> packets)
    {
        using MemoryStream stream = new();
        foreach (FastTcpPacket packet in packets)
        {
            stream.Write(packet.Payload.Span);
        }

        return stream.ToArray();
    }
}
