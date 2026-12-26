using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

public sealed class StreamConnectionFinTests
{
    private sealed class PairState
    {
        public long Now { get; set; }
        public Queue<byte[]> ToServer = new();
        public Queue<byte[]> ToClient = new();
        public List<byte[]> ClientSent = new();
        public StreamConnection Client = null!;
        public StreamConnection Server = null!;
    }

    private static PairState Pair()
    {
        PairState pair = new();
        pair.Client = new StreamConnection(new StreamConnectionOptions { NowMilliseconds = () => pair.Now }, data =>
        {
            byte[] packet = data.ToArray();
            pair.ClientSent.Add(packet);
            pair.ToServer.Enqueue(packet);
        });
        pair.Server = new StreamConnection(new StreamConnectionOptions { IsClient = false, NowMilliseconds = () => pair.Now },
            data => pair.ToClient.Enqueue(data.ToArray()));
        return pair;
    }

    private static void Pump(PairState pair)
    {
        int guard = 0;
        while (pair.ToServer.Count > 0 || pair.ToClient.Count > 0)
        {
            if (++guard > 100000) throw new InvalidOperationException("loopback did not settle");
            if (pair.ToServer.Count > 0) pair.Server.ReceivePacket(pair.ToServer.Dequeue());
            else pair.Client.ReceivePacket(pair.ToClient.Dequeue());
        }
    }

    [Fact]
    public async Task CompleteWritesAfterEchoDrainedSendsStandaloneFin()
    {
        PairState pair = Pair();
        ValueTask<StreamChannel> accepting = pair.Server.AcceptAsync();
        StreamChannel local = pair.Client.Open("echo");
        byte[] payload = new byte[4096];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 17 + 3);
        await local.WriteAsync(payload);
        Pump(pair);
        StreamChannel remote = await accepting.AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        byte[] request = new byte[payload.Length];
        int read = 0;
        while (read < request.Length) read += await remote.ReadAsync(request.AsMemory(read)).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(payload, request);

        await remote.WriteAsync(payload);
        remote.CompleteWrites();
        Pump(pair);
        byte[] echo = new byte[payload.Length];
        read = 0;
        while (read < echo.Length) read += await local.ReadAsync(echo.AsMemory(read)).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(payload, echo);

        // The last request packet is gone and the receive queue is empty, so CompleteWrites now
        // has to emit a FIN-only packet. The peer is already waiting in ReadAsync when it arrives.
        local.CompleteWrites();
        ValueTask<int> fin = remote.ReadAsync(new byte[1]);
        Pump(pair);
        for (int i = 0; i < 20; i++)
        {
            pair.Client.Tick();
            pair.Server.Tick();
            Pump(pair);
        }
        int result = await fin.AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(0, result);
        Assert.Contains(pair.ClientSent, packet =>
        {
            StreamPacket parsed = StreamPacket.Parse(packet);
            return parsed.Frames.OfType<StreamDataFrame>().Any(frame => frame.Fin && frame.Data.Length == 0);
        });
    }
}
