using System.Net;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.QuicStreams.Tests;

/// <summary>
/// Native loopback coverage for the reusable send-operation slot of the vendored MsQuic
/// binding: many sequential writes of different sizes, alternating a cancelable token and
/// CancellationToken.None, all through one long-lived bidirectional stream, must preserve
/// byte order and finish with a clean FIN.
/// </summary>
[Collection(QuicStreamCollection.Name)]
public sealed class ThinQuicStreamSendSlotTests
{
    private static readonly IPAddress DestinationAddress = IPAddress.Parse("203.0.113.10");

    [ThinQuicFact]
    public async Task Thin_flow_relays_many_sequential_writes_with_cancelable_and_none_tokens()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(
            harness.Token, options: harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(30)));
        await session.StartAsync(ct);

        IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(DestinationAddress, 443), ct);
        byte[] expected = ThinQuicTestData.Payload(400_000 + 37);
        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<byte[]> reader = ReadExactlyAsync(flow, expected.Length, ct);

        int[] sizes = [1, 17, 4096, 16384, 65536, 7];
        int offset = 0;
        int index = 0;
        while (offset < expected.Length)
        {
            int take = Math.Min(sizes[index % sizes.Length], expected.Length - offset);
            CancellationToken token = index % 2 == 0 ? CancellationToken.None : writeCts.Token;
            await flow.WriteAsync(expected.AsMemory(offset, take), token);
            offset += take;
            index++;
        }
        await flow.CompleteWritesAsync(ct);

        byte[] echoed = await reader;
        Assert.Equal(expected, echoed);
        byte[] eof = new byte[1];
        Assert.Equal(0, await flow.ReadAsync(eof, ct));
        await flow.DisposeAsync();

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.AcceptedFlows == 1 && harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(10)), "The flow did not complete after many sequential writes.");
        Assert.Equal(0, harness.Server.Statistics.ExitIoErrors);
        Assert.Equal(0, harness.Server.Statistics.ClientAborts);
        await session.CloseAsync();
    }

    private static async Task<byte[]> ReadExactlyAsync(IEntryTcpFlow flow, int count, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await flow.ReadAsync(buffer.AsMemory(offset), cancellationToken);
            if (read == 0) throw new EndOfStreamException($"Flow ended at {offset} of {count} bytes.");
            offset += read;
        }
        return buffer;
    }
}
