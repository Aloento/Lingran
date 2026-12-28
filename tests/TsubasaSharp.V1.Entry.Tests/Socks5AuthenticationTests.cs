using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Entry.Tests;

public class Socks5AuthenticationTests
{
    private static EntryServerOptions OptionsWithVerifier(TestVerifier verifier) => new()
    {
        ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
        CredentialVerifier = verifier,
    };

    [Fact]
    public async Task Configured_verifier_selects_userproof_and_accepts_exact_offered_bytes()
    {
        var verifier = new TestVerifier();
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(OptionsWithVerifier(verifier));
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();

        await TestIo.WriteAsync(stream, new byte[] { 5, 2, 0, 2 });
        Assert.Equal(new byte[] { 5, 2 }, await TestIo.ReadExactAsync(stream, 2));
        byte[] result = await Socks5TestWire.SendUserProofAsync(
            stream,
            Encoding.UTF8.GetBytes(TestVerifier.UserName),
            Encoding.UTF8.GetBytes(TestVerifier.ProofText));
        Assert.Equal(new byte[] { 1, 0 }, result);
        Assert.Equal(1, verifier.Calls);

        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Auth.Example.Test", 443));
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
        EntryFlowRequest request = Assert.Single(harness.Dispatcher.TcpRequests);
        Assert.Equal("Auth.Example.Test", request.Host);

        flow.Responses.Complete();
        client.Client.Shutdown(SocketShutdown.Send);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Configured_verifier_never_falls_back_to_no_authentication_when_userproof_is_not_offered()
    {
        var verifier = new TestVerifier();
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(OptionsWithVerifier(verifier));
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();

        await TestIo.WriteAsync(stream, new byte[] { 5, 1, 0 });
        Assert.Equal(new byte[] { 5, 0xFF }, await TestIo.ReadExactAsync(stream, 2));
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(0, verifier.Calls);
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Without_a_verifier_only_no_authentication_is_accepted()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();

        await TestIo.WriteAsync(stream, new byte[] { 5, 1, 2 });
        Assert.Equal(new byte[] { 5, 0xFF }, await TestIo.ReadExactAsync(stream, 2));
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Wrong_proof_is_rejected_and_closes_without_dispatch()
    {
        var verifier = new TestVerifier();
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(OptionsWithVerifier(verifier));
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        await TestIo.WriteAsync(stream, new byte[] { 5, 2, 0, 2 });
        Assert.Equal(new byte[] { 5, 2 }, await TestIo.ReadExactAsync(stream, 2));

        byte[] result = await Socks5TestWire.SendUserProofAsync(
            stream,
            Encoding.UTF8.GetBytes(TestVerifier.UserName),
            Encoding.UTF8.GetBytes("example-proof-0002"));
        Assert.Equal(new byte[] { 1, 1 }, result);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(1, verifier.Calls);
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Verifier_exception_fails_closed()
    {
        var verifier = new TestVerifier { Throw = true };
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(OptionsWithVerifier(verifier));
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        await TestIo.WriteAsync(stream, new byte[] { 5, 2, 0, 2 });
        Assert.Equal(new byte[] { 5, 2 }, await TestIo.ReadExactAsync(stream, 2));

        byte[] result = await Socks5TestWire.SendUserProofAsync(
            stream,
            Encoding.UTF8.GetBytes(TestVerifier.UserName),
            Encoding.UTF8.GetBytes(TestVerifier.ProofText));
        Assert.Equal(new byte[] { 1, 1 }, result);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(1, verifier.Calls);
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }
}
