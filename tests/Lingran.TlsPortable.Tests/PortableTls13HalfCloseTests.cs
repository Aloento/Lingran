using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Lingran.TlsPortable;

namespace Lingran.TlsPortable.Tests;

public sealed class PortableTls13HalfCloseTests : IClassFixture<TestPki>
{
    private readonly TestPki _pki;

    public PortableTls13HalfCloseTests(TestPki pki) => _pki = pki;

    [Fact]
    public async Task ShutdownAsync_HalfClosesOnlyTheWriteSide_AndKeepsThePeerDirectionOpen()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream clientBase, Stream serverBase) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        var client = Assert.IsType<PortableTls13Stream>(clientBase);
        var server = Assert.IsType<PortableTls13Stream>(serverBase);
        try
        {
            Assert.False(client.IsWriteCompleted);
            Assert.True(client.CanWrite);
            byte[] ping = System.Text.Encoding.ASCII.GetBytes("ping-before-half-close");
            await client.WriteAsync(ping);
            await client.FlushAsync();
            byte[] received = new byte[ping.Length];
            await TestHelpers.ReadExactlyAsync(server, received, 0, received.Length);
            Assert.Equal(ping, received);

            await client.ShutdownAsync();
            Assert.True(client.IsWriteCompleted);
            Assert.False(client.CanWrite);
            Assert.True(server.CanWrite);
            Assert.False(server.IsWriteCompleted);
            await client.ShutdownAsync();
            Assert.Equal(0, await server.ReadAsync(new byte[16]).AsTask().WaitAsync(TestConstants.DefaultTimeout));

            // The peer can still send application data after receiving our close_notify.
            byte[] pong = System.Text.Encoding.ASCII.GetBytes("pong-after-peer-half-close");
            await server.WriteAsync(pong);
            await server.FlushAsync();
            byte[] pongReceived = new byte[pong.Length];
            await TestHelpers.ReadExactlyAsync(client, pongReceived, 0, pongReceived.Length);
            Assert.Equal(pong, pongReceived);

            await Assert.ThrowsAsync<InvalidOperationException>(() => client.WriteAsync(new byte[] { 1 }).AsTask());
            Assert.Throws<InvalidOperationException>(() => client.Write(new byte[] { 1 }));
            await client.FlushAsync();

            await server.ShutdownAsync();
            Assert.True(server.IsWriteCompleted);
            Assert.Equal(0, await client.ReadAsync(new byte[16]).AsTask().WaitAsync(TestConstants.DefaultTimeout));
            await Assert.ThrowsAsync<InvalidOperationException>(() => server.WriteAsync(new byte[] { 2 }).AsTask());
        }
        finally
        {
            await client.DisposeAsync();
            await client.DisposeAsync();
            await server.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task ShutdownAsync_UnblocksAPendingPeerReadAsCleanEof()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream clientBase, Stream serverBase) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        await using var client = (PortableTls13Stream)clientBase;
        await using var server = (PortableTls13Stream)serverBase;
        Task<int> pendingRead = server.ReadAsync(new byte[32]).AsTask();
        await Task.Delay(50);
        Assert.False(pendingRead.IsCompleted);
        await client.ShutdownAsync();
        Assert.Equal(0, await pendingRead.WaitAsync(TestConstants.DefaultTimeout));
    }

    [Fact]
    public async Task ShutdownAsync_PreCanceledToken_DoesNotSendCloseNotify()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream clientBase, Stream serverBase) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        await using var client = (PortableTls13Stream)clientBase;
        await using var server = (PortableTls13Stream)serverBase;
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ShutdownAsync(canceled.Token).AsTask());
        Assert.False(client.IsWriteCompleted);
        Assert.True(client.CanWrite);
        byte[] data = [1, 2, 3];
        await client.WriteAsync(data);
        await client.FlushAsync();
        byte[] received = new byte[data.Length];
        await TestHelpers.ReadExactlyAsync(server, received, 0, received.Length);
        Assert.Equal(data, received);
    }

    [Fact]
    public void ValidateServerCredentials_RequiresALeafWithAnExportablePrivateKey()
    {
        PortableTls13.ValidateServerCredentials(_pki.LeafRsa, _pki.Intermediates);
        PortableTls13.ValidateServerCredentials(_pki.LeafEcdsa, _pki.Intermediates);
        ArgumentException missingKey = Assert.Throws<ArgumentException>(() => PortableTls13.ValidateServerCredentials(_pki.Intermediate, _pki.Intermediates));
        Assert.Contains("private key", missingKey.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task FailureInfo_ClassifiesHostnameMismatchWithoutChangingTheExceptionType()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        Exception? exception = await TestHelpers.CaptureExceptionAsync(() =>
            TestHelpers.HandshakeLoopbackAsync(pair, _pki, leaf: _pki.WrongHostLeaf));
        var authentication = Assert.IsType<AuthenticationException>(exception);
        Assert.True(PortableTls13FailureInfo.TryGetFailureKind(authentication, out PortableTls13FailureKind kind));
        Assert.Equal(PortableTls13FailureKind.HostnameMismatch, kind);
    }
}
