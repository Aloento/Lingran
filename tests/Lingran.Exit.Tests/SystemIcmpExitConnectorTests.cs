using System.Net;
using System.Net.Sockets;

namespace Lingran.Exit.Tests;

public sealed class SystemIcmpExitConnectorTests
{
    private sealed class FakeTransport : IIcmpEchoTransport
    {
        private readonly Func<ReadOnlyMemory<byte>, IcmpEchoReply> _reply;
        public int Calls;
        public int Disposed;
        public ReadOnlyMemory<byte> LastPayload;
        public TimeSpan LastTimeout;
        public CancellationToken LastToken;

        public FakeTransport(Func<ReadOnlyMemory<byte>, IcmpEchoReply> reply)
        {
            _reply = reply;
        }

        public ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Calls);
            LastPayload = payload.ToArray();
            LastTimeout = timeout;
            LastToken = cancellationToken;
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(_reply(LastPayload));
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref Disposed);
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    public async Task Fake_transport_roundtrips_payload_and_reports_timeout()
    {
        FakeTransport transport = new(payload => new IcmpEchoReply(true, payload.ToArray()));
        var connector = new SystemIcmpExitConnector(TimeSpan.FromMilliseconds(250), _ => transport);
        await using (IIcmpExitConnection connection = await connector.ConnectAsync(new IcmpExitRequest(IPAddress.Parse("192.0.2.1"))))
        {
            byte[] payload = "fake-icmp-echo"u8.ToArray();
            IcmpEchoReply reply = await connection.EchoAsync(payload);
            Assert.True(reply.Received);
            Assert.Equal(payload, reply.Payload.ToArray());
            Assert.Equal(1, transport.Calls);
            Assert.Equal(payload, transport.LastPayload.ToArray());
            Assert.Equal(TimeSpan.FromMilliseconds(250), transport.LastTimeout);
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await connection.EchoAsync(new byte[SystemIcmpExitConnector.MaxEchoPayloadBytes + 1]));
        }
        Assert.Equal(1, transport.Disposed);

        FakeTransport timeoutTransport = new(_ => new IcmpEchoReply(false, new ReadOnlyMemory<byte>([1, 2, 3])));
        var timeoutConnector = new SystemIcmpExitConnector(_ => timeoutTransport);
        IIcmpExitConnection timeoutConnection = await timeoutConnector.ConnectAsync(new IcmpExitRequest(IPAddress.Parse("2001:db8::1")));
        IcmpEchoReply timeoutReply = await timeoutConnection.EchoAsync("timeout"u8.ToArray());
        Assert.False(timeoutReply.Received);
        Assert.True(timeoutReply.Payload.IsEmpty);
        await timeoutConnection.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await timeoutConnection.EchoAsync("late"u8.ToArray()));
    }

    [Fact]
    public async Task Fake_transport_cancellation_and_disposal_are_observed()
    {
        var connector = new SystemIcmpExitConnector(_ => new FakeTransport(payload => new IcmpEchoReply(true, payload)));
        IIcmpExitConnection connection = await connector.ConnectAsync(new IcmpExitRequest(IPAddress.Loopback));
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await connection.EchoAsync("cancel"u8.ToArray(), canceled.Token));
        await connection.DisposeAsync();
        await connection.DisposeAsync();
        Assert.Throws<ArgumentOutOfRangeException>(() => new SystemIcmpExitConnector(TimeSpan.Zero));
    }

    [Fact]
    public async Task Permission_failure_propagates_clearly_without_a_direct_fallback()
    {
        int factoryCalls = 0;
        var connector = new SystemIcmpExitConnector(_ =>
        {
            Interlocked.Increment(ref factoryCalls);
            throw new UnauthorizedAccessException("ICMP ping sockets are not permitted for this process.");
        });
        UnauthorizedAccessException exception = await Assert.ThrowsAsync<UnauthorizedAccessException>(
            async () => await connector.ConnectAsync(new IcmpExitRequest(IPAddress.Parse("192.0.2.9"))));
        Assert.Contains("not permitted", exception.Message, StringComparison.Ordinal);
        Assert.Equal(1, factoryCalls);

        var socketFailure = new SystemIcmpExitConnector(_ => throw new SocketException((int)SocketError.NetworkUnreachable));
        await Assert.ThrowsAsync<SocketException>(async () => await socketFailure.ConnectAsync(new IcmpExitRequest(IPAddress.Parse("192.0.2.9"))));
    }

    [Fact]
    public async Task Real_loopback_echo_works_or_reports_a_clear_permission_failure()
    {
        var connector = new SystemIcmpExitConnector(TimeSpan.FromSeconds(2));
        await ExerciseAsync(connector, IPAddress.Loopback, "loopback-ipv4");
        if (Socket.OSSupportsIPv6)
        {
            try
            {
                await ExerciseAsync(connector, IPAddress.IPv6Loopback, "loopback-ipv6");
            }
            catch (SocketException exception) when (exception.SocketErrorCode is SocketError.AddressFamilyNotSupported or SocketError.NetworkUnreachable or SocketError.ProtocolNotSupported)
            {
                // IPv6 loopback is not configured in this environment.
            }
            catch (PlatformNotSupportedException)
            {
                // The platform does not expose IPv6 ICMP echo.
            }
        }
    }

    [Fact]
    public async Task Raw_ipv6_fallback_works_when_ping_sockets_are_unavailable()
    {
        if (!OperatingSystem.IsLinux() || !Socket.OSSupportsIPv6) return;
        try
        {
            using Socket probe = new(AddressFamily.InterNetworkV6, SocketType.Raw, ProtocolType.IcmpV6);
        }
        catch (SocketException)
        {
            return; // Raw ICMPv6 sockets are not permitted for this test process.
        }
        bool pingSocketsDenied;
        try
        {
            using Socket ping = new(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.IcmpV6);
            pingSocketsDenied = false;
        }
        catch (SocketException)
        {
            pingSocketsDenied = true;
        }
        if (!pingSocketsDenied) return; // This environment does not force the raw fallback.

        var connector = new SystemIcmpExitConnector(TimeSpan.FromSeconds(2));
        await ExerciseAsync(connector, IPAddress.IPv6Loopback, "raw-ipv6-fallback");
    }

    private static async Task ExerciseAsync(SystemIcmpExitConnector connector, IPAddress destination, string payload)
    {
        IIcmpExitConnection connection;
        try
        {
            connection = await connector.ConnectAsync(new IcmpExitRequest(destination));
        }
        catch (UnauthorizedAccessException exception)
        {
            Assert.Contains("permission", exception.Message, StringComparison.OrdinalIgnoreCase);
            return;
        }
        await using (connection)
        {
            byte[] bytes = System.Text.Encoding.ASCII.GetBytes(payload);
            IcmpEchoReply reply = await connection.EchoAsync(bytes);
            Assert.True(reply.Received, "The loopback ICMP echo did not return a reply.");
            Assert.Equal(bytes, reply.Payload.ToArray());
        }
    }
}
