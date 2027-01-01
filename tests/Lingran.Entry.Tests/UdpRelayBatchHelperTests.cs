using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Lingran.Entry.Tests;

public sealed class UdpRelayBatchHelperTests
{
    [Fact]
    public void IPv4_sockaddr_round_trips_into_endpoint_key_and_peer_match()
    {
        var endpoint = new IPEndPoint(IPAddress.Parse("192.0.2.10"), 5353);
        byte[] storage = new byte[28];
        int length = UdpRelaySockaddr.Write(storage, endpoint);
        Assert.Equal(16, length);
        Assert.Equal(2, BinaryPrimitives.ReadUInt16LittleEndian(storage.AsSpan(0, 2)));
        Assert.True(UdpRelayEndpointKey.TryRead(storage.AsSpan(0, length), out UdpRelayEndpointKey key));
        UdpRelayEndpointKey expected = UdpRelayEndpointKey.FromEndPoint(endpoint);
        Assert.Equal(expected, key);
        Assert.Equal(endpoint, key.ToEndPoint());
        Assert.True(key.MatchesPeer(UdpRelayEndpointKey.FromEndPoint(new IPEndPoint(endpoint.Address, 0)), 5353));
        Assert.False(key.MatchesPeer(UdpRelayEndpointKey.FromEndPoint(new IPEndPoint(endpoint.Address, 0)), 5354));
        Assert.True(key.MatchesPeer(UdpRelayEndpointKey.FromEndPoint(new IPEndPoint(endpoint.Address, 0)), 0));
        Assert.NotEqual(key, UdpRelayEndpointKey.FromEndPoint(new IPEndPoint(endpoint.Address, 5354)));
    }

    [Fact]
    public void IPv6_sockaddr_preserves_address_port_and_scope()
    {
        byte[] addressBytes = IPAddress.Parse("2001:db8::1").GetAddressBytes();
        var endpoint = new IPEndPoint(new IPAddress(addressBytes, 7), 4660);
        byte[] storage = new byte[28];
        int length = UdpRelaySockaddr.Write(storage, endpoint);
        Assert.Equal(28, length);
        Assert.Equal(10, BinaryPrimitives.ReadUInt16LittleEndian(storage.AsSpan(0, 2)));
        Assert.True(UdpRelayEndpointKey.TryRead(storage.AsSpan(0, length), out UdpRelayEndpointKey key));
        Assert.Equal(UdpRelayEndpointKey.FromEndPoint(endpoint), key);
        Assert.Equal(endpoint, key.ToEndPoint());
    }

    [Fact]
    public void IPv4_mapped_IPv6_source_normalizes_to_the_IPv4_peer_key()
    {
        byte[] raw = new byte[28];
        BinaryPrimitives.WriteUInt16LittleEndian(raw.AsSpan(0, 2), 10);
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), 5353);
        raw[18] = 0xff; raw[19] = 0xff; raw[20] = 192; raw[21] = 0; raw[22] = 2; raw[23] = 10;
        Assert.True(UdpRelayEndpointKey.TryRead(raw, out UdpRelayEndpointKey key));
        UdpRelayEndpointKey v4 = UdpRelayEndpointKey.FromEndPoint(new IPEndPoint(IPAddress.Parse("192.0.2.10"), 5353));
        Assert.Equal(v4, key);
        byte[] v4Storage = new byte[28];
        UdpRelaySockaddr.Write(v4Storage, new IPEndPoint(IPAddress.Parse("192.0.2.10"), 5353));
        Assert.True(UdpRelayEndpointKey.TryRead(v4Storage.AsSpan(0, 16), out UdpRelayEndpointKey direct));
        Assert.Equal(v4, direct);
    }

    [Fact]
    public void Unsupported_sockaddr_family_and_short_input_are_rejected()
    {
        byte[] raw = new byte[28];
        BinaryPrimitives.WriteUInt16LittleEndian(raw.AsSpan(0, 2), 99);
        Assert.False(UdpRelayEndpointKey.TryRead(raw, out _));
        Assert.False(UdpRelayEndpointKey.TryRead(new byte[8], out _));
        Assert.True(LinuxUdpRelayNative.AbiSupported);
    }

    [Fact]
    public void Linux_batch_creation_falls_back_on_non_linux_without_throwing()
    {
        if (OperatingSystem.IsLinux()) return;
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        Assert.Null(LinuxUdpRelayBatch.TryCreate(socket, 65507));
    }

    [Theory]
    [InlineData(LinuxUdpRelayNative.EINTR, true)]
    [InlineData(LinuxUdpRelayNative.EAGAIN, true)]
    [InlineData(LinuxUdpRelayNative.ENOBUFS, true)]
    [InlineData(22, false)]
    public void Batch_send_retry_is_bounded_and_retryable_only_before_deadline(int errno, bool expected)
    {
        using var cts = new CancellationTokenSource();
        Assert.Equal(expected, LinuxUdpRelayBatch.ShouldRetrySendError(errno, nowMs: 1000, deadlineMs: 1100, cts.Token));
        Assert.False(LinuxUdpRelayBatch.ShouldRetrySendError(errno, nowMs: 1100, deadlineMs: 1100, cts.Token));
        Assert.False(LinuxUdpRelayBatch.ShouldRetrySendError(errno, nowMs: 1200, deadlineMs: 1100, cts.Token));
    }

    [Fact]
    public void Batch_send_retry_honors_cancellation_before_retry_or_deadline()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            LinuxUdpRelayBatch.ShouldRetrySendError(LinuxUdpRelayNative.EAGAIN, nowMs: 1000, deadlineMs: 1100, cts.Token));
        Assert.Throws<OperationCanceledException>(() =>
            LinuxUdpRelayBatch.ShouldRetrySendError(LinuxUdpRelayNative.EAGAIN, nowMs: 2000, deadlineMs: 1100, cts.Token));
    }

    [Fact]
    public void Batch_send_timeout_and_cleanup_constants_are_bounded()
    {
        Assert.InRange(LinuxUdpRelayBatch.SendBackpressureTimeoutMs, 1, 1000);
        Assert.InRange(LinuxUdpRelayBatch.PumpDrainTimeoutMs, 1, 5000);
        Assert.Equal(0x40, LinuxUdpRelayNative.MSG_DONTWAIT);
    }

    [Fact]
    public void Batch_receive_eintr_retry_is_bounded_by_deadline_and_cancellation()
    {
        long deadline = 1000 + LinuxUdpRelayBatch.ReceiveTimeoutMs;
        Assert.True(LinuxUdpRelayBatch.ShouldRetryReceiveError(LinuxUdpRelayNative.EINTR, 1000, deadline, CancellationToken.None));
        Assert.True(LinuxUdpRelayBatch.ShouldRetryReceiveError(LinuxUdpRelayNative.EINTR, deadline - 1, deadline, CancellationToken.None));
        Assert.False(LinuxUdpRelayBatch.ShouldRetryReceiveError(LinuxUdpRelayNative.EINTR, deadline, deadline, CancellationToken.None));
        Assert.False(LinuxUdpRelayBatch.ShouldRetryReceiveError(LinuxUdpRelayNative.EINTR, deadline + 100, deadline, CancellationToken.None));
        Assert.False(LinuxUdpRelayBatch.ShouldRetryReceiveError(LinuxUdpRelayNative.EAGAIN, 1000, deadline, CancellationToken.None));
        long now = 1000;
        int attempts = 0;
        while (LinuxUdpRelayBatch.ShouldRetryReceiveError(LinuxUdpRelayNative.EINTR, now, deadline, CancellationToken.None))
        {
            attempts++;
            Assert.InRange(attempts, 1, LinuxUdpRelayBatch.ReceiveTimeoutMs + 1);
            now++;
        }
        Assert.Equal(deadline, now);
        Assert.Equal(LinuxUdpRelayBatch.ReceiveTimeoutMs, attempts);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            LinuxUdpRelayBatch.ShouldRetryReceiveError(LinuxUdpRelayNative.EINTR, 1000, deadline, cts.Token));
        Assert.Throws<OperationCanceledException>(() =>
            LinuxUdpRelayBatch.ShouldRetryReceiveError(LinuxUdpRelayNative.EINTR, deadline + 100, deadline, cts.Token));
    }
}
