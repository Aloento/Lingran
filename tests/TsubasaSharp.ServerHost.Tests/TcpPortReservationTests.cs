using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Cover;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class TcpPortReservationTests
{
    private static (TestingDualProtocolPortLease Lease, int Port, TcpPortReservation Reservation) AcquireReservedPort()
    {
        // Keep the coordinated non-ephemeral lease held through reservation dispose and
        // rebound: releasing it earlier would let another lease user (or an OS ephemeral
        // allocation) claim the port between those steps.
        TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        try
        {
            TcpPortReservation? reservation = TcpPortReservation.TryAcquire(lease.Port);
            if (reservation is not null) return (lease, lease.Port, reservation);
        }
        catch
        {
            lease.Dispose();
            throw;
        }
        lease.Dispose();
        throw new InvalidOperationException("Could not reserve the coordinated test-only TCP port.");
    }

    [Fact]
    public async Task Reservation_BlocksLaterIPv4ListenersAndConnect_UntilDisposed()
    {
        (TestingDualProtocolPortLease lease, int port, TcpPortReservation reservation) = AcquireReservedPort();
        try
        {
            // On Unix a wildcard-only unlistened reservation does not block a loopback
            // listener: .NET's Linux bind forces SO_REUSEADDR, and XNU uses exact-address
            // lookup. Both loopback and wildcard listeners must be rejected.
            Assert.Throws<SocketException>(() =>
            {
                using var listener = new TcpListener(IPAddress.Loopback, port);
                listener.Start();
            });
            Assert.Throws<SocketException>(() =>
            {
                using var listener = new TcpListener(IPAddress.Any, port);
                listener.Start();
            });
            using var client = new TcpClient();
            await Assert.ThrowsAnyAsync<Exception>(async () =>
                await client.ConnectAsync(IPAddress.Loopback, port).WaitAsync(TimeSpan.FromMilliseconds(500)));
            Assert.False(client.Connected);

            reservation.Dispose();
            using var rebound = new TcpListener(IPAddress.Any, port);
            rebound.Start();
            Assert.True(rebound.Server.IsBound);
        }
        finally
        {
            reservation.Dispose();
            lease.Dispose();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TryAcquire_ReturnsNull_WhenTcpListenerAlreadyOwnsPort(bool wildcard)
    {
        using var listener = new TcpListener(wildcard ? IPAddress.Any : IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        Assert.Null(TcpPortReservation.TryAcquire(port));
    }
}
