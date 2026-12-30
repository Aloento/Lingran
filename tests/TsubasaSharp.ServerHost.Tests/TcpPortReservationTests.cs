using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class TcpPortReservationTests
{
    private static (int Port, TcpPortReservation Reservation) AcquireReservedPort()
    {
        for (int attempt = 0; attempt < 64; attempt++)
        {
            int port;
            using (var probe = new TcpListener(IPAddress.Loopback, 0))
            {
                probe.Start();
                port = ((IPEndPoint)probe.LocalEndpoint).Port;
            }
            TcpPortReservation? reservation = TcpPortReservation.TryAcquire(port);
            if (reservation is not null) return (port, reservation);
        }
        throw new InvalidOperationException("Could not acquire a loopback TCP port reservation.");
    }

    [Fact]
    public async Task Reservation_BlocksLaterIPv4ListenersAndConnect_UntilDisposed()
    {
        (int port, TcpPortReservation reservation) = AcquireReservedPort();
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
