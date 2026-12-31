using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Cover;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class TestingDualProtocolPortLeaseTests
{
    [Fact]
    public async Task Acquire_ConcurrentCallers_ReturnDistinctReservedDualProtocolPorts()
    {
        var leases = new ConcurrentBag<TestingDualProtocolPortLease>();
        await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(
            () => leases.Add(TestingDualProtocolPortLease.Acquire(IPAddress.Loopback)))));

        try
        {
            int[] ports = leases.Select(static lease => lease.Port).ToArray();
            Assert.Equal(leases.Count, ports.Distinct().Count());
            Assert.All(ports, port => Assert.InRange(
                port,
                TestingDualProtocolPortLease.RangeStart,
                TestingDualProtocolPortLease.RangeStart + TestingDualProtocolPortLease.RangeCount - 1));
            foreach (int port in ports)
            {
                using var tcp = new TcpListener(IPAddress.Loopback, port);
                tcp.Start();
                using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
            }
        }
        finally
        {
            foreach (TestingDualProtocolPortLease lease in leases) lease.Dispose();
        }
    }

    [Fact]
    public void Dispose_ReleasesExclusiveLeaseAndIsIdempotent()
    {
        TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        string lockFilePath = lease.LockFilePath;
        try
        {
            Assert.Throws<IOException>(() => new FileStream(
                lockFilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None));
        }
        finally
        {
            lease.Dispose();
        }

        lease.Dispose();
        using var reacquired = new FileStream(
            lockFilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    }
}
