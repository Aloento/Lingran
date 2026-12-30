using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.ServerHost;

/// <summary>
/// Test-only reservation for a concrete TCP/UDP port used by an HTTP/3 listener.
/// The port is selected outside the operating system's ephemeral range and guarded by an
/// inter-process lock file so concurrent hosts cannot probe and return the same port before
/// Kestrel and MsQuic bind it. The lease is held until the cover host has bound the port, or
/// until the owning host/preflight is disposed.
/// </summary>
internal sealed class TestingDualProtocolPortLease : IDisposable
{
    // Keep reservations outside the OS ephemeral ranges (Linux starts at 32768; Windows and
    // macOS start at 49152) and disjoint from test fixed-port ranges (WinDivert uses 23456-
    // 23457; ACME wiring tests reserve 24000-25999).
    internal const int RangeStart = 26000;
    internal const int RangeCount = 2000;
    private const string LeaseDirectoryName = "tsubasa-serverhost-test-dual-ports";
    private static readonly object s_gate = new();
    private static int s_nextOffset = Random.Shared.Next(RangeCount);
    private FileStream? _leaseFile;

    private TestingDualProtocolPortLease(int port, string lockFilePath, FileStream leaseFile)
    {
        Port = port;
        LockFilePath = lockFilePath;
        _leaseFile = leaseFile;
    }

    internal int Port { get; }
    internal string LockFilePath { get; }

    internal static string GetLockFilePath(int port)
        => Path.Combine(
            Path.GetTempPath(),
            LeaseDirectoryName,
            port.ToString(CultureInfo.InvariantCulture) + ".lock");

    internal static TestingDualProtocolPortLease Acquire(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        string leaseDirectory = Path.Combine(Path.GetTempPath(), LeaseDirectoryName);
        Directory.CreateDirectory(leaseDirectory);
        lock (s_gate)
        {
            for (int attempt = 0; attempt < RangeCount; attempt++)
            {
                int port = RangeStart + ((s_nextOffset + attempt) % RangeCount);
                string lockFilePath = GetLockFilePath(port);
                FileStream leaseFile;
                try
                {
                    leaseFile = new FileStream(
                        lockFilePath,
                        FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                bool available = false;
                try
                {
                    // Hold the TCP probe while checking UDP on the same numeric port; keeping
                    // both sockets bound during the probe removes the second TCP bind race.
                    using var tcp = new TcpListener(address, port);
                    tcp.Start();
                    using var udp = new UdpClient(new IPEndPoint(address, port));
                    available = true;
                }
                catch (SocketException)
                {
                }

                if (!available)
                {
                    leaseFile.Dispose();
                    continue;
                }

                s_nextOffset = (port - RangeStart + 1) % RangeCount;
                return new TestingDualProtocolPortLease(port, lockFilePath, leaseFile);
            }
        }
        throw new InvalidOperationException(
            "No coordinated test-only TCP/UDP port is available in the reserved range " +
            RangeStart.ToString(CultureInfo.InvariantCulture) + "-" +
            (RangeStart + RangeCount - 1).ToString(CultureInfo.InvariantCulture) + ".");
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _leaseFile, null)?.Dispose();
    }
}
