using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading.Channels;
using Lingran.FastTcp.Transparent;
using Lingran.FastTcp.WinDivert;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// Privileged transparent-takeover preflight/experiment for the FastTCP prototype. It verifies the pinned official
/// WinDivert supply, opens a narrow capture filter for one target port, feeds captured packets into the shared
/// transparent front end, and relays accepted FastTCP streams to a kernel-TCP HTTP backend (the explicit stand-in
/// carrier boundary). On a non-elevated host WinDivertOpen fails closed and the harness reports the Win32 error
/// without fabricating transport results.
/// </summary>
public static partial class WindivertExperiment
{
    private sealed class RelayCounters
    {
        public int Started;
        public int Active;
        public int Completed;
        public int Failures;
    }

    public static async Task<int> RunAsync(string[] args)
    {
        string? dllDirectory = null;
        int port = 18080;
        int bodyBytes = 65536;
        bool serve = false;
        string algorithm = "cubic";
        for (int index = 0; index < args.Length; index++)
        {
            string option = args[index];
            string Value() => index + 1 < args.Length ? args[++index] : throw new ArgumentException("missing value for " + option);
            switch (option)
            {
                case "--dll-dir": dllDirectory = Value(); break;
                case "--port": port = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--body": bodyBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--algo": algorithm = Value(); break;
                case "--serve": serve = true; break;
                default: throw new ArgumentException("unknown option: " + option);
            }
        }

        if (string.IsNullOrWhiteSpace(dllDirectory))
        {
            throw new ArgumentException("--dll-dir is required (operator-supplied official WinDivert 2.2.2 x64 directory containing WinDivert.dll and WinDivert64.sys).");
        }

        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(args), port, "--port must be between 1 and 65535.");
        }

        if (bodyBytes is < 1 or > 8 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(args), bodyBytes, "--body must be between 1 and 8388608 bytes.");
        }

        FastTcpCongestionControl congestion = algorithm.ToLowerInvariant() switch
        {
            "cubic" => FastTcpCongestionControl.Cubic,
            "reno" => FastTcpCongestionControl.Reno,
            _ => throw new ArgumentException("--algo must be cubic or reno (Unbounded is a negative control only)."),
        };

        try
        {
            WinDivertSupply.ValidateDirectory(dllDirectory);
        }
        catch (WinDivertSupplyException exception)
        {
            Console.Error.WriteLine("WINDIVERT SUPPLY REJECTED: " + exception.Message);
            return 3;
        }

        Console.WriteLine("experimental FastTcp WinDivert transparent front end (not product-wired)");
        Console.WriteLine($"WinDivert supply verified: official {WinDivertSupply.Version} x64 WinDivert.dll/WinDivert64.sys SHA-256 pins and WinDivert64.sys Authenticode (operator-supplied '{Path.GetFullPath(dllDirectory)}').");
        string filter = WinDivertDivertChannel.BuildFilter(port);
        Console.WriteLine("capture filter: " + filter);
        EnsurePortFree(port);

        await using BackendHttpServer backend = new();
        WinDivertDivertChannel channel;
        try
        {
            channel = new WinDivertDivertChannel(dllDirectory, filter);
        }
        catch (WinDivertException exception)
        {
            Console.Error.WriteLine("WINDIVERT PREFLIGHT BLOCKED: " + exception.Message);
            Console.Error.WriteLine("No packets were captured or injected. This is a host-privilege/driver preflight blocker, not a transport pass.");
            return 4;
        }

        await using (channel)
        await using (TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { CongestionControl = congestion }))
        {
            RelayCounters counters = new();
            using CancellationTokenSource stop = new();
            Task frontEndTask = frontEnd.RunAsync(stop.Token);
            Task acceptTask = Task.Run(() => AcceptLoopAsync(frontEnd, backend.Port, counters, stop.Token), CancellationToken.None);
            int exitCode = 0;

            if (serve)
            {
                Console.WriteLine($"transparent FastTCP target port {port.ToString(CultureInfo.InvariantCulture)} ({congestion}); backend kernel-TCP HTTP relay on 127.0.0.1:{backend.Port.ToString(CultureInfo.InvariantCulture)}");
                Console.WriteLine($"Try from another machine: http://<this-host-lan-ip>:{port.ToString(CultureInfo.InvariantCulture)}/health or /bytes/N (port {port.ToString(CultureInfo.InvariantCulture)} must not be firewalled for the test).");
                Console.WriteLine("Loopback caveat: replies to local addresses are injected as outbound+loopback; WinDivert documents loopback packets as outbound-only and inbound loopback injection as unsupported, so 127.0.0.1 self-test is a preflight, not proven until executed.");
                Console.WriteLine("Press Ctrl+C to stop.");
                TaskCompletionSource stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
                ConsoleCancelEventHandler handler = (_, eventArgs) =>
                {
                    eventArgs.Cancel = true;
                    stopped.TrySetResult();
                };
                Console.CancelKeyPress += handler;
                try
                {
                    await Task.WhenAny(stopped.Task, Task.Delay(Timeout.Infinite)).ConfigureAwait(false);
                }
                finally
                {
                    Console.CancelKeyPress -= handler;
                }
            }
            else
            {
                bool passed = await RunSelfTestAsync(port, bodyBytes, backend, counters).ConfigureAwait(false);
                exitCode = passed ? 0 : 1;
            }

            stop.Cancel();
            try
            {
                await frontEndTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (ChannelClosedException)
            {
            }

            try
            {
                await acceptTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is OperationCanceledException or TimeoutException or ChannelClosedException)
            {
            }

            FastTcpStatistics statistics = frontEnd.Terminator.GetStatistics();
            Console.WriteLine($"frontend: captured={frontEnd.CapturedPackets} injected={frontEnd.InjectedPackets} injectionFailures={frontEnd.InjectionFailures}");
            Console.WriteLine($"terminator: accepted={statistics.AcceptedConnections} closed={statistics.ClosedConnections} active={statistics.ActiveConnections} packetsIn={statistics.PacketsReceived} packetsOut={statistics.PacketsSent} bytesToApp={statistics.BytesToApplication} bytesFromApp={statistics.BytesFromApplication} retransmissions={statistics.Retransmissions} fastRetransmits={statistics.FastRetransmits} timeoutRetransmissions={statistics.TimeoutRetransmissions} outOfOrder={statistics.OutOfOrderSegments} duplicateAcks={statistics.DuplicateAcks} windowUpdates={statistics.WindowUpdates} sendCallbackErrors={statistics.SendCallbackErrors} invalidPackets={statistics.InvalidPackets}");
            Console.WriteLine($"relay: started={Volatile.Read(ref counters.Started)} completed={Volatile.Read(ref counters.Completed)} active={Volatile.Read(ref counters.Active)} failures={Volatile.Read(ref counters.Failures)} backendRequests={backend.RequestsServed}");
            foreach (FastTcpConnectionSnapshot snapshot in frontEnd.Terminator.GetConnectionSnapshots())
            {
                Console.WriteLine($"  connection {snapshot.ConnectionId}: state={snapshot.State} cc={snapshot.CongestionControl} cwnd={snapshot.CwndBytes} ssthresh={snapshot.SsthreshBytes} srttMs={snapshot.SrttMs:F1} rtoMs={snapshot.RtoMs:F0} bytesSent={snapshot.BytesSent} bytesReceived={snapshot.BytesReceived} retrans={snapshot.Retransmissions}");
            }

            if (!serve)
            {
                Console.WriteLine("WINDIVERT TRANSPARENT SELFTEST " + (exitCode == 0 ? "PASS" : "FAIL"));
            }

            return exitCode;
        }
    }

    private static async Task<bool> RunSelfTestAsync(int port, int bodyBytes, BackendHttpServer backend, RelayCounters counters, string targetHost = "127.0.0.1")
    {
        string directory = Path.Combine(Path.GetTempPath(), "lingran-fasttcp-windivert-" + Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        Directory.CreateDirectory(directory);
        string healthPath = Path.Combine(directory, "health.txt");
        string bodyPath = Path.Combine(directory, "body.bin");
        string baseUrl = "http://" + targetHost + ":" + port.ToString(CultureInfo.InvariantCulture);
        string curl = OperatingSystem.IsWindows() ? "curl.exe" : "curl";
        Console.WriteLine("curl probe target: " + baseUrl + " (plain HTTP through the transparent capture filter; the kernel has no listener on this port)");

        Program.ProcessResult health = Program.RunProcess(curl,
            ["--silent", "--show-error", "--noproxy", "*", "--max-time", "20", "--output", healthPath, "--write-out", "http_code=%{http_code};size_download=%{size_download};remote_ip=%{remote_ip};remote_port=%{remote_port}", baseUrl + "/health"], 30000);
        string healthBody = File.Exists(healthPath) ? File.ReadAllText(healthPath).Trim() : "";
        bool healthOk = health.ExitCode == 0 && health.StdOut.Contains("http_code=200", StringComparison.Ordinal) && healthBody == "ok";
        Console.WriteLine("curl /health: exit=" + health.ExitCode.ToString(CultureInfo.InvariantCulture) + " result=" + health.StdOut.Trim() + " body=" + healthBody + " -> " + (healthOk ? "PASS" : "FAIL"));
        if (!string.IsNullOrWhiteSpace(health.StdErr))
        {
            Console.WriteLine("  curl stderr: " + health.StdErr.Trim());
        }

        Program.ProcessResult bytes = Program.RunProcess(curl,
            ["--silent", "--show-error", "--noproxy", "*", "--max-time", "30", "--output", bodyPath, "--write-out", "http_code=%{http_code};size_download=%{size_download};remote_ip=%{remote_ip};remote_port=%{remote_port}", baseUrl + "/bytes/" + bodyBytes.ToString(CultureInfo.InvariantCulture)], 45000);
        byte[] downloaded = File.Exists(bodyPath) ? File.ReadAllBytes(bodyPath) : [];
        bool patternOk = downloaded.Length == bodyBytes;
        for (int index = 0; patternOk && index < downloaded.Length; index++)
        {
            if (downloaded[index] != (byte)('A' + (index % 26)))
            {
                patternOk = false;
            }
        }

        bool bytesOk = bytes.ExitCode == 0 && bytes.StdOut.Contains("http_code=200", StringComparison.Ordinal) && patternOk;
        Console.WriteLine("curl /bytes/" + bodyBytes.ToString(CultureInfo.InvariantCulture) + ": exit=" + bytes.ExitCode.ToString(CultureInfo.InvariantCulture) + " result=" + bytes.StdOut.Trim() + " bodyLength=" + downloaded.Length.ToString(CultureInfo.InvariantCulture) + " pattern=" + patternOk + " -> " + (bytesOk ? "PASS" : "FAIL"));
        if (!string.IsNullOrWhiteSpace(bytes.StdErr))
        {
            Console.WriteLine("  curl stderr: " + bytes.StdErr.Trim());
        }

        if (healthOk && bytesOk)
        {
            await WaitForRelaysAsync(backend, counters, 2, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        }

        return healthOk && bytesOk;
    }

    private static async Task WaitForRelaysAsync(BackendHttpServer backend, RelayCounters counters, int expectedRequests, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            if (backend.RequestsServed >= expectedRequests && Volatile.Read(ref counters.Active) == 0)
            {
                await Task.Delay(100).ConfigureAwait(false);
                return;
            }

            await Task.Delay(50).ConfigureAwait(false);
        }
    }

    private static void EnsurePortFree(int port)
    {
        foreach (IPEndPoint endpoint in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners())
        {
            if (endpoint.Port == port)
            {
                throw new InvalidOperationException($"refusing to start: a kernel TCP listener is already bound on port {port.ToString(CultureInfo.InvariantCulture)} ({endpoint}). Choose another --port so the capture filter only owns the prototype target.");
            }
        }
    }

    private static async Task AcceptLoopAsync(TransparentTcpFrontEnd frontEnd, int backendPort, RelayCounters counters, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            FastTcpClient client;
            try
            {
                client = await frontEnd.Terminator.AcceptAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ChannelClosedException)
            {
                break;
            }

            Interlocked.Increment(ref counters.Started);
            Interlocked.Increment(ref counters.Active);
            _ = Task.Run(async () =>
            {
                try
                {
                    await RelayAsync(client, backendPort, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
                {
                    if (!cancellationToken.IsCancellationRequested)
                    {
                        Interlocked.Increment(ref counters.Failures);
                    }
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref counters.Failures);
                }
                finally
                {
                    Interlocked.Decrement(ref counters.Active);
                    Interlocked.Increment(ref counters.Completed);
                }
            }, CancellationToken.None);
        }
    }

    private static async Task RelayAsync(FastTcpClient client, int backendPort, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        CancellationToken token = timeout.Token;
        try
        {
            using TcpClient backend = new();
            await backend.ConnectAsync(IPAddress.Loopback, backendPort, token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), token).ConfigureAwait(false);
            NetworkStream backendStream = backend.GetStream();
            Stream clientStream = client.Stream;
            Task upstream = PumpAsync(clientStream, backendStream, _ =>
            {
                try
                {
                    backend.Client.Shutdown(SocketShutdown.Send);
                }
                catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
                {
                }

                return ValueTask.CompletedTask;
            }, token);
            Task downstream = PumpAsync(backendStream, clientStream, endingToken => ((FastTcpStream)clientStream).CompleteWritingAsync(endingToken), token);
            await Task.WhenAll(upstream, downstream).ConfigureAwait(false);
        }
        finally
        {
            await client.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task PumpAsync(Stream source, Stream destination, Func<CancellationToken, ValueTask> onEndOfStream, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[16384];
        while (true)
        {
            int read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }

        await onEndOfStream(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Minimal kernel-TCP HTTP/1.1 backend on loopback: explicit stand-in carrier boundary, not the FastTCP carrier.</summary>
    private sealed class BackendHttpServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _acceptLoop;
        private int _requests;

        public BackendHttpServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start(64);
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }

        public int RequestsServed => Volatile.Read(ref _requests);

        private async Task AcceptLoopAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException) when (_stop.IsCancellationRequested)
                {
                    break;
                }

                _ = Task.Run(() => ServeAsync(client));
            }
        }

        private async Task ServeAsync(TcpClient client)
        {
            try
            {
                using (client)
                {
                    NetworkStream stream = client.GetStream();
                    string? header = await ReadHeaderAsync(stream, _stop.Token).ConfigureAwait(false);
                    if (header is null)
                    {
                        return;
                    }

                    string requestLine = header.Split("\r\n", 2, StringSplitOptions.None)[0];
                    string[] parts = requestLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    string path = parts.Length >= 2 ? parts[1] : "/";
                    int query = path.IndexOf('?', StringComparison.Ordinal);
                    if (query >= 0)
                    {
                        path = path[..query];
                    }

                    string status;
                    string contentType;
                    byte[] body;
                    if (string.Equals(path, "/health", StringComparison.Ordinal))
                    {
                        status = "200 OK";
                        contentType = "text/plain; charset=utf-8";
                        body = "ok\n"u8.ToArray();
                    }
                    else if (path.StartsWith("/bytes/", StringComparison.Ordinal)
                        && int.TryParse(path["/bytes/".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out int count)
                        && count is >= 0 and <= 8 * 1024 * 1024)
                    {
                        status = "200 OK";
                        contentType = "application/octet-stream";
                        body = new byte[count];
                        for (int index = 0; index < body.Length; index++)
                        {
                            body[index] = (byte)('A' + (index % 26));
                        }
                    }
                    else
                    {
                        status = "404 Not Found";
                        contentType = "text/plain; charset=utf-8";
                        body = "not found\n"u8.ToArray();
                    }

                    string responseHeader = "HTTP/1.1 " + status + "\r\nContent-Type: " + contentType + "\r\nContent-Length: " + body.Length.ToString(CultureInfo.InvariantCulture) + "\r\nConnection: close\r\nX-Experimental-Backend: kernel-tcp-stand-in\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(responseHeader), _stop.Token).ConfigureAwait(false);
                    await stream.WriteAsync(body, _stop.Token).ConfigureAwait(false);
                    await stream.FlushAsync(_stop.Token).ConfigureAwait(false);
                    Interlocked.Increment(ref _requests);
                    try
                    {
                        client.Client.Shutdown(SocketShutdown.Send);
                    }
                    catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
                    {
                    }

                    try
                    {
                        byte[] drain = new byte[256];
                        await stream.ReadAsync(drain, _stop.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(2), _stop.Token).ConfigureAwait(false);
                    }
                    catch (Exception exception) when (exception is IOException or SocketException or TimeoutException or OperationCanceledException or ObjectDisposedException)
                    {
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
            {
            }
        }

        private static async Task<string?> ReadHeaderAsync(NetworkStream stream, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[16384];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    return null;
                }

                total += read;
                ReadOnlySpan<byte> span = buffer.AsSpan(0, total);
                if (span.IndexOf("\r\n\r\n"u8) >= 0)
                {
                    return Encoding.ASCII.GetString(span);
                }
            }

            return null;
        }

        public async ValueTask DisposeAsync()
        {
            _stop.Cancel();
            _listener.Stop();
            try
            {
                await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is OperationCanceledException or TimeoutException or ObjectDisposedException)
            {
            }

            _stop.Dispose();
        }
    }
}
