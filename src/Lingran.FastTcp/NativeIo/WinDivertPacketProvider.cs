using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using Lingran.FastTcp.WinDivert;

namespace Lingran.FastTcp.NativeIo;

/// <summary>Options for the WinDivert provider. DllPath may be WinDivert.dll or its directory (the FastTCP factory resolves the bundled supply when none is configured).</summary>
public sealed class WinDivertPacketProviderOptions
{
    public string DllPath { get; init; } = "";
    public string Filter { get; init; } = "";
    public short Priority { get; init; }
    public ulong Flags { get; init; }
    public int Layer { get; init; } = WinDivertAddress.LayerNetwork;
    public bool ValidateOfficialSupply { get; init; } = true;
    public int QueueCapacity { get; init; } = 1024;
}

/// <summary>
/// Windows raw L3 packet provider over the existing P/Invoke WinDivertHandle (official WinDivert 2.2.2 DLL loaded
/// by explicit path/directory, WinDivertOpen/Recv/Send/Shutdown/Close). Supplying ValidateOfficialSupply=true
/// (default) validates the pinned official DLL/driver SHA-256 digests and driver Authenticode before loading; the
/// unmodified official files ship with Windows x64 archives. An elevated Administrator token is required and missing
/// privilege fails closed with the real Win32 error. Receive uses one background WinDivertRecv thread and a bounded
/// packet queue; ReceiveBatch drains queued packets into caller buffers. SendBatch serially injects each packet
/// (WinDivert has no vectored send call).
/// </summary>
public sealed class WinDivertPacketProvider : INativePacketProvider
{
    private readonly WinDivertPacketProviderOptions _options;
    private readonly WinDivertHandle _handle;
    private readonly Queue<QueuedPacket> _queue = new();
    private readonly object _queueGate = new();
    private readonly object _sendGate = new();
    private readonly Thread _readerThread;
    private readonly int _queueCapacity;
    private ExceptionDispatchInfo? _readerError;
    private volatile bool _stopping;
    private int _disposed;

    public const int MaxPacketBytes = 65535;

    private readonly record struct QueuedPacket(byte[] Buffer, int Length, WinDivertAddress Address);

    public WinDivertPacketProvider(WinDivertPacketProviderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("WinDivertPacketProvider requires Windows; nothing was opened on this host.");
        }

        if (!Environment.Is64BitProcess)
        {
            throw new PlatformNotSupportedException("WinDivertPacketProvider currently supports x64 processes only (WINDIVERT_ADDRESS layout).");
        }

        if (string.IsNullOrWhiteSpace(options.Filter)) throw new ArgumentException("WinDivert filter is required.", nameof(options));
        if (options.Layer != WinDivertAddress.LayerNetwork) throw new ArgumentException("WinDivertPacketProvider supports WINDIVERT_LAYER_NETWORK raw IP packets only.", nameof(options));
        if (options.QueueCapacity is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(options), options.QueueCapacity, "QueueCapacity must be between 1 and 65536.");
        if (string.IsNullOrWhiteSpace(options.DllPath)) throw new ArgumentException("WinDivert.dll path or its directory is required.", nameof(options));

        _options = options;
        _queueCapacity = options.QueueCapacity;
        string directory = ResolveDllDirectory(options.DllPath);
        DllDirectory = directory;
        if (options.ValidateOfficialSupply)
        {
            WinDivertSupply.ValidateDirectory(directory);
        }
        else if (!File.Exists(Path.Combine(directory, "WinDivert.dll")))
        {
            throw new WinDivertException(2, "WinDivert.dll was not found at '" + Path.Combine(directory, "WinDivert.dll") + "'.");
        }

        _handle = new WinDivertHandle(directory, options.Filter, options.Priority, options.Flags, options.Layer);
        _readerThread = new Thread(ReceiveLoop)
        {
            IsBackground = true,
            Name = "Lingran.FastTcp.NativeIo.WinDivert.Receive",
        };
        try
        {
            _readerThread.Start();
        }
        catch
        {
            _handle.Dispose();
            throw;
        }
    }

    public string Name => "windivert";
    public string DllDirectory { get; private set; } = "";
    public NativePacketProviderCapabilities Capabilities => NativePacketProviderCapabilities.Layer3
        | NativePacketProviderCapabilities.Ipv4
        | NativePacketProviderCapabilities.Ipv6
        | NativePacketProviderCapabilities.BatchReceive
        | NativePacketProviderCapabilities.BatchSend
        | NativePacketProviderCapabilities.LoopbackMetadata
        | NativePacketProviderCapabilities.RequiresElevation;
    int INativePacketProvider.MaxPacketBytes => MaxPacketBytes;

    /// <summary>Resolves either an explicit WinDivert.dll path or a directory containing WinDivert.dll.</summary>
    public static string ResolveDllDirectory(string dllPathOrDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dllPathOrDirectory);
        string full = Path.GetFullPath(dllPathOrDirectory);
        if (Directory.Exists(full)) return full;
        if (File.Exists(full))
        {
            string? directory = Path.GetDirectoryName(full);
            if (string.IsNullOrEmpty(directory)) throw new IOException("Cannot determine the directory of '" + full + "'.");
            return directory;
        }

        if (full.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {
            throw new FileNotFoundException("WinDivert DLL path was not found.", full);
        }

        throw new DirectoryNotFoundException("WinDivert directory was not found: '" + full + "'.");
    }

    public int ReceiveBatch(Span<NativePacketBuffer> destination, int timeoutMilliseconds, CancellationToken cancellationToken = default)
    {
        if (timeoutMilliseconds < -1) throw new ArgumentOutOfRangeException(nameof(timeoutMilliseconds), timeoutMilliseconds, "timeoutMilliseconds must be -1 (block), 0 (poll) or positive.");
        if (destination.Length == 0) return 0;
        for (int index = 0; index < destination.Length; index++)
        {
            if (destination[index].Storage.Length == 0)
            {
                throw new ArgumentException("Every receive buffer must have non-empty Storage.", nameof(destination));
            }
        }

        Stopwatch? elapsed = timeoutMilliseconds < 0 ? null : Stopwatch.StartNew();
        lock (_queueGate)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (_queue.Count > 0) break;
                if (_readerError is not null) _readerError.Throw();
                if (_stopping || Volatile.Read(ref _disposed) != 0) return 0;

                int wait = 50;
                if (elapsed is not null)
                {
                    int remaining = timeoutMilliseconds - (int)elapsed.ElapsedMilliseconds;
                    if (remaining <= 0) return 0;
                    wait = Math.Min(wait, remaining);
                }

                Monitor.Wait(_queueGate, wait);
            }

            int received = 0;
            try
            {
                while (received < destination.Length && _queue.Count > 0)
                {
                    QueuedPacket packet = _queue.Dequeue();
                    NativePacketBuffer buffer = destination[received];
                    int copied = Math.Min(packet.Length, buffer.Storage.Length);
                    packet.Buffer.AsSpan(0, copied).CopyTo(buffer.Storage.Span);
                    buffer.Length = copied;
                    WinDivertAddress address = packet.Address;
                    buffer.Metadata = new NativePacketMetadata
                    {
                        Loopback = address.Loopback,
                        Outbound = address.Outbound,
                        IsIpv6 = address.Ipv6,
                        Truncated = copied < packet.Length,
                        InterfaceIndex = address.IfIdx,
                        OriginalLength = packet.Length,
                        ProviderTimestamp = address.Timestamp,
                        ProviderFlags = address.Flags,
                    };
                    destination[received] = buffer;
                    ArrayPool<byte>.Shared.Return(packet.Buffer);
                    received++;
                }
            }
            finally
            {
                Monitor.PulseAll(_queueGate);
            }

            return received;
        }
    }

    public int SendBatch(ReadOnlySpan<NativePacketView> packets, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (packets.Length == 0) return 0;
        lock (_sendGate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            for (int index = 0; index < packets.Length; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                NativePacketView packet = packets[index];
                if (packet.Data.IsEmpty) throw new ArgumentException("A packet must not be empty.", nameof(packets));
                if (packet.Data.Length > MaxPacketBytes) throw new ArgumentException($"A WinDivert packet must not exceed {MaxPacketBytes} bytes.", nameof(packets));
                bool ipv6 = packet.Metadata.IsIpv6 || (packet.Data.Span[0] >> 4) == 6;
                WinDivertAddress address = WinDivertAddress.CreateInjectedReply(packet.Metadata.Loopback, ipv6);
                if (!_handle.TrySend(packet.Data, address, out int error))
                {
                    throw new WinDivertException(error, $"WinDivertSend failed with Win32 error {error} ({new Win32Exception(error).Message}).");
                }
            }

            return packets.Length;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _stopping = true;
        lock (_queueGate)
        {
            Monitor.PulseAll(_queueGate);
        }

        try
        {
            lock (_sendGate)
            {
                _handle.Shutdown(WinDivertAddress.ShutdownBoth);
            }
        }
        catch (ObjectDisposedException)
        {
        }

        if (Thread.CurrentThread != _readerThread)
        {
            _ = _readerThread.Join(TimeSpan.FromSeconds(5));
        }

        lock (_sendGate)
        {
            _handle.Dispose();
        }

        lock (_queueGate)
        {
            while (_queue.Count > 0)
            {
                ArrayPool<byte>.Shared.Return(_queue.Dequeue().Buffer);
            }

            Monitor.PulseAll(_queueGate);
        }
    }

    private void ReceiveLoop()
    {
        byte[] buffer = new byte[MaxPacketBytes];
        try
        {
            while (!_stopping)
            {
                if (!_handle.TryReceive(buffer, out int length, out WinDivertAddress address, out int error))
                {
                    if (_stopping) break;
                    throw new WinDivertException(error, $"WinDivertRecv failed with Win32 error {error} ({new Win32Exception(error).Message}).");
                }

                if (length <= 0 || length > buffer.Length) continue;
                byte[] copy = ArrayPool<byte>.Shared.Rent(length);
                Buffer.BlockCopy(buffer, 0, copy, 0, length);
                lock (_queueGate)
                {
                    while (_queue.Count >= _queueCapacity && !_stopping)
                    {
                        Monitor.Wait(_queueGate, 50);
                    }

                    if (_stopping)
                    {
                        ArrayPool<byte>.Shared.Return(copy);
                        break;
                    }

                    _queue.Enqueue(new QueuedPacket(copy, length, address));
                    Monitor.PulseAll(_queueGate);
                }
            }
        }
        catch (Exception exception)
        {
            lock (_queueGate)
            {
                _readerError = ExceptionDispatchInfo.Capture(exception);
                Monitor.PulseAll(_queueGate);
            }
        }
    }
}