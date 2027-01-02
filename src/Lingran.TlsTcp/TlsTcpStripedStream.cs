using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading.Channels;
using Lingran.TunnelCore;

namespace Lingran.TlsTcp;

/// <summary>
/// Opt-in tuning for the number of parallel standard TLS 1.3 / kernel TCP carriers used by one logical T1 tunnel
/// session. Each carrier is an independent ordinary TCP connection with its own kernel congestion control and
/// TLS 1.3 record layer; no 0-RTT, no custom TCP header, no packet duplication. The default is one carrier:
/// A1 v2 evidence (1b7fbb55, 33 runs) showed that striping across 2/4/8 carriers did not beat a single TLS/TCP
/// connection at 120 ms with 1% or 5% loss, so more than one carrier is available only as an explicit opt-in.
/// LINGRAN_T1_AUTO_HB=1 (with LINGRAN_T1_INITIAL_PROBE_MBPS) can opt into high-bandwidth carriers from an initial probe; default off.
/// </summary>
internal static class TlsTcpCarrierTuning
{
    internal const string CarriersVariable = "LINGRAN_T1_CARRIERS";
    internal const int MinCarriers = 1;
    internal const int MaxCarriers = 8;
    internal const int DefaultCarriers = 1;

    internal static int Carriers() => Carriers(Environment.GetEnvironmentVariable);

    internal static int Carriers(Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        string? configured = environment(CarriersVariable)?.Trim();
        if (!string.IsNullOrEmpty(configured))
        {
            if (int.TryParse(configured, NumberStyles.None, CultureInfo.InvariantCulture, out int count)
                && count >= MinCarriers && count <= MaxCarriers)
            {
                return count;
            }
            Console.Error.WriteLine("t1-carrier-tuning: invalid " + CarriersVariable + " value; using default " + DefaultCarriers.ToString(CultureInfo.InvariantCulture) + ".");
            return DefaultCarriers;
        }
        // Opt-in initial-probe policy (off by default): high-bandwidth probes use HB carriers, low-bandwidth use N=1.
        TunnelLinkTuningDecision? auto = TunnelLinkTuningPolicy.Decide(environment, log: true);
        if (auto is not null) return auto.Carriers;
        return DefaultCarriers;
    }
}

/// <summary>Opt-in diagnostics for the striped multi-carrier path. Default off; only logs one summary line per stream when enabled.</summary>
internal static class TlsTcpStripeStatsTuning
{
    internal const string Variable = "LINGRAN_T1_STRIPE_STATS";

    internal static bool Enabled() => Enabled(Environment.GetEnvironmentVariable);

    internal static bool Enabled(Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        string? value = environment(Variable)?.Trim();
        return string.Equals(value, "1", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Wire preamble carried inside each carrier's TLS 1.3 channel before the striped byte stream starts.</summary>
internal static class TlsTcpBundleProtocol
{
    public const int PreambleLength = 24;
    public const byte LegacyStripedVersion = 1;
    public const byte RawSingleCarrierVersion = 2;
    public static ReadOnlySpan<byte> Magic => "LTB1"u8;

    public static byte[] EncodePreamble(int index, int count, ReadOnlySpan<byte> bundleId, byte version = LegacyStripedVersion)
    {
        if ((uint)index >= (uint)count || count < 1 || count > TlsTcpCarrierTuning.MaxCarriers || bundleId.Length != 16)
            throw new ArgumentOutOfRangeException(nameof(count));
        if (version != LegacyStripedVersion && version != RawSingleCarrierVersion)
            throw new ArgumentOutOfRangeException(nameof(version));
        // Version 2 is the raw single-carrier format: no 12-byte chunk header, mux writes go straight to TLS.
        if (version == RawSingleCarrierVersion && (index != 0 || count != 1))
            throw new ArgumentOutOfRangeException(nameof(count), "The raw single-carrier preamble requires index 0 and count 1.");
        byte[] preamble = new byte[PreambleLength];
        Magic.CopyTo(preamble);
        preamble[4] = version;
        preamble[5] = (byte)index;
        preamble[6] = (byte)count;
        preamble[7] = 0;
        bundleId.CopyTo(preamble.AsSpan(8, 16));
        return preamble;
    }

    public static bool TryDecodePreamble(ReadOnlySpan<byte> preamble, out int index, out int count, out Guid bundleId)
        => TryDecodePreamble(preamble, out index, out count, out bundleId, out _);

    public static bool TryDecodePreamble(ReadOnlySpan<byte> preamble, out int index, out int count, out Guid bundleId, out int version)
    {
        index = 0; count = 0; bundleId = Guid.Empty; version = 0;
        if (preamble.Length != PreambleLength || !preamble[..4].SequenceEqual(Magic)) return false;
        version = preamble[4];
        if ((version != LegacyStripedVersion && version != RawSingleCarrierVersion) || preamble[7] != 0) return false;
        index = preamble[5]; count = preamble[6];
        if (count < 1 || count > TlsTcpCarrierTuning.MaxCarriers || index >= count) return false;
        if (version == RawSingleCarrierVersion && (index != 0 || count != 1))
        {
            index = 0; count = 0; version = 0;
            return false;
        }
        bundleId = new Guid(preamble.Slice(8, 16));
        return true;
    }
}

/// <summary>Replays a few already-read bytes before an inner stream (used when the peer did not send a bundle preamble).</summary>
internal sealed class TlsTcpPrefixedStream : Stream
{
    private readonly Stream _inner;
    private readonly byte[] _prefix;
    private int _prefixOffset;

    public TlsTcpPrefixedStream(Stream inner, byte[] prefix)
    {
        _inner = inner;
        _prefix = prefix;
    }

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_prefixOffset < _prefix.Length && buffer.Length > 0)
        {
            int take = Math.Min(buffer.Length, _prefix.Length - _prefixOffset);
            _prefix.AsSpan(_prefixOffset, take).CopyTo(buffer.Span);
            _prefixOffset += take;
            return take;
        }
        return await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
    }

    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => _inner.WriteAsync(buffer, cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }

    public override ValueTask DisposeAsync() => _inner.DisposeAsync();
}

/// <summary>
/// Ordered, full-duplex byte stream striped across N independent standard TLS 1.3 carrier streams. Each carrier
/// already carries its own TLS record layer; this stream assigns one monotonically increasing sequence number to
/// every chunk, sends each chunk as exactly one TLS-sized record on one carrier (round-robin, skipping carriers
/// whose bounded queue is full), and reorders chunks on the receiving side with a bounded amount of buffered data
/// (bounded by the per-carrier queues plus kernel socket buffers). If any carrier fails the whole stream fails
/// closed: there is no silent fallback, no duplication and no second reliability domain.
/// </summary>
internal sealed class TlsTcpStripedStream : Stream, ITunnelCarrierHealth
{
    private const int ChunkHeaderSize = 12;
    private const int TlsRecordPlaintextMax = 16354;
    private const int MaxChunkPayload = TlsRecordPlaintextMax - ChunkHeaderSize;
    private const int PerCarrierQueueChunks = 64;

    private sealed class Carrier
    {
        public required int Index { get; init; }
        public required Stream Stream { get; init; }
        public required Action? Release { get; init; }
        public Channel<OutboundChunk> Queue { get; } = Channel.CreateBounded<OutboundChunk>(new BoundedChannelOptions(PerCarrierQueueChunks)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        public int Alive = 1;
    }

    private sealed class OutboundChunk
    {
        public long Sequence;
        public required byte[] Frame;
        public int Length;
        public int Returned;
        public readonly TaskCompletionSource Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
    private readonly record struct InboundChunk(byte[] Buffer, int Length);

    private sealed class Statistics
    {
        public readonly int Count;
        public readonly long[] QueueDepth;
        public readonly long[] MaxQueue;
        public readonly long[] SkipFull;
        public readonly long[] SentChunks;
        public readonly long[] SentBytes;
        public readonly long[] RecvChunks;
        public readonly long[] RecvBytes;
        public readonly long[] MaxSeqLead;
        public long ReorderStalls;
        public double ReorderWaitMilliseconds;
        public long ReorderDepth;
        public long PendingReorderBytes;
        public long MaxReorderDepth;
        public long MaxReorderBytes;
        public long MaxSeqLeadOverall;
        public bool Reordering;
        public long ReorderStartTicks;

        public Statistics(int count)
        {
            Count = count;
            QueueDepth = new long[count]; MaxQueue = new long[count]; SkipFull = new long[count];
            SentChunks = new long[count]; SentBytes = new long[count];
            RecvChunks = new long[count]; RecvBytes = new long[count]; MaxSeqLead = new long[count];
        }

        private static string Join(long[] values) => string.Join(",", values.Select(static value => value.ToString(CultureInfo.InvariantCulture)));

        private string FormatBody()
        {
            return "carriers=" + Count.ToString(CultureInfo.InvariantCulture)
                + " sentChunks=[" + Join(SentChunks) + "] sentBytes=[" + Join(SentBytes) + "]"
                + " maxQueue=[" + Join(MaxQueue) + "] skipFull=[" + Join(SkipFull) + "]"
                + " recvChunks=[" + Join(RecvChunks) + "] recvBytes=[" + Join(RecvBytes) + "]"
                + " recvMaxSeqLead=[" + Join(MaxSeqLead) + "]"
                + " reorderStalls=" + ReorderStalls.ToString(CultureInfo.InvariantCulture)
                + " reorderWaitMs=" + ReorderWaitMilliseconds.ToString("F1", CultureInfo.InvariantCulture)
                + " maxReorderDepth=" + MaxReorderDepth.ToString(CultureInfo.InvariantCulture)
                + " maxReorderBytes=" + MaxReorderBytes.ToString(CultureInfo.InvariantCulture)
                + " maxSeqLead=" + MaxSeqLeadOverall.ToString(CultureInfo.InvariantCulture);
        }

        public string Format() => "t1-stripe-stats: " + FormatBody();

        public string FormatSnapshot(long elapsedMilliseconds)
        {
            return "t1-stripe-stats-snapshot: elapsedMs=" + elapsedMilliseconds.ToString(CultureInfo.InvariantCulture)
                + " " + FormatBody();
        }
    }

    private readonly Carrier[] _carriers;
    private readonly Action? _onDispose;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly object _gate = new();
    private readonly Dictionary<long, InboundChunk> _reorder = new();
    private readonly List<OutboundChunk> _inflight = new();
    private readonly Channel<InboundChunk> _delivery = Channel.CreateUnbounded<InboundChunk>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
    private readonly Channel<byte> _space = Channel.CreateUnbounded<byte>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
    private readonly Task[] _loops;
    private readonly Statistics? _stats;
    private readonly long _statsStartTimestamp;
    private readonly Task? _statsLoop;
    private readonly object _statsGate = new();
    private int _statsLogged;
    private string? _lastStats;
    private string? _lastStatsSnapshot;
    private long _nextSequence;
    private long _nextDeliverSequence;
    private int _nextCarrier;
    private Exception? _fault;
    private int _disposed;
    private int _cleaned;
    private byte[]? _currentRead;
    private int _currentReadOffset;
    private int _currentReadRemaining;

    public TlsTcpStripedStream(IReadOnlyList<(Stream Stream, Action? Release)> carriers, Action? onDispose = null, bool? collectStats = null)
    {
        if (carriers.Count == 0) throw new ArgumentException("At least one carrier is required.", nameof(carriers));
        _carriers = carriers.Select(static (c, index) => new Carrier { Index = index, Stream = c.Stream, Release = c.Release }).ToArray();
        _onDispose = onDispose;
        _stats = (collectStats ?? TlsTcpStripeStatsTuning.Enabled()) ? new Statistics(_carriers.Length) : null;
        if (_stats is not null)
        {
            _statsStartTimestamp = Stopwatch.GetTimestamp();
            _statsLoop = Task.Run(() => RunStatsSnapshotLoopAsync(_cts.Token));
        }
        var loops = new List<Task>(_carriers.Length * 2);
        foreach (Carrier carrier in _carriers)
        {
            // These are long-lived per-carrier pumps. Start each on its own dedicated thread: the native
            // OpenSSL backend performs blocking SSL_read/SSL_write on the pump loop, so starting the reader
            // inline here would block the constructor in the first ReadAsync (before TS1Q admission could run)
            // and could also starve the shared thread pool for multi-carrier sessions. This is one long-running
            // task per pump for the stream lifetime, not a per-I/O thread-pool work item.
            loops.Add(Task.Factory.StartNew(static state =>
            {
                var (owner, carrier, writer) = ((TlsTcpStripedStream Owner, Carrier Carrier, bool Writer))state!;
                return writer ? owner.RunWriterAsync(carrier, owner._cts.Token) : owner.RunReaderAsync(carrier, owner._cts.Token);
            }, (this, carrier, true), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap());
            loops.Add(Task.Factory.StartNew(static state =>
            {
                var (owner, carrier, writer) = ((TlsTcpStripedStream Owner, Carrier Carrier, bool Writer))state!;
                return writer ? owner.RunWriterAsync(carrier, owner._cts.Token) : owner.RunReaderAsync(carrier, owner._cts.Token);
            }, (this, carrier, false), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap());
        }
        _loops = loops.ToArray();
    }

    public int CarrierCount => _carriers.Length;
    internal string? LastStripeStats => Volatile.Read(ref _lastStats);
    internal string? LastStripeStatsSnapshot => Volatile.Read(ref _lastStatsSnapshot);

    /// <summary>
    /// Opt-in diagnostics only: emit cumulative counters periodically while the stream is alive, so teardown races
    /// or process kill cannot erase the evidence needed to distinguish kernel TCP stalls from stripe reordering.
    /// The final summary line is still emitted once at cleanup.
    /// </summary>
    private async Task RunStatsSnapshotLoopAsync(CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500), token).ConfigureAwait(false);
                WriteStatsSnapshot();
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
    }

    private void WriteStatsSnapshot()
    {
        if (_stats is null) return;
        string text;
        lock (_statsGate)
        {
            long elapsedMilliseconds = (long)Stopwatch.GetElapsedTime(_statsStartTimestamp).TotalMilliseconds;
            text = _stats.FormatSnapshot(elapsedMilliseconds);
        }
        Volatile.Write(ref _lastStatsSnapshot, text);
        try { Console.Error.WriteLine(text); } catch (Exception) { }
    }
    public long ReorderStallCount
    {
        get
        {
            if (_stats is null) return 0;
            lock (_statsGate) return _stats.ReorderStalls;
        }
    }

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    private async Task RunWriterAsync(Carrier carrier, CancellationToken token)
    {
        try
        {
            while (await carrier.Queue.Reader.WaitToReadAsync(token).ConfigureAwait(false))
            {
                while (carrier.Queue.Reader.TryRead(out OutboundChunk? chunk))
                {
                    if (chunk is null) continue;
                    if (_stats is not null)
                    {
                        lock (_statsGate) { if (_stats.QueueDepth[carrier.Index] > 0) _stats.QueueDepth[carrier.Index]--; }
                    }
                    _space.Writer.TryWrite(0);
                    try
                    {
                        await carrier.Stream.WriteAsync(chunk.Frame.AsMemory(0, chunk.Length), token).ConfigureAwait(false);
                        if (_stats is not null)
                        {
                            lock (_statsGate)
                            {
                                _stats.SentChunks[carrier.Index]++;
                                _stats.SentBytes[carrier.Index] += chunk.Length;
                            }
                        }
                        chunk.Completion.TrySetResult();
                    }
                    catch (Exception exception)
                    {
                        chunk.Completion.TrySetException(exception);
                        throw;
                    }
                    finally
                    {
                        ReleaseChunkBuffer(chunk);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            Fault(new IOException("A striped TLS carrier write failed.", exception));
        }
    }

    private async Task RunReaderAsync(Carrier carrier, CancellationToken token)
    {
        byte[] header = new byte[ChunkHeaderSize];
        try
        {
            while (true)
            {
                await ReadExactlyAsync(carrier.Stream, header, token).ConfigureAwait(false);
                long sequence = BinaryPrimitives.ReadInt64BigEndian(header);
                int length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(8, 4));
                if (length <= 0 || length > MaxChunkPayload)
                    throw new IOException("A striped TLS carrier chunk length is invalid.");
                byte[] payload = ArrayPool<byte>.Shared.Rent(length);
                try
                {
                    await ReadExactlyAsync(carrier.Stream, payload.AsMemory(0, length), token).ConfigureAwait(false);
                }
                catch
                {
                    ArrayPool<byte>.Shared.Return(payload);
                    throw;
                }
                Deliver(carrier.Index, sequence, payload, length);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            Fault(new IOException("A striped TLS carrier closed or failed.", exception));
        }
    }

    private static async ValueTask ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken token)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], token).ConfigureAwait(false);
            if (read <= 0) throw new EndOfStreamException("The carrier stream ended.");
            offset += read;
        }
    }

    private void Deliver(int carrierIndex, long sequence, byte[] payload, int length)
    {
        bool accepted = false;
        lock (_gate)
        {
            if (_fault is null && Volatile.Read(ref _disposed) == 0)
            {
                if (sequence < _nextDeliverSequence || _reorder.ContainsKey(sequence))
                {
                    // Duplicate or already delivered chunk: drop defensively.
                }
                else
                {
                    long expected = _nextDeliverSequence;
                    _reorder.Add(sequence, new InboundChunk(payload, length));
                    accepted = true;
                    int removedCount = 0;
                    long removedBytes = 0;
                    while (_reorder.Remove(_nextDeliverSequence, out InboundChunk next))
                    {
                        _delivery.Writer.TryWrite(next);
                        _nextDeliverSequence++;
                        removedCount++;
                        removedBytes += next.Length + ChunkHeaderSize;
                    }
                    if (_stats is not null)
                    {
                        lock (_statsGate)
                        {
                            Statistics stats = _stats;
                            long wireBytes = length + ChunkHeaderSize;
                            stats.RecvChunks[carrierIndex]++;
                            stats.RecvBytes[carrierIndex] += wireBytes;
                            long lead = sequence - expected;
                            if (lead > stats.MaxSeqLead[carrierIndex]) stats.MaxSeqLead[carrierIndex] = lead;
                            if (lead > stats.MaxSeqLeadOverall) stats.MaxSeqLeadOverall = lead;
                            stats.PendingReorderBytes += wireBytes - removedBytes;
                            stats.ReorderDepth = _reorder.Count;
                            if (stats.ReorderDepth > stats.MaxReorderDepth) stats.MaxReorderDepth = stats.ReorderDepth;
                            if (stats.PendingReorderBytes > stats.MaxReorderBytes) stats.MaxReorderBytes = stats.PendingReorderBytes;
                            if (stats.ReorderDepth > 0)
                            {
                                if (!stats.Reordering)
                                {
                                    stats.Reordering = true;
                                    stats.ReorderStalls++;
                                    stats.ReorderStartTicks = Stopwatch.GetTimestamp();
                                }
                            }
                            else if (stats.Reordering)
                            {
                                stats.ReorderWaitMilliseconds += Stopwatch.GetElapsedTime(stats.ReorderStartTicks).TotalMilliseconds;
                                stats.Reordering = false;
                            }
                            _ = removedCount;
                        }
                    }
                }
            }
        }
        if (!accepted) ArrayPool<byte>.Shared.Return(payload);
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty) return;
        ThrowIfFaulted();
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (buffer.Length <= MaxChunkPayload)
            {
                // Single-chunk fast path: every DATA frame written by the mux is already sized to fit here.
                OutboundChunk chunk = CreateChunk(buffer);
                lock (_gate) _inflight.Add(chunk);
                try { await EnqueueAsync(chunk, cancellationToken).ConfigureAwait(false); }
                catch
                {
                    lock (_gate) _inflight.Remove(chunk);
                    ReleaseChunkBuffer(chunk);
                    throw;
                }
                await chunk.Completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                lock (_gate) _inflight.Remove(chunk);
            }
            else
            {
                int offset = 0;
                var chunks = new List<OutboundChunk>();
                while (offset < buffer.Length)
                {
                    ThrowIfFaulted();
                    int take = Math.Min(MaxChunkPayload, buffer.Length - offset);
                    OutboundChunk chunk = CreateChunk(buffer.Slice(offset, take));
                    offset += take;
                    lock (_gate) _inflight.Add(chunk);
                    try { await EnqueueAsync(chunk, cancellationToken).ConfigureAwait(false); }
                    catch
                    {
                        lock (_gate) _inflight.Remove(chunk);
                        ReleaseChunkBuffer(chunk);
                        throw;
                    }
                    chunks.Add(chunk);
                }
                var pending = new Task[chunks.Count];
                for (int i = 0; i < pending.Length; i++) pending[i] = chunks[i].Completion.Task;
                await Task.WhenAll(pending).WaitAsync(cancellationToken).ConfigureAwait(false);
                lock (_gate)
                {
                    foreach (OutboundChunk chunk in chunks) _inflight.Remove(chunk);
                }
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private OutboundChunk CreateChunk(ReadOnlyMemory<byte> payload)
    {
        long sequence = _nextSequence++;
        int length = ChunkHeaderSize + payload.Length;
        // Reuse pooled buffers on the high-bandwidth striped path: every 16 KiB record used to allocate a fresh
        // 16 KiB array (~125 MB/s at 1 Gbps), putting pure GC pressure on both endpoints of the upload direction.
        byte[] frame = ArrayPool<byte>.Shared.Rent(length);
        BinaryPrimitives.WriteInt64BigEndian(frame, sequence);
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(8, 4), payload.Length);
        payload.CopyTo(frame.AsMemory(ChunkHeaderSize, payload.Length));
        return new OutboundChunk { Sequence = sequence, Frame = frame, Length = length };
    }

    private static void ReleaseChunkBuffer(OutboundChunk chunk)
    {
        if (Interlocked.Exchange(ref chunk.Returned, 1) == 0)
            ArrayPool<byte>.Shared.Return(chunk.Frame);
    }

    private async ValueTask EnqueueAsync(OutboundChunk chunk, CancellationToken token)
    {
        while (true)
        {
            ThrowIfFaulted();
            int n = _carriers.Length;
            int start = Volatile.Read(ref _nextCarrier);
            for (int i = 0; i < n; i++)
            {
                int index = (start + i) % n;
                Carrier carrier = _carriers[index];
                if (Volatile.Read(ref carrier.Alive) != 0 && carrier.Queue.Writer.TryWrite(chunk))
                {
                    if (_stats is not null)
                    {
                        lock (_statsGate)
                        {
                            _stats.QueueDepth[index]++;
                            if (_stats.QueueDepth[index] > _stats.MaxQueue[index]) _stats.MaxQueue[index] = _stats.QueueDepth[index];
                        }
                    }
                    Volatile.Write(ref _nextCarrier, (index + 1) % n);
                    return;
                }
                if (_stats is not null && Volatile.Read(ref carrier.Alive) != 0)
                {
                    lock (_statsGate) { _stats.SkipFull[index]++; }
                }
            }
            bool signaled = await _space.Reader.WaitToReadAsync(token).ConfigureAwait(false);
            while (_space.Reader.TryRead(out _)) { }
            if (!signaled) ThrowIfFaulted();
        }
    }

    private void ThrowIfFaulted()
    {
        Exception? fault;
        lock (_gate) fault = _fault;
        if (fault is not null) throw new IOException("The striped TLS transport failed.", fault);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
    }

    private void Fault(Exception exception)
    {
        bool first = false;
        List<OutboundChunk> pending;
        lock (_gate)
        {
            if (_fault is null && Volatile.Read(ref _disposed) == 0)
            {
                _fault = exception;
                first = true;
            }
            pending = _inflight.ToList();
            _inflight.Clear();
            _delivery.Writer.TryComplete();
            _space.Writer.TryComplete();
        }
        foreach (OutboundChunk chunk in pending) chunk.Completion.TrySetException(exception);
        if (!first) return;
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        foreach (Carrier carrier in _carriers)
        {
            Volatile.Write(ref carrier.Alive, 0);
            carrier.Queue.Writer.TryComplete();
        }
        CleanupCarriers();
    }

    private void CleanupCarriers()
    {
        if (Interlocked.Exchange(ref _cleaned, 1) != 0) return;
        foreach (Carrier carrier in _carriers)
        {
            // Frames still queued when the stream faults or closes are never written; return their pooled buffers
            // here. A frame dequeued concurrently is owned by its writer, whose finally block returns it exactly once.
            while (carrier.Queue.Reader.TryRead(out OutboundChunk? pending))
            {
                if (pending is not null) ReleaseChunkBuffer(pending);
            }
            try { carrier.Release?.Invoke(); } catch (Exception) { }
            try { carrier.Stream.Dispose(); } catch (Exception) { }
        }
        try { _onDispose?.Invoke(); } catch (Exception) { }
        LogStatsOnce();
    }

    private void LogStatsOnce()
    {
        if (_stats is null || Interlocked.Exchange(ref _statsLogged, 1) != 0) return;
        string text;
        lock (_statsGate)
        {
            if (_stats.Reordering)
            {
                _stats.ReorderWaitMilliseconds += Stopwatch.GetElapsedTime(_stats.ReorderStartTicks).TotalMilliseconds;
                _stats.Reordering = false;
            }
            text = _stats.Format();
        }
        Volatile.Write(ref _lastStats, text);
        Console.Error.WriteLine(text);
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty) return 0;
        while (true)
        {
            if (_currentReadRemaining > 0)
            {
                int take = Math.Min(buffer.Length, _currentReadRemaining);
                _currentRead!.AsSpan(_currentReadOffset, take).CopyTo(buffer.Span);
                _currentReadOffset += take;
                _currentReadRemaining -= take;
                if (_currentReadRemaining == 0)
                {
                    ArrayPool<byte>.Shared.Return(_currentRead!);
                    _currentRead = null;
                }
                return take;
            }
            bool available = await _delivery.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false);
            if (!available)
            {
                ThrowIfFaulted();
                return 0;
            }
            if (_delivery.Reader.TryRead(out InboundChunk chunk))
            {
                _currentRead = chunk.Buffer;
                _currentReadOffset = 0;
                _currentReadRemaining = chunk.Length;
            }
        }
    }

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    private void Shutdown()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        List<OutboundChunk> pending;
        lock (_gate)
        {
            pending = _inflight.ToList();
            _inflight.Clear();
            _delivery.Writer.TryComplete();
            _space.Writer.TryComplete();
        }
        foreach (OutboundChunk chunk in pending) chunk.Completion.TrySetException(new IOException("The striped TLS transport was closed."));
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        foreach (Carrier carrier in _carriers)
        {
            Volatile.Write(ref carrier.Alive, 0);
            carrier.Queue.Writer.TryComplete();
        }
        CleanupCarriers();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) Shutdown();
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        Shutdown();
        try { await Task.WhenAll(_loops).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
        if (_statsLoop is not null)
        {
            try { await _statsLoop.WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false); } catch (Exception) { }
        }
        _cts.Dispose();
        GC.SuppressFinalize(this);
    }
}
