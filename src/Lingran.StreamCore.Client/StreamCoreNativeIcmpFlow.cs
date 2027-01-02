using System.Buffers;
using System.Buffers.Binary;
using System.Net.Sockets;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore.Security;

namespace Lingran.StreamCore.Client;

/// <summary>
/// One native ICMP/ICMPv6 echo association. Each echo request is a single encrypted LRUD datagram carrying an
/// eight-byte request tag followed by the user payload; the exit echoes the complete payload, so replies match
/// their request by tag even when several echoes are pending concurrently.
/// </summary>
internal sealed class StreamCoreNativeIcmpFlow : StreamCoreNativeDatagramTransport, IEntryIcmpFlow
{
    internal const int TagBytes = 8;
    internal const int MaxEchoPayloadBytes = UdpAssociationProtocol.MaxPlaintextPayloadBytes - TagBytes;
    private readonly TimeSpan _echoTimeout;
    private readonly int _maxPending;
    private readonly object _pendingGate = new();
    private readonly Dictionary<ulong, TaskCompletionSource<ReadOnlyMemory<byte>?>> _pending = new();
    private ulong _tagCounter;

    internal StreamCoreNativeIcmpFlow(
        StreamCoreTlsSession controlSession,
        Socket dataSocket,
        ulong associationId,
        byte[] clientToServerKey,
        byte[] serverToClientKey,
        StreamCoreDatagramTelemetry telemetry,
        TimeSpan echoTimeout,
        int maxPendingEchoes,
        int sendQueueCapacity,
        bool dropNewest)
        : base(controlSession, dataSocket, associationId, clientToServerKey, serverToClientKey, telemetry, sendQueueCapacity, dropNewest)
    {
        _echoTimeout = echoTimeout;
        _maxPending = maxPendingEchoes;
        Start();
    }

    public async ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        if (payload.Length > MaxEchoPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), $"The ICMP echo payload exceeds the native association payload limit ({MaxEchoPayloadBytes} bytes).");
        var completion = new TaskCompletionSource<ReadOnlyMemory<byte>?>(TaskCreationOptions.RunContinuationsAsynchronously);
        ulong tag;
        lock (_pendingGate)
        {
            if (IsCompleted)
                throw new IOException("The ICMP association is closed.");
            if (_pending.Count >= _maxPending)
            {
                Telemetry.DroppedEchoQueueFull();
                throw new IOException("Too many ICMP echo requests are pending on this association.");
            }
            do
            {
                tag = ++_tagCounter;
            } while (tag == 0 || _pending.ContainsKey(tag));
            _pending.Add(tag, completion);
            Telemetry.EchoRequested();
        }
        byte[] plaintext = ArrayPool<byte>.Shared.Rent(TagBytes + payload.Length);
        try
        {
            BinaryPrimitives.WriteUInt64BigEndian(plaintext.AsSpan(0, TagBytes), tag);
            payload.Span.CopyTo(plaintext.AsSpan(TagBytes));
            await SendPayloadAsync(plaintext.AsMemory(0, TagBytes + payload.Length), cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            RemovePending(tag, completion);
            throw;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(plaintext);
        }
        try
        {
            return await completion.Task.WaitAsync(_echoTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            if (RemovePending(tag, completion)) Telemetry.EchoTimedOut();
            return null;
        }
        catch (OperationCanceledException)
        {
            RemovePending(tag, completion);
            throw;
        }
    }

    private bool RemovePending(ulong tag, TaskCompletionSource<ReadOnlyMemory<byte>?> completion)
    {
        lock (_pendingGate)
        {
            if (_pending.TryGetValue(tag, out TaskCompletionSource<ReadOnlyMemory<byte>?>? existing) && ReferenceEquals(existing, completion))
            {
                _pending.Remove(tag);
                return true;
            }
            return false;
        }
    }

    protected override void OnPayload(byte[] plaintext, int length)
    {
        if (length < TagBytes)
        {
            Telemetry.DroppedMalformed();
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        ulong tag = BinaryPrimitives.ReadUInt64BigEndian(plaintext.AsSpan(0, TagBytes));
        TaskCompletionSource<ReadOnlyMemory<byte>?>? completion = null;
        lock (_pendingGate)
        {
            if (_pending.TryGetValue(tag, out completion))
                _pending.Remove(tag);
        }
        if (completion is null)
        {
            Telemetry.DroppedUnmatchedReply();
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        byte[] reply = length == TagBytes ? [] : plaintext.AsSpan(TagBytes, length - TagBytes).ToArray();
        ArrayPool<byte>.Shared.Return(plaintext);
        Telemetry.EchoReplied();
        completion.TrySetResult(reply);
    }

    protected override void OnCompleted()
    {
        List<TaskCompletionSource<ReadOnlyMemory<byte>?>>? waiters = null;
        lock (_pendingGate)
        {
            if (_pending.Count > 0)
            {
                waiters = new List<TaskCompletionSource<ReadOnlyMemory<byte>?>>(_pending.Values);
                _pending.Clear();
            }
        }
        if (waiters is null) return;
        foreach (TaskCompletionSource<ReadOnlyMemory<byte>?> waiter in waiters)
            waiter.TrySetResult(default);
    }
}