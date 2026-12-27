using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// Plain fake-TCP ingress for a latest relay. Every admitted flow is one raw fake-TCP carrier
/// attached directly to Transport; the numeric port matches the UDP listener so automatic
/// carrier selection can reach either wire at the same relay endpoint. Cap312 push suppression
/// is enabled before the flow is published to the server.
/// </summary>
internal sealed class RelayFakeTcpCarrierFront : IAsyncDisposable
{
    private readonly FakeTcpDatagramCarrierListener _listener;
    private readonly UdpTransportServer _server;
    private readonly byte[] _psk;
    private readonly FakeTcpSynGate _synGate;
    private readonly CancellationTokenSource _stop = new();
    private Task? _acceptTask;
    private int _disposed;

    public RelayFakeTcpCarrierFront(IPEndPoint listen, UdpTransportServer server, ReadOnlyMemory<byte> psk,
        ulong offeredCapabilities, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(server);
        if (psk.Length != 32) throw new ArgumentException("PSK must be 32 bytes", nameof(psk));
        if (listen.Port is < 1 or > 65535) throw new ArgumentException("fake-TCP listen port must be 1..65535", nameof(listen));
        FakeTcpCapability capability = FakeTcpCapabilities.Probe(listen.AddressFamily);
        if (!capability.Supported)
            throw new PlatformNotSupportedException("fake-TCP relay ingress is unavailable: " + capability.Detail);
        _server = server;
        _psk = psk.ToArray();
        TimeProvider clock = timeProvider ?? TimeProvider.System;
        byte[] sequenceBytes = RandomNumberGenerator.GetBytes(4);
        uint initialSequence = BinaryPrimitives.ReadUInt32BigEndian(sequenceBytes);
        if (initialSequence == 0) initialSequence = 1;
        try
        {
            FakeTcpDatagramCarrierListenerOptions options = new()
            {
                Listener = new DatagramTcpListenerOptions
                {
                    TimeProvider = clock,
                    MaxPeers = 4096,
                },
                UsesCap312 = (offeredCapabilities & ProtocolV2.Cap312) != 0,
            };
            _synGate = new FakeTcpSynGate(_psk, clock);
            _listener = FakeTcpDatagramCarrierListener.Bind((ushort)listen.Port, initialSequence, _synGate, options, listen.Address);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(_psk);
            _stop.Dispose();
            throw;
        }
    }

    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    public void Start(CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_acceptTask is not null) throw new InvalidOperationException("plain fake-TCP front already started");
        var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _stop.Token);
        _acceptTask = RunAsync(linked);
    }

    private async Task RunAsync(CancellationTokenSource linked)
    {
        try
        {
            await _listener.AcceptIntoAsync(_server, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (linked.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (linked.IsCancellationRequested) { }
        catch (Exception ex) when (!linked.IsCancellationRequested)
        {
            CliLog.Error("relay", $"fake-TCP ingress accept failed: {ex.Message}");
        }
        finally
        {
            linked.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _stop.Cancel();
        Task? accept = _acceptTask;
        if (accept is not null)
        {
            try { await accept.ConfigureAwait(false); } catch { }
        }
        await _listener.DisposeAsync().ConfigureAwait(false);
        CryptographicOperations.ZeroMemory(_psk);
        _stop.Dispose();
    }
}
