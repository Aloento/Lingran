using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Relay.Tests;

/// <summary>One in-process TS1 link plus its pump and helper for accepting a ReliableBytes flow.</summary>
internal sealed class RelayTestLink : IAsyncDisposable
{
    private readonly LoopbackPair _pair;
    private readonly PumpDriver _pump;

    public RelayTestLink(Ts1SessionOptions? clientOptions = null, Ts1SessionOptions? serverOptions = null)
    {
        _pair = LoopbackPair.Create(clientOptions, serverOptions);
        _pump = new PumpDriver(_pair);
    }

    public Ts1Session Client => _pair.Client;
    public Ts1Session Server => _pair.Server;
    public Exception? PumpFailure => _pump.Failure;

    public Task<(Ts1Flow Client, Ts1Flow Server)> OpenAcceptedAsync() => RelayTestOps.OpenAcceptedAsync(_pair);

    public async ValueTask DisposeAsync()
    {
        await _pump.DisposeAsync().ConfigureAwait(false);
        await _pair.DisposeAsync().ConfigureAwait(false);
    }
}