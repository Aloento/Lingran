using Lingran.StreamCore;

namespace Lingran.StreamCore.Blackbox.Tests;

internal sealed class SessionPair : IAsyncDisposable
{
    private SessionPair(
        StreamCoreDuplexSession a,
        StreamCoreDuplexSession b,
        StreamCoreSessionContext contextA,
        StreamCoreSessionContext contextB,
        SimulatedDatagramTransport transportA,
        SimulatedDatagramTransport transportB,
        ProtocolConfig config)
    {
        A = a;
        B = b;
        ContextA = contextA;
        ContextB = contextB;
        TransportA = transportA;
        TransportB = transportB;
        Config = config;
    }

    public StreamCoreDuplexSession A { get; }
    public StreamCoreDuplexSession B { get; }
    public StreamCoreSessionContext ContextA { get; }
    public StreamCoreSessionContext ContextB { get; }
    public SimulatedDatagramTransport TransportA { get; }
    public SimulatedDatagramTransport TransportB { get; }
    public ProtocolConfig Config { get; }

    public static SessionPair Create(ProtocolConfig? config = null, int seed = 1)
    {
        ProtocolConfig effective = config ?? TestConfigs.Small();
        effective.Validate();

        var transportA = new SimulatedDatagramTransport(seed);
        var transportB = new SimulatedDatagramTransport(seed + 7919);
        transportA.Peer = transportB;
        transportB.Peer = transportA;

        StreamCoreSessionId sessionId = StreamCoreSessionId.CreateRandom();
        var contextA = new StreamCoreSessionContext(sessionId, StreamCoreRole.Initiator);
        var contextB = new StreamCoreSessionContext(sessionId, StreamCoreRole.Responder);
        try
        {
            var sessionA = new StreamCoreDuplexSession(transportA, contextA, effective);
            var sessionB = new StreamCoreDuplexSession(transportB, contextB, effective);
            return new SessionPair(sessionA, sessionB, contextA, contextB, transportA, transportB, effective);
        }
        catch
        {
            transportA.DisposeAsync().AsTask().GetAwaiter().GetResult();
            transportB.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await A.DisposeAsync();
        }
        finally
        {
            try
            {
                await B.DisposeAsync();
            }
            finally
            {
                await TransportA.DisposeAsync();
                await TransportB.DisposeAsync();
            }
        }
    }
}
