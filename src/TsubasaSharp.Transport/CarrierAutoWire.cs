namespace TsubasaSharp.Transport;

/// <summary>One normalized observation of delivered traffic and liveness for the two carrier wires.</summary>
internal readonly record struct CarrierAutoWireObservation(
    ulong DeliveredBytes,
    ulong StreamBytes,
    TimeSpan Took,
    TimeSpan Rtt,
    bool Lossy,
    bool Silent,
    bool Back,
    bool ProbeUp);

/// <summary>
/// Small owner around the latest-auto WireJudge. It maps the selected carrier role to its session
/// path and keeps the judge state. Counts are cumulative for the transport session; the judge
/// normalizes them by elapsed time and decides the sustained forward/return switches.
/// </summary>
internal sealed class CarrierAutoWireController
{
    private readonly AutoWireJudge _judge;
    private readonly byte _udpPath;
    private readonly byte _fakeTcpPath;

    public CarrierAutoWireController(byte udpPath, byte fakeTcpPath, bool startsOnFakeTcp)
    {
        if (udpPath >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(udpPath));
        if (fakeTcpPath >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(fakeTcpPath));
        if (udpPath == fakeTcpPath) throw new ArgumentException("the UDP and fake-TCP paths must be different");
        _udpPath = udpPath;
        _fakeTcpPath = fakeTcpPath;
        _judge = startsOnFakeTcp ? AutoWireJudge.CreateForUnresponsiveUdp() : new AutoWireJudge();
    }

    public byte UdpPath => _udpPath;
    public byte FakeTcpPath => _fakeTcpPath;
    public bool OnFakeTcp => _judge.UsesFakeTcp;
    public AutoWirePhase Phase => _judge.Phase;
    public byte SelectedPath => _judge.UsesFakeTcp ? _fakeTcpPath : _udpPath;
    public AutoWireSnapshot Snapshot() => _judge.Snapshot();

    public AutoWireAction Step(CarrierAutoWireObservation observation)
    {
        return _judge.Step(new AutoWireInput(
            observation.DeliveredBytes, observation.StreamBytes, observation.Took, observation.Rtt,
            observation.Lossy, observation.Silent, observation.Back, observation.ProbeUp));
    }

    public void Pause(TimeSpan elapsed) => _judge.Pause(elapsed);
}
