namespace TsubasaSharp.Transport;

/// <summary>
/// Answers PROBEREQ frames for this end of a path: emits the requested number of
/// PROBE frames at the requested wire sizes in shuffled order, and can send the
/// generation-0 probes that tell the peer to look. Works the same in both directions.
/// The send callback receives the unsealed inner frame; its length is the requested
/// wire size minus the bytes the session adds before the frame.
/// </summary>
internal sealed class PathMtuProbeResponder
{
    public const int DefaultMaxProbesPerRequest = 1024;
    public const int LookNoticeProbes = 3;
    private readonly Action<byte[]> _send;
    private readonly int _overhead;
    private readonly int _maxProbesPerRequest;
    private readonly Random _rng;
    private readonly object _gate = new();

    public PathMtuProbeResponder(
        Action<byte[]> sendPlaintextFrame,
        int overhead = PathMtuWire.DefaultOverhead,
        int maxProbesPerRequest = DefaultMaxProbesPerRequest,
        Random? random = null)
    {
        ArgumentNullException.ThrowIfNull(sendPlaintextFrame);
        if (overhead < 0 || overhead > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(overhead), overhead, "overhead must be in 0..65535");
        if (maxProbesPerRequest <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxProbesPerRequest), maxProbesPerRequest, "must be positive");
        _send = sendPlaintextFrame;
        _overhead = overhead;
        _maxProbesPerRequest = maxProbesPerRequest;
        _rng = random ?? new Random();
    }

    /// <summary>Overhead in bytes from the wire datagram to this frame's plaintext.</summary>
    public int Overhead => _overhead;

    /// <summary>The most PROBE frames one PROBEREQ may cause.</summary>
    public int MaxProbesPerRequest => _maxProbesPerRequest;

    /// <summary>Emits the PROBE frames one PROBEREQ asks for, shuffled; returns how many were emitted.</summary>
    public int Respond(PathMtuProbeRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Specs is null) throw new ArgumentException("PROBEREQ specs must not be null", nameof(request));
        int capacity = (int)Math.Min(_maxProbesPerRequest, (long)request.Specs.Length * 4);
        var sizes = new List<ushort>(capacity);
        foreach (PathMtuProbeSpec spec in request.Specs)
        {
            for (int i = 0; i < spec.Count && sizes.Count < _maxProbesPerRequest; i++) sizes.Add(spec.Size);
        }
        ushort[] probeSizes = sizes.ToArray();
        lock (_gate)
        {
            for (int i = probeSizes.Length - 1; i > 0; i--)
            {
                int j = _rng.Next(i + 1);
                (probeSizes[i], probeSizes[j]) = (probeSizes[j], probeSizes[i]);
            }
        }
        var frames = new List<byte[]>(probeSizes.Length);
        foreach (ushort size in probeSizes)
        {
            if (PathMtuProbeCodec.TryBuildProbeForWire(request.Generation, size, _overhead, out byte[] frame))
                frames.Add(frame);
        }
        foreach (byte[] frame in frames) _send(frame);
        return frames.Count;
    }

    /// <summary>
    /// Emits generation-0 PROBE frames targeting 100..199 wire bytes; the peer answers
    /// with a Look. Called for a path on which some lengths vanish while others arrive.
    /// </summary>
    public int SendLookNotice(int count = LookNoticeProbes)
    {
        if (count <= 0 || count > _maxProbesPerRequest)
            throw new ArgumentOutOfRangeException(nameof(count), count, $"must be in 1..{_maxProbesPerRequest}");
        var targets = new List<ushort>(count);
        lock (_gate)
        {
            for (int i = 0; i < count; i++)
                targets.Add((ushort)(100 + _rng.Next(100)));
        }
        var frames = new List<byte[]>(count);
        foreach (ushort target in targets)
        {
            if (PathMtuProbeCodec.TryBuildProbeForWire(0, target, _overhead, out byte[] frame))
                frames.Add(frame);
        }
        foreach (byte[] frame in frames) _send(frame);
        return frames.Count;
    }
}
