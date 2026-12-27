namespace TsubasaSharp.V1.Dns;

/// <summary>An EDNS0 option (code and opaque data).</summary>
public sealed class DnsEdnsOption
{
    private readonly byte[] _data;

    public DnsEdnsOption(ushort code, ReadOnlySpan<byte> data)
    {
        if (data.Length > ushort.MaxValue)
        {
            throw new ArgumentException("EDNS option data cannot exceed 65535 bytes.", nameof(data));
        }

        Code = code;
        _data = data.ToArray();
    }

    public ushort Code { get; }

    public ReadOnlyMemory<byte> Data => _data;
}

/// <summary>EDNS0 pseudo-record state carried in the additional section.</summary>
public sealed class DnsEdns
{
    public const int DefaultUdpPayloadSize = 1232;
    public const ushort DnssecOkFlag = 0x8000;

    private readonly DnsEdnsOption[] _options;

    public DnsEdns(
        ushort udpPayloadSize = DefaultUdpPayloadSize,
        bool dnssecOk = false,
        ushort flags = 0,
        byte version = 0,
        IReadOnlyList<DnsEdnsOption>? options = null)
    {
        UdpPayloadSize = udpPayloadSize;
        DnssecOk = dnssecOk;
        Flags = (ushort)(flags & 0x7FFF);
        Version = version;
        _options = options is null ? [] : [.. options];
        for (int i = 0; i < _options.Length; i++)
        {
            if (_options[i] is null)
            {
                throw new ArgumentException("EDNS options cannot contain null.", nameof(options));
            }
        }
    }

    public ushort UdpPayloadSize { get; }

    public bool DnssecOk { get; }

    /// <summary>Upper-layer EDNS flags excluding the DO bit (bits 14..0).</summary>
    public ushort Flags { get; }

    public byte Version { get; }

    public IReadOnlyList<DnsEdnsOption> Options => _options;

    /// <summary>Extended RCODE bits observed on the wire; the owning DnsMessage.Rcode is authoritative on encode.</summary>
    internal byte ExtendedRcode { get; init; }
}
