using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Dns;

/// <summary>Parsed SOA timing fields, in seconds.</summary>
public readonly record struct DnsSoaData(
    DnsName PrimaryNameServer,
    DnsName ResponsibleMailbox,
    uint Serial,
    uint Refresh,
    uint Retry,
    uint Expire,
    uint Minimum);

/// <summary>
/// A DNS resource record holding normalized (uncompressed) RDATA bytes.
/// Embedded domain names in CNAME/NS/PTR/DNAME/MX/SOA/SRV RDATA are expanded by the codec.
/// </summary>
public sealed class DnsRecord
{
    private readonly byte[] _rdata;

    public DnsRecord(DnsName name, DnsRecordType type, DnsClass @class, uint ttl, ReadOnlySpan<byte> rdata)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (type == DnsRecordType.OPT)
        {
            throw new ArgumentException("OPT is represented by DnsEdns, not DnsRecord.", nameof(type));
        }

        if (type == DnsRecordType.A && rdata.Length != 4)
        {
            throw new ArgumentException("A record RDATA must be exactly 4 bytes.", nameof(rdata));
        }

        if (type == DnsRecordType.AAAA && rdata.Length != 16)
        {
            throw new ArgumentException("AAAA record RDATA must be exactly 16 bytes.", nameof(rdata));
        }

        if (rdata.Length > ushort.MaxValue)
        {
            throw new ArgumentException("RDATA cannot exceed 65535 bytes.", nameof(rdata));
        }

        Name = name;
        Type = type;
        Class = @class;
        Ttl = ttl;
        _rdata = rdata.ToArray();
    }

    public DnsName Name { get; }

    public DnsRecordType Type { get; }

    public DnsClass Class { get; }

    public uint Ttl { get; }

    public ReadOnlyMemory<byte> RData => _rdata;

    public static DnsRecord CreateA(DnsName name, IPAddress address, uint ttl)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("An A record requires an IPv4 address.", nameof(address));
        }

        return new DnsRecord(name, DnsRecordType.A, DnsClass.IN, ttl, address.GetAddressBytes());
    }

    public static DnsRecord CreateAaaa(DnsName name, IPAddress address, uint ttl)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("An AAAA record requires an IPv6 address.", nameof(address));
        }

        return new DnsRecord(name, DnsRecordType.AAAA, DnsClass.IN, ttl, address.GetAddressBytes());
    }

    public static DnsRecord CreateCname(DnsName owner, DnsName target, uint ttl)
    {
        ArgumentNullException.ThrowIfNull(owner);
        ArgumentNullException.ThrowIfNull(target);
        return new DnsRecord(owner, DnsRecordType.CNAME, DnsClass.IN, ttl, DnsWireCodec.EncodeName(target));
    }

    public static DnsRecord CreatePtr(DnsName owner, DnsName target, uint ttl)
    {
        ArgumentNullException.ThrowIfNull(owner);
        ArgumentNullException.ThrowIfNull(target);
        return new DnsRecord(owner, DnsRecordType.PTR, DnsClass.IN, ttl, DnsWireCodec.EncodeName(target));
    }

    public DnsRecord WithTtl(uint ttl) => new(Name, Type, Class, ttl, _rdata);

    public DnsRecord WithRData(ReadOnlySpan<byte> rdata) => new(Name, Type, Class, Ttl, rdata);

    public bool TryGetAddress(out IPAddress? address)
    {
        if (Type == DnsRecordType.A && _rdata.Length == 4)
        {
            address = new IPAddress(_rdata);
            return true;
        }

        if (Type == DnsRecordType.AAAA && _rdata.Length == 16)
        {
            address = new IPAddress(_rdata);
            return true;
        }

        address = null;
        return false;
    }

    /// <summary>Reads the single embedded name of a CNAME, NS, PTR or DNAME record.</summary>
    public bool TryGetSingleName(out DnsName? name)
    {
        if (Type is DnsRecordType.CNAME or DnsRecordType.NS or DnsRecordType.PTR or DnsRecordType.DNAME
            && DnsWireCodec.TryReadUncompressedName(_rdata, out name, out int consumed)
            && consumed == _rdata.Length)
        {
            return true;
        }

        name = null;
        return false;
    }

    public bool TryGetSoa(out DnsSoaData soa)
    {
        if (Type == DnsRecordType.SOA
            && DnsWireCodec.TryReadUncompressedName(_rdata, out DnsName? mname, out int pos)
            && mname is not null
            && DnsWireCodec.TryReadUncompressedName(_rdata.AsSpan(pos), out DnsName? rname, out int second)
            && rname is not null)
        {
            int numbers = pos + second;
            if (_rdata.Length == numbers + 20)
            {
                ReadOnlySpan<byte> span = _rdata.AsSpan(numbers, 20);
                soa = new DnsSoaData(
                    mname,
                    rname,
                    System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span),
                    System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span[4..]),
                    System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span[8..]),
                    System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span[12..]),
                    System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(span[16..]));
                return true;
            }
        }

        soa = default;
        return false;
    }

    public override string ToString() => $"{Name} {Type} {Class} ttl={Ttl} rdlen={_rdata.Length}";
}
