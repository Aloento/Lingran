namespace TsubasaSharp.Crypto;

/// <summary>Wire-visible constants of Tsubasa v2 (protocol version 2, generation 310).</summary>
public static class ProtocolV2
{
    public const byte Version = 2;
    public const byte MinVersion = 2;

    public const ulong CapPq = 1UL << 0;
    public const ulong CapStream = 1UL << 3;
    public const ulong CapDatagram = 1UL << 4;
    /// <summary>Upstream CapCarry: authenticated chain channels carried as classed STREAM packets (or a u16 channel prefix in ordered DATA). Implemented only for explicit carries: a carried client/overt chain hop offers CapCarry; a relay middle forwards it; ordinary exit offers never include it.</summary>
    public const ulong CapCarry = 1UL << 5;
    /// <summary>Upstream CapHops: responder-announced measured hop reports. Offered only by a relay middle, or requested by a proxy client with --hops.</summary>
    public const ulong CapHops = 1UL << 6;
    /// <summary>Upstream Cap310: bit 7 (expanded TALLY / AGAIN reports for every stripe) and bit 8 (datagram stripes). Both bits are one suite and must be set together. Implemented by the latest stream runtime and negotiated only when explicitly offered.</summary>
    public const ulong Cap310 = (1UL << 7) | (1UL << 8);
    /// <summary>Upstream CapBack: an idle relay look flow may end and return on a new flow, reusing the resting session's keys, packet counters and path measurements. Implemented only by the relay look handshake lifecycle over latest Transport rest/resume; plain Transport sessions never advertise it.</summary>
    public const ulong CapBack = 1UL << 12;
    /// <summary>Upstream Cap312: short headers on every latest session packet, short frame forms 0x13–0x16, and the related stream-layer behavior. Implemented and required by the latest session, relay stream client and host.</summary>
    public const ulong Cap312 = 1UL << 15;
    /// <summary>Upstream CapAlong: numbered SOURCE/REPAIR symbols, came reports and bounded repair requests. Offered only when transport options enable FEC; old FEC remains for peers without it.</summary>
    public const ulong CapAlong = 1UL << 17;

    /// <summary>Upstream CapTwoKeys (bit 16, v313.05 §8.2/§9): a look client announces that it can read a standalone X25519 key share distinct from its hybrid key share. Implemented by both QUIC and TLS Look handshakes. First contact uses the old repeated-share hello and learns this bit from the authenticated server reply; later hellos to the same server carry a real independent share. Unlike CapBack, TwoKeys does not require a resting session.</summary>
    public const ulong CapTwoKeys = 1UL << 16;
    /// <summary>Upstream CapWaits (bit 18, v313.05 §5.6): an idle session is kept for a silent initiator (a day with bit 3, otherwise two minutes). Implemented for stream sessions; offered only when CapStream is also offered.</summary>
    public const ulong CapWaits = 1UL << 18;
    /// <summary>Upstream CapDatagramPacket (bit 19, v313.05 §5.13): stream datagrams travel as ordinary DATA/FRAG packets and need CapDatagram (bit 4). Offered only when latest stream datagrams are enabled.</summary>
    public const ulong CapDatagramPacket = 1UL << 19;
    /// <summary>Upstream CapAnyCut (bit 20, v313.05 §9): a TCP-header TLS Look initiator reads an answer cut at the peer's MSS and out of order, and a responder may use that cut and larger segments for it. Implemented by the TCP-header Look handshake; the bit has no effect on QUIC Look.</summary>
    public const ulong CapAnyCut = 1UL << 20;
    /// <summary>Upstream CapProbed (bit 21, v313.05 §5.4): report fields carry which PROBE packets came, used for PMTU discovery. Implemented by latest Transport: 53-byte reports and unsolicited eight-size PROBE rounds on round 0xffffffff.</summary>
    public const ulong CapProbed = 1UL << 21;
    /// <summary>Every upstream public capability added in v313.05 (bits 16–21). Profile masks decide which of these are implemented; CapAlong and CapDatagramPacket are opt-ins, and bits outside every implemented profile stay unavailable.</summary>
    public const ulong UpstreamV313Capabilities = CapTwoKeys | CapAlong | CapWaits | CapDatagramPacket | CapAnyCut | CapProbed;

    /// <summary>Upstream bits that were given up and must never be reused: 1, 2 (v1 streams) and 9, 10, 11, 13, 14 (pre-release forms of 312).</summary>
    public const ulong GivenUpCapabilities = (1UL << 1) | (1UL << 2) | (1UL << 9) | (1UL << 10) | (1UL << 11) | (1UL << 13) | (1UL << 14);

    /// <summary>Every bit in the upstream-defined capability space (bits 0–21 at v313.05), including given-up bits. No bit here is free for a TsubasaSharp extension.</summary>
    public const ulong UpstreamDefinedCapabilities =
        CapPq | GivenUpCapabilities | CapStream | CapDatagram | CapCarry | CapHops | Cap310 | CapBack | Cap312 | UpstreamV313Capabilities;

    /// <summary>Ordinary public profile implemented end-to-end by latest Transport and offered by plain relay, socks5/http and ordinary exit sessions, and negotiated by the inner session of a carried proxy. CapBack is only added for look sessions with relay-owned resting; CapHops and CapCarry are opt-in profiles below.</summary>
    public const ulong UpstreamImplementedCapabilities = CapPq | CapStream | CapDatagram | Cap310 | Cap312 | CapWaits | CapProbed;

    /// <summary>Outer session of an explicit CapCarry chain hop (client --via or relay --carry-listen): Phase1 keys plus the raw classed-channel seam only; no stream lanes. The inner proxied session still negotiates <see cref="UpstreamImplementedCapabilities"/>.</summary>
    public const ulong CarryOuterCapabilities = CapPq | CapCarry | Cap312;

    /// <summary>Relay-middle profile (--next): ordinary capabilities plus CapHops and CapCarry. Upstream CapHops is responder-only; CapCarry forwards authenticated channels/opaque payloads without terminating the carried inner session. Plain exits, look sessions and baseline sessions never use this mask unless an explicit role enables the relevant bits.</summary>
    public const ulong MiddleImplementedCapabilities = UpstreamImplementedCapabilities | CapHops | CapCarry;

    /// <summary>Capabilities implemented by the Look handshake. CapTwoKeys is available to every Look handshake (first contact negotiates the old key-share style); CapAnyCut is implemented by the TCP-header TLS Look and harmless on QUIC; CapBack is only negotiated when the relay client also enables resting, and the Transport mask remains <see cref="UpstreamImplementedCapabilities"/>.</summary>
    public const ulong LookImplementedCapabilities = UpstreamImplementedCapabilities | CapBack | CapTwoKeys | CapAnyCut;

    /// <summary>Upstream-defined, non-given-up capability bits recognized but not implemented by any profile here (apart from the opt-ins CapAlong and CapDatagramPacket); no bit here may be advertised until its behavior is implemented.</summary>
    public const ulong UnimplementedUpstreamCapabilities =
        UpstreamDefinedCapabilities & ~GivenUpCapabilities & ~LookImplementedCapabilities & ~MiddleImplementedCapabilities & ~CapAlong & ~CapDatagramPacket;

    /// <summary>Low 22 bits (0–21) are the upstream capability space at v313.05; extensions live only in private bits 32–63.</summary>
    public const ulong UpstreamCapabilitySpaceMask = 0x3F_FFFFUL;

    /// <summary>
    /// TsubasaSharp TSMS/1 multiplexing carried in stream frames (0x0F). This is a separate,
    /// TsubasaSharp-defined capability (private bit 32), not upstream Tsubasa's reliable stream layer:
    /// CapStream (0x08) keeps its upstream meaning and is not claimed for TSMS/1.
    /// </summary>
    public const ulong CapTsm = 1UL << 32;
    /// <summary>TsubasaSharp-private relay UDP datagram extension (owned by RelayDatagramProtocol).</summary>
    public const ulong CapRelayDatagram = 1UL << 33;
    /// <summary>TsubasaSharp-private Layer-3 VPN stream extension (owned by L3VpnProtocol).</summary>
    public const ulong CapL3Vpn = 1UL << 34;
    /// <summary>TsubasaSharp-private resilient tunnel datagram extension (owned by TunnelDatagramProtocol).</summary>
    public const ulong CapTunnelDatagram = 1UL << 35;

    /// <summary>All private capability positions. Extensions must use bits 32–63, never bits 22–31 or the upstream bits 0–21.</summary>
    public const ulong PrivateCapabilitiesMask = 0xFFFF_FFFF_0000_0000UL;

    /// <summary>The private positions this repository has assigned so far (bits 32–35).</summary>
    public const ulong LocalPrivateCapabilities = CapTsm | CapRelayDatagram | CapL3Vpn | CapTunnelDatagram;

    /// <summary>Private positions that are still unassigned and must not be advertised.</summary>
    public const ulong ReservedPrivateCapabilitiesMask = PrivateCapabilitiesMask & ~LocalPrivateCapabilities;

    /// <summary>Bits with a defined meaning on this wire: upstream defined (including given-up) plus our assigned private bits.</summary>
    public const ulong RecognizedCapabilitiesMask = UpstreamDefinedCapabilities | LocalPrivateCapabilities;

    /// <summary>Smallest implemented v2 feature set used by the baseline legacy-compatible Session and raw-IP defaults. Datagram-on-streams, Cap310, Cap312, CapCarry and CapHops are not part of that baseline; the latest transport opts into the implemented subset explicitly.</summary>
    public const ulong BaselineCapabilities = CapPq | CapStream;

    public const int PskSize = 32;
    public const int KeySize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int DataHeaderSize = 4 + 8;
    public const int DataOverhead = DataHeaderSize + TagSize;
    public const int HandshakeMin = 128;
    public const int HandshakeMax = 280;
    public const int MlKem768EncapsulationKeySize = 1184;
    public const int MlKem768CiphertextSize = 1088;
    public const int MlKem768SharedSecretSize = 32;
}
