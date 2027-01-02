using System.Security.Authentication;
using System.Text;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Datagram;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TlsTcp;

namespace Lingran.AntiDetection.Harness;

internal static class StaticChecks
{
    public static void Run(EvidenceRecorder recorder)
    {
        recorder.Observe(
            "STAT-01", "StreamCore", "UDP", "static",
            "Current baseline StreamCore wire constants (v2 legacy path and v3 compact header)",
            "Record public wire constants",
            "Current code still exposes v2 TS/0x02/40-byte header and v3 compact header 27 bytes; target contract removes the legacy v2 path",
            new { v2MagicAscii = "TS", v2Version = StreamCoreWire.Version, v2HeaderBytes = StreamCoreWire.HeaderBytes, v3Version = StreamCoreWire.Version3, v3HeaderBytes = StreamCoreWire.CompactHeaderBytes, handshakeKinds = "Hello=0x30 Retry=0x31 Accept=0x32" },
            ["src/Lingran.StreamCore/StreamCorePublicTypes.cs:183-190", "src/Lingran.StreamCore/WireFormat.cs:72-90", "src/Lingran.StreamCore/HandshakePublicTypes.cs:96-158"]);

        bool streamCoreTls = StreamCoreTlsProtocol.AlpnText == "h3" && StreamCoreTlsProtocol.RequiredTlsProtocol == SslProtocols.Tls13;
        recorder.Gate(
            "STAT-02", "StreamCore", "UDP", "static", "security",
            "StreamCore TLS constants require TLS 1.3 and negotiate h3 ALPN",
            "TLS 1.3 only; ALPN h3", streamCoreTls,
            "ALPN=" + StreamCoreTlsProtocol.AlpnText + "; required=" + StreamCoreTlsProtocol.RequiredTlsProtocol,
            new { alpn = StreamCoreTlsProtocol.AlpnText, requiredTls = StreamCoreTlsProtocol.RequiredTlsProtocol.ToString() },
            ["src/Lingran.StreamCore.Security/StreamCoreTlsProtocol.cs:6-16"]);

        string lrud = Encoding.ASCII.GetString(UdpAssociationProtocol.DatagramMagic);
        recorder.Observe(
            "STAT-03", "StreamCore", "UDP", "static",
            "Current baseline gap: native LRUD datagram exposes a fixed plaintext header outside TLS",
            "Record public datagram constants",
            "magic LRUD (4 bytes) + direction(1) + association id(8) + counter(8) + length(2) then AES-GCM tag(16); header is authenticated only as AAD",
            new { magicAscii = lrud, magicHex = NetworkProbes.Hex(UdpAssociationProtocol.DatagramMagic), headerBytes = UdpAssociationProtocol.DatagramHeaderLength, authTagBytes = UdpAssociationProtocol.AuthenticationTagBytes, insideTls = false },
            ["src/Lingran.Exit/UdpAssociationProtocol.cs:100-110", "src/Lingran.Exit/UdpAssociationProtocol.cs:379-380", "src/Lingran.ServerHost/StreamCoreServerHost.cs:366", "src/Lingran.ServerHost/StreamCoreUdpAssociationServer.cs:276-287"]);

        IReadOnlyList<string> coverParityAlpn = TlsTcpProtocol.CoverParityApplicationProtocols;
        bool alpnContract = TlsTcpProtocol.Alpn == "h2" && coverParityAlpn.Count == 2 && coverParityAlpn[0] == "h2" && coverParityAlpn[1] == "http/1.1";
        recorder.Gate(
            "STAT-04", "TLS-TCP", "TCP", "static", "security",
            "TLS-TCP exposes the current ALPN contract h2 plus http/1.1 cover parity list",
            "Alpn=h2; CoverParityApplicationProtocols=[h2, http/1.1]", alpnContract,
            "Alpn=" + TlsTcpProtocol.Alpn + "; CoverParityApplicationProtocols=" + string.Join(",", coverParityAlpn),
            new { alpn = TlsTcpProtocol.Alpn, coverParityAlpn },
            ["src/Lingran.TlsTcp/TlsTcpProtocol.cs:24-39"]);

        string lfdg = Encoding.ASCII.GetString(FastTcpDatagramProtocol.Magic);
        byte[] samplePayload = new byte[100];
        for (int index = 0; index < samplePayload.Length; index++) samplePayload[index] = (byte)index;
        byte[] maskKey = new byte[32];
        for (int index = 0; index < maskKey.Length; index++) maskKey[index] = (byte)(index + 1);
        byte[] looked = FastTcpTlsRecordLook.Encode(samplePayload, maskKey, isIpv6: true);
        byte[] recordHeader = looked.AsSpan(0, 5).ToArray();
        bool recordShape = looked[0] == 0x17 && looked[1] == 0x03 && looked[2] == 0x03
            && ((recordHeader[3] << 8) | recordHeader[4]) == samplePayload.Length;
        recorder.Observe(
            "STAT-05", "FastTCP", "TCP", "static",
            "FastTCP record-look is an outer TLS application-data-shaped prefix, not a TLS record layer",
            "Record encoded prefix and sizes",
            "prefix=1703030064 for 100-byte inner datagram; total 105 bytes; first 27 inner bytes XOR-masked with a per-flow ChaCha20 stream; no handshake/certificate/ALPN records",
            new { magicAscii = lfdg, datagramHeaderBytes = FastTcpDatagramProtocol.HeaderLength, authTagBytes = FastTcpDatagramProtocol.AuthenticationTagBytes, recordHeaderHex = NetworkProbes.Hex(recordHeader), encodedLength = looked.Length, innerBytesMasked = 27, recordShapeMatches = recordShape },
            ["src/Lingran.FastTcp/Datagram/FastTcpDatagramProtocol.cs:165-179", "src/Lingran.FastTcp/Appearance/FastTcpTlsRecordLook.cs:20-43", "src/Lingran.FastTcp/Appearance/FastTcpTlsRecordLook.cs:90-96"]);

        byte[] profileKey = new byte[32];
        for (int index = 0; index < profileKey.Length; index++) profileKey[index] = (byte)(0xA0 + index);
        FastTcpAppearanceServerOptions profile = FastTcpAppearancePublicProfile.CreateServerOptions(
            new System.Net.IPEndPoint(System.Net.IPAddress.Parse("10.77.0.2"), 18443),
            profileKey, new TcpFastTcpCoverBackend("127.0.0.1", 9), osTemplate: FastTcpAppearanceOsTemplate.Linux);
        bool profileOk = profile.RequireRealCoverBackend && profile.EnableTlsRecordLook && !profile.RequireAdmission && profile.EnableCover;
        recorder.Gate(
            "STAT-06", "FastTCP", "TCP", "static", "security",
            "FastTCP public profile requires a real cover backend and keyed record-look",
            "RequireRealCoverBackend=true, EnableTlsRecordLook=true, RequireAdmission=false, EnableCover=true", profileOk,
            "RequireRealCoverBackend=" + profile.RequireRealCoverBackend + "; EnableTlsRecordLook=" + profile.EnableTlsRecordLook + "; RequireAdmission=" + profile.RequireAdmission + "; EnableCover=" + profile.EnableCover + "; coverBackend=" + profile.CoverBackend?.GetType().Name,
            new { profile.OsTemplate, profile.RequireRealCoverBackend, profile.EnableTlsRecordLook, profile.RequireAdmission, profile.EnableCover, symbolBytes = FastTcpAppearancePublicProfile.SymbolBytesDefault, coverBackend = profile.CoverBackend?.GetType().Name },
            ["src/Lingran.FastTcp/Appearance/FastTcpAppearancePublicProfile.cs:6-68"]);

        recorder.Observe(
            "STAT-07", "cross", "TCP/UDP", "static-source-audit",
            "Current host topology uses distinct listener ports for public cover, UDP/TCP tunnel fallback and raw FastTCP",
            "Record topology from ServerHost source",
            "cover listener is independent; StreamCore UDP and TLS-TCP fallback share quicStream.port; FastTCP raw requires a distinct TCP port (default port+1) and its own TUN/WinDivert device",
            new { udpAndTlsTcpShareNumericPort = true, rawFastTcpDistinctPortEnforced = true, rawRequiresDevice = true, evidenceType = "source-audit-only" },
            ["src/Lingran.ServerHost/StreamCoreServerHost.cs:317-327", "src/Lingran.ServerHost/StreamCoreServerHost.cs:357-399", "docs/en/protocols.md:44-54"]);

        recorder.Observe(
            "STAT-08", "cross", "TCP/UDP/PING", "static-source-audit",
            "Current protocol documentation already discloses dedicated ports and missing HTTP/2/HTTP/3 cover behavior",
            "Record existing disclosure",
            "docs declare StreamCore/TLS-TCP bind their own port, handshake completes before admission, TCP listener does not implement HTTP/2, StreamCore is not HTTP/3, and no alternate cover client stack exists",
            new { enProtocols = "docs/en/protocols.md:62-64", enSecurity = "docs/en/security.md:44", zhProtocols = "docs/zh-CN/protocols.md:62-64" },
            ["docs/en/protocols.md:62-64", "docs/en/security.md:44", "docs/zh-CN/protocols.md:62-64"]);
    }
}
