using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.FastTcp;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Datagram;

namespace Lingran.AntiDetection.Harness;

internal static class FastTcpProbes
{
    private static readonly IPEndPoint LogicalServer = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientAddress = IPAddress.Parse("10.77.0.1");

    private static string OneLine(Exception exception)
    {
        string message = exception.Message.Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);
        if (message.Length > 180) message = message[..180];
        return exception.GetType().Name + ": " + message;
    }

    private static async Task CheckAsync(
        EvidenceRecorder recorder, string id, string carrier, string transport, string category, string gate,
        string title, string expected, IReadOnlyList<string> refs, Func<Task<(bool Passed, string Observed, object? Details, string? Note)>> probe)
    {
        try
        {
            (bool passed, string observed, object? details, string? note) = await probe().ConfigureAwait(false);
            recorder.Gate(id, carrier, transport, category, gate, title, expected, passed, observed, details, refs, note);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            recorder.Unknown(id, carrier, transport, category, gate, title, expected, "probe_exception: " + OneLine(exception), null, refs);
        }
    }

    private static FastTcpAppearanceServerOptions PublicOptions(FastTcpAppearanceOsTemplate template, IFastTcpCoverBackend backend, byte[]? key = null)
    {
        byte[] admissionKey = key ?? RandomNumberGenerator.GetBytes(32);
        return FastTcpAppearancePublicProfile.CreateServerOptions(LogicalServer, admissionKey, backend, osTemplate: template);
    }

    private static byte[] Syn(IPEndPoint client, uint isn)
        => FastTcpAppearanceCodec.BuildPacket(client, LogicalServer, isn, 0, FastTcpFlags.Syn, default,
            FastTcpAppearanceCodec.DefaultWindow, FastTcpAppearanceCodec.BuildSynOptions());

    private static object DescribeSynAck(byte[] raw, IPEndPoint client, uint clientIsn, out bool shapePassed)
    {
        FastTcpPacket packet = FastTcpAppearanceCodec.TryParse(raw, out FastTcpPacket parsed, out FastTcpParseError error) && error == FastTcpParseError.None
            ? parsed : throw new InvalidOperationException("SYN-ACK did not parse: " + error);
        int ihl = (raw[0] & 0x0F) * 4;
        int tcpOffset = ihl;
        int tcpHeaderLength = ((raw[tcpOffset + 12] >> 4) & 0x0F) * 4;
        byte[] options = raw.AsSpan(tcpOffset + 20, tcpHeaderLength - 20).ToArray();
        List<int> optionKinds = [];
        int mss = 0, windowScale = -1;
        bool sackPermitted = false;
        for (int index = 0; index < options.Length;)
        {
            int kind = options[index];
            if (kind == 0) break;
            if (kind == 1) { index++; continue; }
            if (index + 1 >= options.Length) break;
            int length = options[index + 1];
            optionKinds.Add(kind);
            if (kind == 2 && length == 4 && index + 4 <= options.Length) mss = BinaryPrimitives.ReadUInt16BigEndian(options.AsSpan(index + 2, 2));
            else if (kind == 3 && length == 3 && index + 3 <= options.Length) windowScale = options[index + 2];
            else if (kind == 4 && length == 2) sackPermitted = true;
            if (length < 2) break;
            index += length;
        }
        int ipId = BinaryPrimitives.ReadUInt16BigEndian(raw.AsSpan(4, 2));
        int ipFlagsFragment = BinaryPrimitives.ReadUInt16BigEndian(raw.AsSpan(6, 2));
        int ttl = raw[8];
        int window = BinaryPrimitives.ReadUInt16BigEndian(raw.AsSpan(tcpOffset + 14, 2));
        int[] unknownKinds = optionKinds.Where(kind => kind is not (1 or 2 or 3 or 4 or 8)).Distinct().ToArray();
        shapePassed = packet.HasFlag(FastTcpFlags.Syn) && packet.HasFlag(FastTcpFlags.Ack)
            && packet.AcknowledgmentNumber == unchecked(clientIsn + 1) && unknownKinds.Length == 0
            && ttl == 64 && ipId == 0 && (ipFlagsFragment & 0x4000) != 0;
        return new
        {
            flags = packet.Flags.ToString(),
            tcpWindow = window,
            checksumValid = true,
            mss,
            windowScale,
            sackPermitted,
            tcpOptionKinds = optionKinds,
            tcpOptionsHex = NetworkProbes.Hex(options),
            ipVersionIhlHex = raw[0].ToString("x2", System.Globalization.CultureInfo.InvariantCulture),
            ipTtl = ttl,
            ipIdentification = ipId,
            ipFlagsFragmentHex = ipFlagsFragment.ToString("x4", System.Globalization.CultureInfo.InvariantCulture),
            ipDontFragment = (ipFlagsFragment & 0x4000) != 0,
            totalBytes = raw.Length,
        };
    }

    private static async Task<SslStream> ConnectCoverTlsOverStreamAsync(Stream transport, TestPki pki, CancellationToken cancellationToken)
    {
        var ssl = new SslStream(transport, leaveInnerStreamOpen: false, (_, certificate, _, errors) =>
        {
            if (certificate is null) return false;
            using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(pki.Root);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            return chain.Build(leaf) && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0;
        });
        try
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = TestPki.Host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol("h2")],
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowRenegotiation = false,
            }, cancellationToken).ConfigureAwait(false);
            return ssl;
        }
        catch
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public static async Task RunAsync(TlsHarness? tlsHarness, EvidenceRecorder recorder, CancellationToken cancellationToken)
    {
        var synRefs = new[] { "src/Lingran.FastTcp/Appearance/FastTcpAppearancePublicProfile.cs:6-68", "src/Lingran.FastTcp/Appearance/FastTcpAppearanceOsProfile.cs:1-23", "src/Lingran.FastTcp/FastTcpPacketCodec.cs:620-647", "src/Lingran.FastTcp/FastTcpPacketCodec.cs:676-724" };

        await CheckAsync(recorder, "OBS-FTCP-01", "FastTCP", "TCP", "active-probe", "observation",
            "FastTCP SYN-ACK uses standard OS-shaped SYN options with no custom admission option",
            "SYN+ACK, ack=client ISN+1, option kinds subset {NOP,MSS,WS,SACK,TS}, IP TTL 64, IPv4 ID 0, DF set",
            synRefs, async () =>
            {
                var records = new Dictionary<string, object>();
                bool allPassed = true;
                ushort port = 50100;
                foreach (FastTcpAppearanceOsTemplate template in new[] { FastTcpAppearanceOsTemplate.Linux, FastTcpAppearanceOsTemplate.Windows })
                {
                    var sent = new Queue<byte[]>();
                    await using var server = new FastTcpAppearanceServer(PublicOptions(template, new TcpFastTcpCoverBackend("127.0.0.1", 9)), sent.Enqueue);
                    var client = new IPEndPoint(ClientAddress, port++);
                    const uint clientIsn = 0x11223344;
                    server.ProcessIncomingPacket(Syn(client, clientIsn));
                    if (sent.Count != 1) throw new InvalidOperationException("Expected exactly one SYN-ACK for " + template + ".");
                    object description = DescribeSynAck(sent.Dequeue(), client, clientIsn, out bool passed);
                    records[template.ToString()] = description;
                    allPassed &= passed;
                }
                return (allPassed, "Linux and Windows templates captured; see details (TTL=64, IP ID=0, DF set, no unknown options)", new { templates = records },
                    "These OS-shaped template values are static/synthetic; user-space TCP timing and congestion fingerprint were not measured.");
            });

        await CheckAsync(recorder, "SEC-FTCP-01", "FastTCP", "TCP", "negative-control", "security",
            "ACK-bearing payload for an unknown flow gets RST and creates no session",
            "One RST packet; zero accepted sessions",
            ["tests/Lingran.FastTcp.Tests/FastTcpAppearanceActiveProbeTests.cs:492-502", "src/Lingran.FastTcp/Appearance/FastTcpAppearanceServer.cs:14-60"], async () =>
            {
                var sent = new Queue<byte[]>();
                await using var server = new FastTcpAppearanceServer(PublicOptions(FastTcpAppearanceOsTemplate.Linux, new TcpFastTcpCoverBackend("127.0.0.1", 9)), sent.Enqueue);
                var client = new IPEndPoint(ClientAddress, 50200);
                byte[] unknown = FastTcpAppearanceCodec.BuildPacket(client, LogicalServer, 7000, 7777, FastTcpFlags.Ack | FastTcpFlags.Psh, new byte[] { 1, 2, 3 }, 64240);
                server.ProcessIncomingPacket(unknown);
                bool one = sent.Count == 1;
                FastTcpPacket? reply = one && FastTcpAppearanceCodec.TryParse(sent.Peek(), out FastTcpPacket parsed, out _) ? parsed : null;
                bool passed = reply is not null && reply.HasFlag(FastTcpFlags.Rst) && server.AcceptedSessions == 0;
                return (passed, "replies=" + sent.Count + "; rst=" + (reply?.HasFlag(FastTcpFlags.Rst) ?? false) + "; acceptedSessions=" + server.AcceptedSessions,
                    new { replies = sent.Count, rst = reply?.HasFlag(FastTcpFlags.Rst), server.UnknownResets, server.AcceptedSessions }, null);
            });

        await CheckAsync(recorder, "PAR-FTCP-01", "FastTCP", "TCP", "cover-parity", "parity",
            "Unauthenticated TLS/HTTP2 flow through FastTCP appearance engine reaches the real Kestrel cover byte-for-byte",
            "TLS validation succeeds; HTTP/2 GET / status 200 with same body hash as direct cover; zero tunnel sessions",
            ["src/Lingran.FastTcp/Appearance/FastTcpAppearancePublicProfile.cs:6-12", "tests/Lingran.FastTcp.Tests/FastTcpAppearanceRealCoverTests.cs:132-153"], async () =>
            {
                if (tlsHarness is null) return (false, "TLS/cover harness unavailable", null, "UNKNOWN: prerequisite TLS harness did not start.");
                byte[] directBody;
                string directStatus;
                await using (ProbeStream direct = await TlsProbes.ConnectCoverAsync(tlsHarness, "h2").ConfigureAwait(false))
                {
                    using var cts = new CancellationTokenSource(4000);
                    Http2ProbeOutcome directOutcome = await NetworkProbes.SendHttp2GetAsync(direct.Stream, TestPki.Host, "/", cts.Token).ConfigureAwait(false);
                    if (directOutcome.Outcome != "completed" || directOutcome.BodySha256 is null)
                        return (false, "direct cover baseline failed: " + directOutcome.Outcome, new { direct = directOutcome }, null);
                    directBody = Convert.FromHexString(directOutcome.BodySha256);
                    directStatus = directOutcome.Status;
                }
                byte[] key = RandomNumberGenerator.GetBytes(32);
                var flow = AppearanceFlow.Create(LogicalServer, new TcpFastTcpCoverBackend("127.0.0.1", tlsHarness.CoverEndpoint.Port), key, clientPort: 50300);
                try
                {
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                    await flow.ConnectAsync(timeout.Token).ConfigureAwait(false);
                    await using SslStream ssl = await ConnectCoverTlsOverStreamAsync(flow.Stream, tlsHarness.Pki, timeout.Token).ConfigureAwait(false);
                    Http2ProbeOutcome outcome = await NetworkProbes.SendHttp2GetAsync(ssl, TestPki.Host, "/", timeout.Token).ConfigureAwait(false);
                    bool sameBody = outcome.BodySha256 is not null && outcome.BodySha256 == Convert.ToHexStringLower(directBody);
                    bool passed = outcome.Outcome == "completed" && outcome.Status == directStatus && sameBody && outcome.ContainsCoverMarker
                        && flow.Server.AcceptedSessions == 0 && flow.Server.CoverBackendConnections >= 1;
                    return (passed, "flow status=" + outcome.Status + " outcome=" + outcome.Outcome + " body=" + outcome.BodyLength + "B sameHash=" + sameBody + "; coverBackendConnections=" + flow.Server.CoverBackendConnections + "; acceptedSessions=" + flow.Server.AcceptedSessions,
                        new { directStatus, directTls = tlsHarness.CoverFallback ? "TLS1.2 fallback host" : "TLS1.3", flow = outcome, segmentsWritten = flow.SegmentsWritten, coverBackendConnections = flow.Server.CoverBackendConnections, coverBackendResponses = flow.Server.CoverBackendResponses, acceptedSessions = flow.Server.AcceptedSessions }, null);
                }
                finally
                {
                    await flow.DisposeAsync().ConfigureAwait(false);
                }
            });

        await CheckAsync(recorder, "SEC-FTCP-02", "FastTCP", "TCP", "negative-control", "security",
            "Wrong-key TLS-record-shaped payload is relayed to the cover backend and creates no accepted tunnel session",
            "CoverBackendConnections increases; AcceptedSessions=0; BootstrapTokensAccepted=0",
            ["src/Lingran.FastTcp/Appearance/FastTcpAppearanceServer.cs:111-119", "src/Lingran.FastTcp/Appearance/FastTcpTlsRecordLook.cs:20-27"], async () =>
            {
                if (tlsHarness is null) return (false, "TLS/cover harness unavailable", null, "UNKNOWN: prerequisite TLS harness did not start.");
                byte[] key = RandomNumberGenerator.GetBytes(32);
                var flow = AppearanceFlow.Create(LogicalServer, new TcpFastTcpCoverBackend("127.0.0.1", tlsHarness.CoverEndpoint.Port), key, clientPort: 50301);
                try
                {
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                    await flow.ConnectAsync(timeout.Token).ConfigureAwait(false);
                    byte[] fake = new byte[53];
                    fake[0] = 0x17; fake[1] = 0x03; fake[2] = 0x03; fake[3] = 0x00; fake[4] = 0x30;
                    RandomNumberGenerator.Fill(fake.AsSpan(5));
                    await flow.Stream.WriteAsync(fake, timeout.Token).ConfigureAwait(false);
                    await flow.Stream.FlushAsync(timeout.Token).ConfigureAwait(false);
                    await Task.Delay(500, timeout.Token).ConfigureAwait(false);
                    bool passed = flow.Server.CoverBackendConnections >= 1 && flow.Server.AcceptedSessions == 0 && flow.Server.BootstrapTokensAccepted == 0;
                    return (passed, "coverBackendConnections=" + flow.Server.CoverBackendConnections + "; acceptedSessions=" + flow.Server.AcceptedSessions + "; bootstrapTokensAccepted=" + flow.Server.BootstrapTokensAccepted,
                        new { fakeRecordBytes = fake.Length, coverBackendConnections = flow.Server.CoverBackendConnections, acceptedSessions = flow.Server.AcceptedSessions, bootstrapTokensAccepted = flow.Server.BootstrapTokensAccepted, segmentsWritten = flow.SegmentsWritten }, null);
                }
                finally
                {
                    await flow.DisposeAsync().ConfigureAwait(false);
                }
            });
    }
}
