using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using Lingran.FastTcp.NativeIo;
using Lingran.FastTcp.WinDivert;

namespace Lingran.FastTcp.Tests;

/// <summary>
/// Manual, elevated-only live probe of the real WinDivert capture path used by the FastTCP raw tier on
/// Windows. It is inert unless LINGRAN_FASTTCP_WINDIVERT_PROBE=1 so ordinary non-elevated test runs skip it.
/// Operator instructions: see docs/quality-fallback-verification.md.
/// </summary>
public sealed class WinDivertCaptureProbeTests
{
    private const string GateVariable = "LINGRAN_FASTTCP_WINDIVERT_PROBE";
    private const string DllVariable = "LINGRAN_FASTTCP_WINDIVERT_DLL_DIR";
    private const string EvidenceVariable = "LINGRAN_FASTTCP_WINDIVERT_EVIDENCE";

    [Fact]
    public async Task Elevated_probe_captures_real_udp_datagrams_through_officially_supplied_windivert()
    {
        if (!OperatingSystem.IsWindows() || !string.Equals(Environment.GetEnvironmentVariable(GateVariable), "1", StringComparison.Ordinal))
            return;
        if (!Environment.IsPrivilegedProcess)
            throw new InvalidOperationException(GateVariable + "=1 requires an elevated Administrator process.");
        string dllDirectory = Environment.GetEnvironmentVariable(DllVariable) ?? string.Empty;
        if (string.IsNullOrWhiteSpace(dllDirectory))
            throw new InvalidOperationException(DllVariable + " must name the directory containing the operator-supplied official WinDivert 2.2.2 files.");
        string evidencePath = Environment.GetEnvironmentVariable(EvidenceVariable) is { Length: > 0 } configured
            ? configured
            : Path.Combine(Path.GetTempPath(), "lingran-fasttcp-windivert-evidence.json");
        evidencePath = Path.GetFullPath(evidencePath);

        using var receiver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)receiver.Client.LocalEndPoint!).Port;
        using var sender = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        string filter = "udp and (udp.SrcPort == " + port.ToString(System.Globalization.CultureInfo.InvariantCulture)
            + " or udp.DstPort == " + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + ")";
        NativePacketBuffer[] buffers = new NativePacketBuffer[16];
        for (int index = 0; index < buffers.Length; index++)
            buffers[index] = new NativePacketBuffer(new byte[2048]);
        var samples = new List<object>();
        int capturedPackets = 0;
        int socketDatagrams = 0;

        using var provider = new WinDivertPacketProvider(new WinDivertPacketProviderOptions
        {
            DllPath = dllDirectory,
            Filter = filter,
            Layer = WinDivertAddress.LayerNetwork,
            // WINDIVERT_FLAG_SNIFF (1): copy packets to this probe without diverting/dropping them, so the
            // kernel UDP socket still receives the datagrams and the probe can verify both sides.
            Flags = 1UL,
            ValidateOfficialSupply = true,
            QueueCapacity = 256,
        });
        // Discard traffic captured before the probe starts.
        provider.ReceiveBatch(buffers, 0);
        const int ProbeCount = 5;
        for (int index = 0; index < ProbeCount; index++)
        {
            byte[] payload = new byte[64];
            payload.AsSpan().Fill((byte)(index + 1));
            await sender.SendAsync(payload, new IPEndPoint(IPAddress.Loopback, port), CancellationToken.None);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            UdpReceiveResult result = await receiver.ReceiveAsync(timeout.Token);
            if (result.Buffer.Length == payload.Length) socketDatagrams++;
        }

        DateTime deadline = DateTime.UtcNow.AddSeconds(3);
        while (DateTime.UtcNow < deadline && capturedPackets < ProbeCount)
        {
            int received = provider.ReceiveBatch(buffers, 100);
            for (int index = 0; index < received; index++)
            {
                NativePacketBuffer buffer = buffers[index];
                NativePacketMetadata metadata = buffer.Metadata;
                capturedPackets++;
                if (samples.Count < ProbeCount)
                {
                    ReadOnlySpan<byte> packet = buffer.Packet.Span;
                    samples.Add(new
                    {
                        length = buffer.Length,
                        ipVersion = packet.Length > 0 ? packet[0] >> 4 : 0,
                        metadata.Outbound,
                        metadata.Loopback,
                        metadata.IsIpv6,
                        metadata.OriginalLength,
                        providerTimestamp = metadata.ProviderTimestamp,
                    });
                }
            }
        }

        object report = new
        {
            kind = "lingran-fasttcp-windivert-capture-probe",
            version = 1,
            timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
            elevated = Environment.IsPrivilegedProcess,
            os = RuntimeInformation.OSDescription,
            framework = RuntimeInformation.FrameworkDescription,
            dllDirectory = provider.DllDirectory,
            filter,
            udpSocketDatagrams = socketDatagrams,
            capturedPackets,
            samples,
            note = "Real WinDivert capture of loopback UDP probe datagrams proves the elevated Windows raw-packet path loads and captures. It does not itself inject packet loss; see docs/quality-fallback-verification.md for the high-loss run.",
        };
        string? directory = Path.GetDirectoryName(evidencePath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(evidencePath, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
        Assert.Equal(ProbeCount, socketDatagrams);
        Assert.True(capturedPackets >= 1, "WinDivert did not capture the UDP probe datagram; evidence: " + evidencePath);
    }
}
