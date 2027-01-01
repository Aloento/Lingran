using System.Net.Security;

namespace Lingran.QuicStreams;

/// <summary>
/// Wire constants and configuration validation helpers for the QUIC-STREAM/1 profile
/// (ALPN <c>ts1-quic-stream/1</c>). One admitted QUIC connection carries a TS1Q bearer
/// admission on client bidirectional stream 0 and one reliable TCP exit flow per later
/// client-initiated bidirectional stream. QUIC owns ordering, retransmission, flow control
/// and congestion control; this profile adds no TS1 packets, frames, ACKs or sequence numbers.
/// </summary>
public static class QuicStreamProtocol
{
    /// <summary>The exact ALPN token for the QUIC-STREAM/1 profile.</summary>
    public const string AlpnText = "ts1-quic-stream/1";

    /// <summary>The exact ALPN token for the QUIC-STREAM/1 profile.</summary>
    public static readonly SslApplicationProtocol Alpn = new(AlpnText);

    /// <summary>The only stream id accepted for the admission preamble (first client bidirectional stream).</summary>
    public const long AdmissionStreamId = 0;

    /// <summary>
    /// Minimum server inbound bidirectional stream limit: 64 flow streams + admission + slack.
    /// A server with a larger configured per-connection flow cap advertises
    /// <c>max(66, MaxConcurrentFlowsPerConnection + 2)</c> instead (see
    /// <see cref="GetServerMaxInboundBidirectionalStreams"/>).
    /// </summary>
    public const int ServerMaxInboundBidirectionalStreams = 66;

    /// <summary>
    /// Transport limit advertised by the server for inbound bidirectional streams: admission stream
    /// 0 plus the configured per-connection application flow cap plus one slack stream, never below
    /// 66. With the default cap of 64 this is 66; with the maximum cap of 256 it is 258. The
    /// application live-flow cap is still enforced separately on every flow open.
    /// </summary>
    public static int GetServerMaxInboundBidirectionalStreams(int maxConcurrentFlowsPerConnection)
    {
        if (maxConcurrentFlowsPerConnection is < 1 or > MaximumConcurrentFlowsPerConnection)
            throw new ArgumentOutOfRangeException(nameof(maxConcurrentFlowsPerConnection), maxConcurrentFlowsPerConnection, "MaxConcurrentFlowsPerConnection must be between 1 and 256.");
        return Math.Max(ServerMaxInboundBidirectionalStreams, maxConcurrentFlowsPerConnection + 2);
    }

    /// <summary>Client inbound bidirectional stream limit: the server never opens a stream.</summary>
    public const int ClientMaxInboundBidirectionalStreams = 0;

    /// <summary>Unidirectional stream limit on both endpoints.</summary>
    public const int MaxInboundUnidirectionalStreams = 0;

    /// <summary>Default per-stream QUIC receive window (16 MiB).</summary>
    public const int DefaultStreamReceiveWindowBytes = 16 * 1024 * 1024;

    /// <summary>Smallest permitted per-stream QUIC receive window (1 MiB).</summary>
    public const int MinimumStreamReceiveWindowBytes = 1024 * 1024;

    /// <summary>Largest permitted per-stream QUIC receive window (64 MiB).</summary>
    public const int MaximumStreamReceiveWindowBytes = 64 * 1024 * 1024;

    /// <summary>Default connection-level QUIC receive window (64 MiB).</summary>
    public const int DefaultConnectionFlowControlWindowBytes = 64 * 1024 * 1024;

    /// <summary>Default server receive-window budget across all concurrent sessions (256 MiB).</summary>
    public const long DefaultReceiveWindowBudgetBytes = 256L * 1024 * 1024;

    /// <summary>Default per-stream QUIC receive buffer (64 KiB).</summary>
    public const int DefaultStreamReceiveBufferBytes = 64 * 1024;

    /// <summary>Smallest permitted per-stream QUIC receive buffer (4 KiB).</summary>
    public const int MinimumStreamReceiveBufferBytes = 4 * 1024;

    /// <summary>Largest permitted per-stream QUIC receive buffer (1 MiB) in this profile.</summary>
    public const int MaximumStreamReceiveBufferBytes = 1024 * 1024;

    /// <summary>Default concurrent-session bound (unauthenticated plus active admission slots).</summary>
    public const int DefaultMaxConcurrentSessions = 4;

    /// <summary>Largest permitted concurrent-session bound for this profile.</summary>
    public const int MaximumConcurrentSessions = 32;

    /// <summary>Default application live-flow bound per connection.</summary>
    public const int DefaultMaxConcurrentFlowsPerConnection = 64;

    /// <summary>Largest permitted application live-flow bound per connection.</summary>
    public const int MaximumConcurrentFlowsPerConnection = 256;

    /// <summary>Default global live TCP exit flow bound.</summary>
    public const int DefaultMaxConcurrentFlows = 64;

    /// <summary>Default consecutive malformed flow open threshold that closes the connection.</summary>
    public const int DefaultMaxMalformedOpenHeaders = 3;

    /// <summary>Default per-direction relay buffer size (16 KiB).</summary>
    public const int DefaultStreamBufferSize = 16 * 1024;

    /// <summary>Default gain of the sender-side BBR inflight guard (1.5 times the estimated BDP).</summary>
    public const double DefaultBbrInflightGain = 1.5;

    /// <summary>Smallest configurable BBR inflight-guard gain (1.0).</summary>
    public const double MinimumBbrInflightGain = 1.0;

    /// <summary>Largest configurable BBR inflight-guard gain (2.0).</summary>
    public const double MaximumBbrInflightGain = 2.0;

    /// <summary>Smallest outstanding-byte target of the BBR inflight guard (256 KiB).</summary>
    public const long BbrInflightGuardMinimumBytes = 256 * 1024;

    /// <summary>Largest outstanding-byte target of the BBR inflight guard (256 MiB).</summary>
    public const long BbrInflightGuardMaximumBytes = 256L * 1024 * 1024;

    /// <summary>
    /// Estimated BDP at or above which the guard engages (1 MiB). Below this the BBRv1 ProbeBW
    /// window and its bursts stay small enough for an ordinary bottleneck queue and the guard would
    /// only reduce utilization, especially on low-RTT links.
    /// </summary>
    public const long BbrInflightGuardActivationBdpBytes = 512 * 1024;

    /// <summary>Smallest permitted relay buffer size (16 KiB, matching the existing exit option range).</summary>
    public const int MinimumStreamBufferSize = 16 * 1024;

    /// <summary>Largest permitted relay buffer size.</summary>
    public const int MaximumStreamBufferSize = 1024 * 1024;

    /// <summary>Flow reset code: the client aborted the flow (RESET_STREAM and STOP_SENDING).</summary>
    public const long ClientAbortCode = 0x2001;

    /// <summary>Flow reset code: exit socket I/O failed after Success.</summary>
    public const long ExitIoErrorCode = 0x2002;

    /// <summary>Flow reset code: the flow open header was malformed, truncated or oversize.</summary>
    public const long FlowOpenMalformedCode = 0x2003;

    /// <summary>Flow reset code: the flow open header did not arrive within HeaderReadTimeout.</summary>
    public const long FlowOpenTimeoutCode = 0x2004;

    /// <summary>STOP_SENDING code: the flow open was answered with a non-Success status.</summary>
    public const long FlowOpenRejectedCode = 0x2005;

    /// <summary>Connection close code: authentication failed or timed out.</summary>
    public const long AuthenticationRejectedCloseCode = 0x1001;

    /// <summary>Connection close code: no admission slot was available (MaxConcurrentSessions).</summary>
    public const long CapacityExceededCloseCode = 0x1002;

    /// <summary>Connection close code: protocol violation (malformed admission, wrong stream id, repeated malformed opens).</summary>
    public const long ProtocolViolationCloseCode = 0x1003;

    /// <summary>Connection close code: server shutdown.</summary>
    public const long ServerShutdownCloseCode = 0x1004;

    /// <summary>Connection close code: handler failure.</summary>
    public const long HandlerFailureCloseCode = 0x1005;

    /// <summary>
    /// QUIC transport error / TLS alert <c>no_application_protocol</c> (0x178) sent by a peer that
    /// does not support the offered ALPN. This explicit handshake refusal, before any bearer is
    /// sent, leaves the thin session unavailable; there is no fallback carrier.
    /// </summary>
    public const long NoApplicationProtocolTransportErrorCode = 0x178;

    /// <summary>Validates the receive-window, buffer, budget and concurrency settings shared by both endpoints.</summary>
    /// <param name="streamReceiveWindowBytes">Per-stream receive window.</param>
    /// <param name="streamReceiveBufferBytes">Per-stream receive buffer.</param>
    /// <param name="connectionFlowControlWindowBytes">Connection-level receive window.</param>
    /// <param name="maxConcurrentSessions">Concurrent admission/session slots.</param>
    /// <param name="receiveWindowBudgetBytes">Server aggregate receive-window budget.</param>
    /// <exception cref="ArgumentOutOfRangeException">A value violates a wire or product bound.</exception>
    public static void ValidateReceiveSettings(
        int streamReceiveWindowBytes,
        int streamReceiveBufferBytes,
        int connectionFlowControlWindowBytes,
        int maxConcurrentSessions,
        long receiveWindowBudgetBytes)
    {
        if (!IsPowerOfTwo(streamReceiveWindowBytes) ||
            streamReceiveWindowBytes < MinimumStreamReceiveWindowBytes ||
            streamReceiveWindowBytes > MaximumStreamReceiveWindowBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(streamReceiveWindowBytes), streamReceiveWindowBytes,
                "StreamReceiveWindowBytes must be a power of two between 1 MiB and 64 MiB.");
        }
        if (streamReceiveBufferBytes < MinimumStreamReceiveBufferBytes || streamReceiveBufferBytes > MaximumStreamReceiveBufferBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(streamReceiveBufferBytes), streamReceiveBufferBytes,
                "StreamReceiveBufferBytes must be between 4 KiB and 1 MiB.");
        }
        if (!IsPowerOfTwo(connectionFlowControlWindowBytes) ||
            connectionFlowControlWindowBytes < Meziantou.Framework.MsQuic.MsQuicReceiveWindowLimits.MinimumConnectionFlowControlWindowBytes ||
            connectionFlowControlWindowBytes > Meziantou.Framework.MsQuic.MsQuicReceiveWindowLimits.MaximumConnectionFlowControlWindowBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(connectionFlowControlWindowBytes), connectionFlowControlWindowBytes,
                "ConnectionFlowControlWindowBytes must be a power of two between 4 KiB and 256 MiB.");
        }
        if (connectionFlowControlWindowBytes < streamReceiveWindowBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(connectionFlowControlWindowBytes), connectionFlowControlWindowBytes,
                "ConnectionFlowControlWindowBytes must be at least StreamReceiveWindowBytes.");
        }
        if (maxConcurrentSessions is < 1 or > MaximumConcurrentSessions)
        {
            throw new ArgumentOutOfRangeException(nameof(maxConcurrentSessions), maxConcurrentSessions,
                "MaxConcurrentSessions must be between 1 and " + MaximumConcurrentSessions + ".");
        }
        if (receiveWindowBudgetBytes < DefaultConnectionFlowControlWindowBytes || receiveWindowBudgetBytes > long.MaxValue / 2)
        {
            throw new ArgumentOutOfRangeException(nameof(receiveWindowBudgetBytes), receiveWindowBudgetBytes,
                "ReceiveWindowBudgetBytes must be at least one connection window and bounded.");
        }
        if ((long)maxConcurrentSessions * connectionFlowControlWindowBytes > receiveWindowBudgetBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(connectionFlowControlWindowBytes), connectionFlowControlWindowBytes,
                "MaxConcurrentSessions x ConnectionFlowControlWindowBytes exceeds the configured receive-window budget (" + receiveWindowBudgetBytes + " bytes).");
        }
    }

    /// <summary>Validates an explicit BBR inflight-guard gain: omitted, 0 (disabled), or 1.0..2.0.</summary>
    internal static void ValidateBbrInflightGain(double? gain)
    {
        if (gain is null)
            return;
        if (!double.IsFinite(gain.Value)
            || (gain.Value != 0 && (gain.Value < MinimumBbrInflightGain || gain.Value > MaximumBbrInflightGain)))
        {
            throw new ArgumentOutOfRangeException(nameof(gain), gain,
                "BbrInflightGain must be omitted for automatic selection, 0 to disable, or a finite value between 1.0 and 2.0.");
        }
    }

    /// <summary>True when the caller explicitly enabled the guard rather than disabling or leaving it automatic.</summary>
    internal static bool HasExplicitBbrInflightGain(double? gain) => gain is not null && gain.Value != 0;

    internal static bool IsPowerOfTwo(int value) => value > 0 && (value & (value - 1)) == 0;
}
