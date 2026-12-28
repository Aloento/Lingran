using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Diagnostics.Host;

/// <summary>
/// Bounded listener-readiness probe for one explicit loopback proxy endpoint. A SOCKS5 no-auth greeting
/// or an asterisk-form HTTP OPTIONS request is sent to that listener only. Success never means that
/// forwarding, the outbound path or leak protection work: the result is always Indeterminate.
/// </summary>
public sealed class LocalProxyDiagnosticProbe : IDiagnosticProbe
{
    private const string Prefix = "net.local-proxy.";
    private static readonly byte[] Socks5Greeting = [0x05, 0x01, 0x00];
    private static readonly byte[] HttpProbeRequest = Encoding.ASCII.GetBytes("OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    private static readonly DiagnosticLimitation ListenerOnlyLimitation = new(
        "net.local-proxy.listener-only",
        "Only the configured loopback listener was contacted. This checks a no-auth SOCKS5 greeting or an asterisk-form HTTP OPTIONS response; it does not verify forwarding, outbound path, authentication configuration or leak prevention.");

    private readonly LocalProxyProbeOptions _options;

    public LocalProxyDiagnosticProbe(LocalProxyProbeOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;
    }

    public async ValueTask<DiagnosticProbeResult> ProbeAsync(DiagnosticProbeContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        var started = Stopwatch.GetTimestamp();
        var protocolName = ProtocolName;
        using var socket = new Socket(_options.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            var connectBudget = StageBudget(_options.ConnectTimeout, started);
            if (connectBudget <= TimeSpan.Zero) return Failed(protocolName, "connect-timed-out", "connect");

            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                connectCts.CancelAfter(connectBudget);
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(_options.Address, _options.Port), connectCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && connectCts.IsCancellationRequested)
                {
                    return Failed(protocolName, "connect-timed-out", "connect");
                }
                catch (SocketException) when (!cancellationToken.IsCancellationRequested && connectCts.IsCancellationRequested)
                {
                    return Failed(protocolName, "connect-timed-out", "connect");
                }
                catch (SocketException ex)
                {
                    return Failed(protocolName, "connect-failed", "connect", nameof(SocketException), ex.SocketErrorCode);
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            var responseBudget = StageBudget(_options.ResponseTimeout, started);
            if (responseBudget <= TimeSpan.Zero) return Failed(protocolName, "response-timed-out", "response");

            using var stream = new NetworkStream(socket, ownsSocket: true);
            using var responseCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            responseCts.CancelAfter(responseBudget);
            try
            {
                return _options.Protocol switch
                {
                    LocalProxyProtocol.Socks5 => await ProbeSocks5Async(stream, responseCts.Token).ConfigureAwait(false),
                    LocalProxyProtocol.Http => await ProbeHttpAsync(stream, responseCts.Token).ConfigureAwait(false),
                    _ => throw new InvalidOperationException("Unsupported local proxy probe protocol."),
                };
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && responseCts.IsCancellationRequested)
            {
                return Failed(protocolName, "response-timed-out", "response");
            }
            catch (SocketException) when (!cancellationToken.IsCancellationRequested && responseCts.IsCancellationRequested)
            {
                return Failed(protocolName, "response-timed-out", "response");
            }
            catch (SocketException ex)
            {
                return Failed(protocolName, "response-failed", "response", nameof(SocketException), ex.SocketErrorCode);
            }
            catch (IOException)
            {
                return Failed(protocolName, "response-failed", "response", nameof(IOException));
            }
        }
        finally
        {
            socket.Dispose();
        }
    }

    private string ProtocolName => _options.Protocol == LocalProxyProtocol.Socks5 ? "socks5" : "http";

    private async ValueTask<DiagnosticProbeResult> ProbeSocks5Async(Stream stream, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(Socks5Greeting, cancellationToken).ConfigureAwait(false);
        var reply = new byte[2];
        var read = await ReadAtMostAsync(stream, reply, cancellationToken).ConfigureAwait(false);
        if (read == 0) return Failed("socks5", "closed-without-response", "response");
        if (read == 1) return Failed("socks5", "incomplete-response", "response");
        if (reply[0] != 0x05) return Measured("socks5", "unexpected-protocol");
        if (reply[1] == 0x00) return Measured("socks5", "greeting-accepted", Ev("socks5-method", "no-auth"));
        if (reply[1] == 0xFF) return Measured("socks5", "no-acceptable-method", Ev("socks5-method", "none-acceptable"));
        if (reply[1] == 0x01) return Measured("socks5", "no-acceptable-method", Ev("socks5-method", "username-password"));
        if (reply[1] == 0x02) return Measured("socks5", "no-acceptable-method", Ev("socks5-method", "gssapi"));
        return Measured("socks5", "no-acceptable-method", Ev("socks5-method", "other"));
    }

    private async ValueTask<DiagnosticProbeResult> ProbeHttpAsync(Stream stream, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(HttpProbeRequest, cancellationToken).ConfigureAwait(false);
        var buffer = new byte[_options.MaxResponseBytes];
        var count = 0;
        var newline = -1;
        while (count < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(count, buffer.Length - count), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            var searchFrom = count;
            count += read;
            for (var i = searchFrom; i < count; i++)
            {
                if (buffer[i] == (byte)'\n')
                {
                    newline = i;
                    break;
                }
            }

            if (newline >= 0) break;
        }

        if (newline < 0)
        {
            if (count == 0) return Failed("http", "closed-without-response", "response");
            if (count == buffer.Length) return Failed("http", "response-too-large", "response");
            return Failed("http", "incomplete-response", "response");
        }

        var lineLength = newline;
        if (lineLength > 0 && buffer[lineLength - 1] == (byte)'\r') lineLength--;
        if (!TryParseHttpStatus(buffer.AsSpan(0, lineLength), out var status))
        {
            return Measured("http", "unexpected-response");
        }

        return Measured("http", "http-response", Ev("http-status", status));
    }

    private static bool TryParseHttpStatus(ReadOnlySpan<byte> line, out int status)
    {
        status = 0;
        if (line.Length < 12) return false;
        if (line[0] != (byte)'H' || line[1] != (byte)'T' || line[2] != (byte)'T' || line[3] != (byte)'P' || line[4] != (byte)'/'
            || line[5] != (byte)'1' || line[6] != (byte)'.' || (line[7] != (byte)'0' && line[7] != (byte)'1') || line[8] != (byte)' ')
        {
            return false;
        }

        if (line[12] != (byte)' ' && line.Length != 12) return false;
        for (var i = 9; i < 12; i++)
        {
            if (line[i] < (byte)'0' || line[i] > (byte)'9') return false;
        }

        status = (line[9] - (byte)'0') * 100 + (line[10] - (byte)'0') * 10 + (line[11] - (byte)'0');
        return status is >= 100 and <= 599;
    }

    private static async ValueTask<int> ReadAtMostAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[total..], cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            total += read;
        }

        return total;
    }

    private DiagnosticProbeResult Measured(string protocol, string outcome, params DiagnosticEvidence[] extra)
    {
        var evidence = new List<DiagnosticEvidence> { Ev("protocol", protocol), Ev("outcome", outcome) };
        evidence.AddRange(extra);
        return new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = EvidenceConclusion.Indeterminate,
            Evidence = evidence,
            Limitations = [ListenerOnlyLimitation],
        };
    }

    private DiagnosticProbeResult Failed(string protocol, string outcome, string stage, string? errorType = null, SocketError? socketError = null)
    {
        var evidence = new List<DiagnosticEvidence> { Ev("protocol", protocol), Ev("outcome", outcome), Ev("stage", stage) };
        if (errorType is not null) evidence.Add(Ev("error-type", errorType));
        if (socketError is not null) evidence.Add(Ev("socket-error", socketError.Value.ToString()));
        return new DiagnosticProbeResult
        {
            State = MeasurementState.Unavailable,
            Conclusion = EvidenceConclusion.Indeterminate,
            Evidence = evidence,
            Limitations = [ListenerOnlyLimitation],
        };
    }

    private TimeSpan StageBudget(TimeSpan stageTimeout, long started)
    {
        var remaining = _options.TotalTimeout - Stopwatch.GetElapsedTime(started);
        if (remaining <= TimeSpan.Zero) return TimeSpan.Zero;
        return stageTimeout < remaining ? stageTimeout : remaining;
    }

    private static DiagnosticEvidence Ev(string suffix, string value) => new() { Key = Prefix + suffix, Value = value };
    private static DiagnosticEvidence Ev(string suffix, int value) => Ev(suffix, value.ToString(CultureInfo.InvariantCulture));
}
