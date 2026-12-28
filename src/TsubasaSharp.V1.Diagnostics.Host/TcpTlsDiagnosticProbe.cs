using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Diagnostics.Host;

internal delegate ValueTask<IPAddress[]> TcpTlsAddressResolver(string host, CancellationToken cancellationToken);
internal delegate ValueTask<Stream> TcpTlsConnector(IPAddress address, int port, CancellationToken cancellationToken);

/// <summary>
/// One explicit hostname:port probe. It resolves once, allows only public unicast addresses, pins an allowed
/// address into the TCP connect, and performs real TLS with the platform trust store and hostname validation.
/// </summary>
public sealed class TcpTlsDiagnosticProbe : IDiagnosticProbe
{
    private const string Prefix = "net.tcp-tls.";
    private static readonly DiagnosticLimitation ScopeLimitation = new(
        "net.tcp-tls.handshake-only",
        "Only TCP reachability and TLS certificate validation are exercised. No HTTP request, proxy or application data is sent.");

    private readonly TcpTlsProbeOptions _options;
    private readonly TcpTlsAddressResolver _resolver;
    private readonly TcpTlsConnector _connector;
    private readonly Func<X509ChainPolicy>? _chainPolicyFactory;
    private readonly Func<IPAddress, bool>? _addressGate;

    public TcpTlsDiagnosticProbe(TcpTlsProbeOptions options)
        : this(options, ResolveWithDnsAsync, ConnectWithSocketAsync)
    {
    }

    internal TcpTlsDiagnosticProbe(
        TcpTlsProbeOptions options,
        TcpTlsAddressResolver resolver,
        TcpTlsConnector connector,
        Func<X509ChainPolicy>? chainPolicyFactory = null,
        Func<IPAddress, bool>? addressGate = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _connector = connector ?? throw new ArgumentNullException(nameof(connector));
        _chainPolicyFactory = chainPolicyFactory;
        _addressGate = addressGate;
    }

    public async ValueTask<DiagnosticProbeResult> ProbeAsync(DiagnosticProbeContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        var started = Stopwatch.GetTimestamp();

        var resolveBudget = StageBudget(_options.ResolveTimeout, started);
        if (resolveBudget <= TimeSpan.Zero) return TimedOut("resolve", 0, 0);

        IPAddress[] resolved;
        using (var resolveCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            resolveCts.CancelAfter(resolveBudget);
            try
            {
                resolved = await _resolver(_options.Host, resolveCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && resolveCts.IsCancellationRequested)
            {
                return TimedOut("resolve", 0, 0);
            }
            catch (SocketException ex)
            {
                return new DiagnosticProbeResult
                {
                    State = MeasurementState.Unavailable,
                    Conclusion = EvidenceConclusion.Indeterminate,
                    Evidence = [Ev("outcome", "resolution-failed"), Ev("stage", "resolve"), Ev("socket-error", ex.SocketErrorCode.ToString())],
                    Limitations = [new("net.tcp-tls.resolution-failed", "The system resolver did not return a usable address."), ScopeLimitation],
                };
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (resolved is null || resolved.Length == 0)
        {
            return new DiagnosticProbeResult
            {
                State = MeasurementState.Unavailable,
                Conclusion = EvidenceConclusion.Indeterminate,
                Evidence = [Ev("outcome", "resolution-failed"), Ev("stage", "resolve"), Ev("reason", "no-addresses")],
                Limitations = [new("net.tcp-tls.resolution-failed", "The system resolver returned no addresses."), ScopeLimitation],
            };
        }

        var considered = new List<IPAddress>(Math.Min(resolved.Length, _options.MaxAddresses));
        var seen = new HashSet<IPAddress>();
        foreach (var address in resolved)
        {
            if (address is null || !seen.Add(address)) continue;
            considered.Add(address);
            if (considered.Count == _options.MaxAddresses) break;
        }

        if (considered.Count == 0)
        {
            return new DiagnosticProbeResult
            {
                State = MeasurementState.Unavailable,
                Conclusion = EvidenceConclusion.Indeterminate,
                Evidence = [Ev("outcome", "resolution-failed"), Ev("stage", "resolve"), Ev("reason", "no-addresses")],
                Limitations = [new("net.tcp-tls.resolution-failed", "The system resolver returned no usable addresses."), ScopeLimitation],
            };
        }

        var rejected = 0;
        var rejectedKinds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var address in considered)
        {
            string category;
            bool allowed;
            if (_addressGate is null)
            {
                allowed = NetworkAddressPolicy.TryClassifyPublicUnicast(address, out category);
            }
            else
            {
                allowed = _addressGate(address);
                category = allowed ? "test-allowed" : "test-rejected";
            }

            if (!allowed)
            {
                rejected++;
                rejectedKinds.Add(category);
            }
        }

        if (rejected > 0)
        {
            return new DiagnosticProbeResult
            {
                State = MeasurementState.Unavailable,
                Conclusion = EvidenceConclusion.Indeterminate,
                Evidence =
                [
                    Ev("outcome", "address-rejected"),
                    Ev("stage", "resolution"),
                    Ev("address-policy", _addressGate is null ? "public-unicast-only" : "test-gate"),
                    Ev("addresses-considered", considered.Count),
                    Ev("rejected-addresses", rejected),
                    Ev("rejection-kinds", string.Join(",", rejectedKinds.Order(StringComparer.Ordinal))),
                ],
                Limitations =
                [
                    new("net.tcp-tls.address-rejected", "Only public unicast addresses are eligible; no socket was opened."),
                    ScopeLimitation,
                ],
            };
        }

        var attempts = new List<AttemptResult>(considered.Count);
        foreach (var address in considered)
        {
            if (StageBudget(TimeSpan.MaxValue, started) <= TimeSpan.Zero) break;
            var attempt = await TryAddressAsync(address, started, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (attempt.Kind == AttemptKind.Completed && attempt.Protocol == SslProtocols.Tls13)
            {
                return SupportedTls13(attempt.Protocol, attempts.Count + 1, considered.Count);
            }

            attempts.Add(attempt);
        }

        if (attempts.Count == 0) return TimedOut("total", 0, considered.Count);

        foreach (var attempt in attempts)
        {
            if (attempt.Kind == AttemptKind.Completed)
            {
                return OtherProtocol(attempt.Protocol, attempts.Count, considered.Count);
            }
        }

        foreach (var attempt in attempts)
        {
            if (attempt.Kind == AttemptKind.CertificateRejected)
            {
                return CertificateInvalid(attempt.CertificateErrors, attempts.Count, considered.Count);
            }
        }

        return FailedAttempt(attempts[^1], attempts.Count, considered.Count);
    }

    private async ValueTask<AttemptResult> TryAddressAsync(IPAddress address, long started, CancellationToken cancellationToken)
    {
        var connectBudget = StageBudget(_options.ConnectTimeout, started);
        if (connectBudget <= TimeSpan.Zero) return AttemptResult.TimedOut("connect");

        Stream stream;
        using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            connectCts.CancelAfter(connectBudget);
            try
            {
                stream = await _connector(address, _options.Port, connectCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && connectCts.IsCancellationRequested)
            {
                return AttemptResult.TimedOut("connect");
            }
            catch (SocketException) when (!cancellationToken.IsCancellationRequested && connectCts.IsCancellationRequested)
            {
                return AttemptResult.TimedOut("connect");
            }
            catch (SocketException ex)
            {
                return AttemptResult.Failed("connect", nameof(SocketException), ex.SocketErrorCode);
            }
            catch (IOException)
            {
                return AttemptResult.Failed("connect", nameof(IOException));
            }
        }

        if (stream is null) return AttemptResult.Failed("connect", "NullStream");
        cancellationToken.ThrowIfCancellationRequested();
        return await HandshakeAsync(stream, started, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<AttemptResult> HandshakeAsync(Stream transport, long started, CancellationToken cancellationToken)
    {
        var handshakeBudget = StageBudget(_options.HandshakeTimeout, started);
        var callbackInvoked = false;
        var policyErrors = SslPolicyErrors.None;
        using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (handshakeBudget > TimeSpan.Zero) handshakeCts.CancelAfter(handshakeBudget);

        var ssl = new SslStream(
            transport,
            leaveInnerStreamOpen: false,
            (_, _, _, errors) =>
            {
                callbackInvoked = true;
                policyErrors = errors;
                return errors == SslPolicyErrors.None;
            });

        AttemptResult result;
        try
        {
            if (handshakeBudget <= TimeSpan.Zero) return AttemptResult.TimedOut("handshake");
            var authOptions = new SslClientAuthenticationOptions
            {
                TargetHost = _options.Host,
                EnabledSslProtocols = SslProtocols.None,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                CertificateChainPolicy = _chainPolicyFactory?.Invoke(),
            };
            try
            {
                await ssl.AuthenticateAsClientAsync(authOptions, handshakeCts.Token).ConfigureAwait(false);
                result = !callbackInvoked || policyErrors != SslPolicyErrors.None
                    ? AttemptResult.Failed("handshake", "certificate-validation-not-observed")
                    : AttemptResult.Succeeded(ssl.SslProtocol);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && handshakeCts.IsCancellationRequested)
            {
                result = AttemptResult.TimedOut("handshake");
            }
            catch (AuthenticationException) when (!cancellationToken.IsCancellationRequested && handshakeCts.IsCancellationRequested)
            {
                result = AttemptResult.TimedOut("handshake");
            }
            catch (AuthenticationException) when (callbackInvoked && policyErrors != SslPolicyErrors.None)
            {
                result = AttemptResult.CertificateRejected(policyErrors);
            }
            catch (AuthenticationException)
            {
                result = AttemptResult.Failed("handshake", nameof(AuthenticationException));
            }
            catch (IOException)
            {
                result = AttemptResult.Failed("handshake", nameof(IOException));
            }
            catch (SocketException ex)
            {
                result = AttemptResult.Failed("handshake", nameof(SocketException), ex.SocketErrorCode);
            }
        }
        finally
        {
            try
            {
                await ssl.DisposeAsync().ConfigureAwait(false);
            }
            catch (IOException)
            {
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        return result;
    }

    private DiagnosticProbeResult SupportedTls13(SslProtocols protocol, int attempts, int considered) => new()
    {
        State = MeasurementState.Measured,
        Conclusion = EvidenceConclusion.Supported,
        Evidence =
        [
            Ev("outcome", "handshake-succeeded"),
            Ev("protocol", ProtocolName(protocol)),
            Ev("certificate", "valid"),
            Ev("attempts", attempts),
            Ev("addresses-considered", considered),
        ],
        Limitations = [ScopeLimitation],
    };

    private DiagnosticProbeResult OtherProtocol(SslProtocols protocol, int attempts, int considered) => new()
    {
        State = MeasurementState.Measured,
        Conclusion = EvidenceConclusion.NotSupported,
        Evidence =
        [
            Ev("outcome", "tls13-not-negotiated"),
            Ev("protocol", ProtocolName(protocol)),
            Ev("certificate", "valid"),
            Ev("attempts", attempts),
            Ev("addresses-considered", considered),
        ],
        Limitations =
        [
            new("net.tcp-tls.tls13-not-negotiated", "The handshake completed with " + ProtocolName(protocol) + "; only a negotiated TLS 1.3 session is treated as supported."),
            ScopeLimitation,
        ],
    };

    private DiagnosticProbeResult CertificateInvalid(SslPolicyErrors errors, int attempts, int considered) => new()
    {
        State = MeasurementState.Measured,
        Conclusion = EvidenceConclusion.NotSupported,
        Evidence =
        [
            Ev("outcome", "certificate-validation-failed"),
            Ev("certificate", "invalid"),
            Ev("certificate-errors", PolicyErrorNames(errors)),
            Ev("attempts", attempts),
            Ev("addresses-considered", considered),
        ],
        Limitations =
        [
            new("net.tcp-tls.certificate-validation-failed", "The platform TLS validator rejected the presented certificate for this target host."),
            ScopeLimitation,
        ],
    };

    private DiagnosticProbeResult FailedAttempt(AttemptResult attempt, int attempts, int considered)
    {
        var isTimeout = attempt.Kind == AttemptKind.TimedOut;
        var outcome = isTimeout ? "timed-out" : attempt.Stage + "-failed";
        var evidence = new List<DiagnosticEvidence>
        {
            Ev("outcome", outcome),
            Ev("stage", attempt.Stage),
            Ev("attempts", attempts),
            Ev("addresses-considered", considered),
        };
        if (attempt.ErrorType is not null) evidence.Add(Ev("error-type", attempt.ErrorType));
        if (attempt.SocketError is not null) evidence.Add(Ev("socket-error", attempt.SocketError.Value.ToString()));
        return new DiagnosticProbeResult
        {
            State = MeasurementState.Unavailable,
            Conclusion = EvidenceConclusion.Indeterminate,
            Evidence = evidence,
            Limitations =
            [
                new(Prefix + (isTimeout ? "timed-out" : attempt.Stage + "-failed"), attempt.Stage),
                ScopeLimitation,
            ],
        };
    }

    private static DiagnosticProbeResult TimedOut(string stage, int attempts, int considered) => new()
    {
        State = MeasurementState.Unavailable,
        Conclusion = EvidenceConclusion.Indeterminate,
        Evidence =
        [
            Ev("outcome", "timed-out"),
            Ev("stage", stage),
            Ev("attempts", attempts),
            Ev("addresses-considered", considered),
        ],
        Limitations = [new("net.tcp-tls.timed-out", stage), ScopeLimitation],
    };

    private static string ProtocolName(SslProtocols protocol) =>
        protocol == SslProtocols.Tls13 ? "tls13"
        : protocol == SslProtocols.Tls12 ? "tls12"
        : protocol == SslProtocols.None ? "none" : "other";

    private static string PolicyErrorNames(SslPolicyErrors errors)
    {
        var parts = new List<string>();
        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) parts.Add("not-available");
        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) parts.Add("name-mismatch");
        if ((errors & SslPolicyErrors.RemoteCertificateChainErrors) != 0) parts.Add("chain-errors");
        var known = SslPolicyErrors.RemoteCertificateNotAvailable | SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateChainErrors;
        if ((errors & ~known) != 0 || parts.Count == 0) parts.Add("unspecified");
        return string.Join(",", parts);
    }

    private static DiagnosticEvidence Ev(string suffix, string value) => new() { Key = Prefix + suffix, Value = value };
    private static DiagnosticEvidence Ev(string suffix, int value) => Ev(suffix, value.ToString(CultureInfo.InvariantCulture));

    private TimeSpan StageBudget(TimeSpan stageTimeout, long started)
    {
        var remaining = _options.TotalTimeout - Stopwatch.GetElapsedTime(started);
        if (remaining <= TimeSpan.Zero) return TimeSpan.Zero;
        return stageTimeout < remaining ? stageTimeout : remaining;
    }

    private static async ValueTask<IPAddress[]> ResolveWithDnsAsync(string host, CancellationToken cancellationToken)
    {
        return await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask<Stream> ConnectWithSocketAsync(IPAddress address, int port, CancellationToken cancellationToken)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
            if (socket.RemoteEndPoint is not IPEndPoint remote || !remote.Address.Equals(address) || remote.Port != port)
            {
                throw new IOException("The connected socket does not match the pinned endpoint.");
            }

            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private enum AttemptKind
    {
        Failed,
        Completed,
        CertificateRejected,
        TimedOut,
    }

    private readonly record struct AttemptResult
    {
        public AttemptKind Kind { get; init; }
        public SslProtocols Protocol { get; init; }
        public SslPolicyErrors CertificateErrors { get; init; }
        public string Stage { get; init; }
        public string? ErrorType { get; init; }
        public SocketError? SocketError { get; init; }

        public static AttemptResult Succeeded(SslProtocols protocol) => new()
        {
            Kind = AttemptKind.Completed,
            Protocol = protocol,
            Stage = "handshake",
        };

        public static AttemptResult CertificateRejected(SslPolicyErrors errors) => new()
        {
            Kind = AttemptKind.CertificateRejected,
            CertificateErrors = errors,
            Stage = "certificate-validation",
        };

        public static AttemptResult TimedOut(string stage) => new()
        {
            Kind = AttemptKind.TimedOut,
            Stage = stage,
            ErrorType = "timeout",
        };

        public static AttemptResult Failed(string stage, string errorType, SocketError? socketError = null) => new()
        {
            Kind = AttemptKind.Failed,
            Stage = stage,
            ErrorType = errorType,
            SocketError = socketError,
        };
    }
}
