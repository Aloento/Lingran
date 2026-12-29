using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Diagnostics.Host.Tests;

public sealed class TcpTlsProbeTests
{
    private const string Prefix = "net.tcp-tls.";
    private const string TargetHost = "pinned.example";

    [Fact]
    public async Task ValidTrustedTls12Handshake_IsMeasuredButTls13IsNotNegotiated()
    {
        var now = DateTimeOffset.UtcNow;
        using var root = TestCertificates.CreateRoot(now.AddDays(-1), now.AddDays(30));
        using var serverCertificate = TestCertificates.CreateServerCertificate(
            root, TargetHost, now.AddDays(-1), now.AddDays(7));
        using var rootPublic = TestCertificates.PublicOnly(root);
        await using var server = new LoopbackTlsServer(serverCertificate, SslProtocols.Tls12);

        // TargetHost is a reserved .example name. The injected resolver, not DNS, supplies the pinned address.
        var probe = CreateLoopbackProbe(LocalOptions(server.Port), TrustRoot(rootPublic));
        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
        Assert.Equal("tls13-not-negotiated", EvidenceValue(result, "outcome"));
        Assert.Equal("tls12", EvidenceValue(result, "protocol"));
        Assert.Equal("valid", EvidenceValue(result, "certificate"));
        Assert.Equal("1", EvidenceValue(result, "attempts"));
        Assert.Equal("1", EvidenceValue(result, "addresses-considered"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "tls13-not-negotiated"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "handshake-only"));
        Assert.False(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "certificate-validation-failed"));
    }

    [Tls13PlatformFact]
    public async Task ValidTrustedTls13Handshake_IsMeasuredAndSupported()
    {
        var now = DateTimeOffset.UtcNow;
        using var root = TestCertificates.CreateRoot(now.AddDays(-1), now.AddDays(30));
        using var serverCertificate = TestCertificates.CreateServerCertificate(
            root, TargetHost, now.AddDays(-1), now.AddDays(7));
        using var rootPublic = TestCertificates.PublicOnly(root);
        await using var server = new LoopbackTlsServer(serverCertificate, SslProtocols.Tls13);

        var probe = CreateLoopbackProbe(LocalOptions(server.Port), TrustRoot(rootPublic));
        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.True(result.State == MeasurementState.Measured, DescribeResult(result));
        Assert.True(result.Conclusion == EvidenceConclusion.Supported, DescribeResult(result));
        Assert.Equal("handshake-succeeded", EvidenceValue(result, "outcome"));
        Assert.Equal("tls13", EvidenceValue(result, "protocol"));
        Assert.Equal("valid", EvidenceValue(result, "certificate"));
        Assert.Equal("1", EvidenceValue(result, "attempts"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "handshake-only"));
        Assert.False(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "tls13-not-negotiated"));
    }

    [Fact]
    public async Task HostnameMismatch_IsCertificateInvalid_NotANetworkFailure()
    {
        var now = DateTimeOffset.UtcNow;
        using var root = TestCertificates.CreateRoot(now.AddDays(-1), now.AddDays(30));
        using var serverCertificate = TestCertificates.CreateServerCertificate(
            root, TargetHost, now.AddDays(-1), now.AddDays(7));
        using var rootPublic = TestCertificates.PublicOnly(root);
        await using var server = new LoopbackTlsServer(serverCertificate, SslProtocols.Tls12);

        var probe = CreateLoopbackProbe(LocalOptions(server.Port, "other.example"), TrustRoot(rootPublic));
        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
        Assert.Equal("certificate-validation-failed", EvidenceValue(result, "outcome"));
        Assert.Equal("invalid", EvidenceValue(result, "certificate"));
        Assert.Contains("name-mismatch", EvidenceValue(result, "certificate-errors") ?? string.Empty, StringComparison.Ordinal);
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "certificate-validation-failed"));
    }

    [Fact]
    public async Task UntrustedChain_IsCertificateInvalidWithChainEvidence()
    {
        var now = DateTimeOffset.UtcNow;
        using var root = TestCertificates.CreateRoot(now.AddDays(-1), now.AddDays(30));
        using var serverCertificate = TestCertificates.CreateServerCertificate(
            root, TargetHost, now.AddDays(-1), now.AddDays(7));
        await using var server = new LoopbackTlsServer(serverCertificate, SslProtocols.Tls12);

        var probe = CreateLoopbackProbe(LocalOptions(server.Port), chainPolicy: null);
        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
        Assert.Equal("certificate-validation-failed", EvidenceValue(result, "outcome"));
        Assert.Equal("invalid", EvidenceValue(result, "certificate"));
        Assert.Contains("chain-errors", EvidenceValue(result, "certificate-errors") ?? string.Empty, StringComparison.Ordinal);
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "certificate-validation-failed"));
    }

    [Fact]
    public async Task ExpiredCertificate_IsCertificateInvalid()
    {
        var now = DateTimeOffset.UtcNow;
        using var root = TestCertificates.CreateRoot(now.AddDays(-30), now.AddDays(30));
        using var serverCertificate = TestCertificates.CreateServerCertificate(
            root, TargetHost, now.AddDays(-10), now.AddDays(-1));
        using var rootPublic = TestCertificates.PublicOnly(root);
        await using var server = new LoopbackTlsServer(serverCertificate, SslProtocols.Tls12);

        var probe = CreateLoopbackProbe(LocalOptions(server.Port), TrustRoot(rootPublic));
        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
        Assert.Equal("certificate-validation-failed", EvidenceValue(result, "outcome"));
        Assert.Equal("invalid", EvidenceValue(result, "certificate"));
        Assert.Contains("chain-errors", EvidenceValue(result, "certificate-errors") ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DefaultAddressGate_RejectsLoopbackWithoutOpeningASocket()
    {
        var options = LocalOptions(443);
        var probe = new TcpTlsDiagnosticProbe(
            options,
            resolver: ResolveTo(HostProbeTestData.V4(1, 1, 1, 1), IPAddress.Loopback));

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("address-rejected", EvidenceValue(result, "outcome"));
        Assert.Equal("resolution", EvidenceValue(result, "stage"));
        Assert.Equal("public-unicast-only", EvidenceValue(result, "address-policy"));
        Assert.Equal("2", EvidenceValue(result, "addresses-considered"));
        Assert.Equal("1", EvidenceValue(result, "rejected-addresses"));
        Assert.Equal("loopback", EvidenceValue(result, "rejection-kinds"));
        Assert.Null(EvidenceValue(result, "attempts"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "address-rejected"));
    }

    [Fact]
    public async Task ResolveTimeout_IsReportedAsUnavailableTimeout()
    {
        var options = LocalOptions(443) with
        {
            ResolveTimeout = TimeSpan.FromMilliseconds(100),
            TotalTimeout = TimeSpan.FromSeconds(2),
        };
        var probe = new TcpTlsDiagnosticProbe(options, resolver: ResolveNeverAsync);

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        AssertOutcome(result, "timed-out", "resolve", "0", "0");
    }

    [Fact]
    public async Task ConnectTimeout_IsReportedAsUnavailableTimeout()
    {
        var options = LocalOptions(443) with
        {
            ConnectTimeout = TimeSpan.FromMilliseconds(100),
            HandshakeTimeout = TimeSpan.FromSeconds(1),
            TotalTimeout = TimeSpan.FromSeconds(2),
        };
        var probe = new TcpTlsDiagnosticProbe(
            options,
            resolver: ResolveTo(HostProbeTestData.V4(1, 1, 1, 1)),
            connector: ConnectNeverAsync,
            addressGate: _ => true);

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);

        AssertOutcome(result, "timed-out", "connect", "1", "1");
        Assert.Equal("timeout", EvidenceValue(result, "error-type"));
    }

    [Fact]
    public async Task HandshakeTimeout_IsReportedAsUnavailableTimeout()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var acceptCancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var acceptTask = listener.AcceptTcpClientAsync(acceptCancellation.Token);
        var options = LocalOptions(port) with
        {
            ConnectTimeout = TimeSpan.FromSeconds(1),
            HandshakeTimeout = TimeSpan.FromMilliseconds(100),
            TotalTimeout = TimeSpan.FromSeconds(2),
        };
        var probe = CreateLoopbackProbe(options);

        var result = await probe.ProbeAsync(Context(), CancellationToken.None);
        using var accepted = await acceptTask;

        AssertOutcome(result, "timed-out", "handshake", "1", "1");
        Assert.Equal("timeout", EvidenceValue(result, "error-type"));
    }

    [Fact]
    public async Task CallerCancellation_PropagatesOperationCancelled()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = LocalOptions(443);
        var probe = new TcpTlsDiagnosticProbe(
            options,
            resolver: async (_, cancellationToken) =>
            {
                started.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
                return [];
            });
        using var cancellation = new CancellationTokenSource();
        var run = probe.ProbeAsync(Context(), cancellation.Token).AsTask();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("https://example.com")]
    [InlineData("example.com:443")]
    [InlineData("*.example.com")]
    [InlineData("bad_label.example")]
    [InlineData("-bad.example")]
    [InlineData("bad-.example")]
    [InlineData("a..example")]
    public void Constructor_RejectsNonHostnameTargets(string host)
    {
        var options = new TcpTlsProbeOptions { Host = host, Port = 443 };
        Assert.ThrowsAny<ArgumentException>(() => new TcpTlsDiagnosticProbe(options));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void Constructor_RejectsInvalidPort(int port)
    {
        var options = new TcpTlsProbeOptions { Host = "example.com", Port = port };
        Assert.ThrowsAny<ArgumentException>(() => new TcpTlsDiagnosticProbe(options));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(17)]
    public void Constructor_RejectsAddressLimitOutsideHardBounds(int maxAddresses)
    {
        var options = new TcpTlsProbeOptions { Host = "example.com", Port = 443, MaxAddresses = maxAddresses };
        Assert.ThrowsAny<ArgumentException>(() => new TcpTlsDiagnosticProbe(options));
    }

    [Fact]
    public void Constructor_RejectsTimeoutOutsideHardBounds()
    {
        var valid = new TcpTlsProbeOptions { Host = "example.com", Port = 443 };
        var invalid = new[]
        {
            valid with { ResolveTimeout = TimeSpan.Zero },
            valid with { ResolveTimeout = TimeSpan.FromSeconds(61) },
            valid with { ConnectTimeout = TimeSpan.Zero },
            valid with { HandshakeTimeout = TimeSpan.FromSeconds(61) },
            valid with { TotalTimeout = TimeSpan.FromSeconds(121) },
        };
        foreach (var options in invalid)
            Assert.ThrowsAny<ArgumentException>(() => new TcpTlsDiagnosticProbe(options));
    }

    private static DiagnosticProbeContext Context() =>
        HostProbeTestData.CreateProbeContext(HostProbeRegistration.TcpTlsCheckId);

    private static TcpTlsProbeOptions LocalOptions(int port, string host = TargetHost) => new()
    {
        Host = host,
        Port = port,
        MaxAddresses = 4,
        ResolveTimeout = TimeSpan.FromSeconds(1),
        ConnectTimeout = TimeSpan.FromSeconds(2),
        HandshakeTimeout = TimeSpan.FromSeconds(5),
        TotalTimeout = TimeSpan.FromSeconds(10),
    };

    private static TcpTlsDiagnosticProbe CreateLoopbackProbe(
        TcpTlsProbeOptions options, Func<X509ChainPolicy>? chainPolicy = null) =>
        new(options,
            resolver: ResolveTo(IPAddress.Loopback),
            chainPolicyFactory: chainPolicy,
            addressGate: _ => true);

    private static TcpTlsAddressResolver ResolveTo(params IPAddress[] addresses) =>
        (_, _) => new ValueTask<IPAddress[]>(addresses);

    private static Func<X509ChainPolicy> TrustRoot(X509Certificate2 root) => () =>
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.CustomTrustStore.Add(root);
        return policy;
    };

    private static async ValueTask<IPAddress[]> ResolveNeverAsync(string host, CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        return [];
    }

    private static async ValueTask<Stream> ConnectNeverAsync(
        IPAddress address, int port, CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        throw new IOException("The cancellation token was not honored.");
    }

    private static string? EvidenceValue(DiagnosticProbeResult result, string suffix) =>
        HostProbeTestData.EvidenceValue(result.Evidence, Prefix + suffix);

    private static string DescribeResult(DiagnosticProbeResult result)
    {
        var evidence = string.Join("; ", result.Evidence.Select(item => item.Key + "=" + item.Value));
        var limitations = string.Join("; ", result.Limitations.Select(item => item.Key + (item.Detail is null ? "" : ":" + item.Detail)));
        return $"state={result.State}, conclusion={result.Conclusion}, evidence=[{evidence}], limitations=[{limitations}]";
    }

    private static void AssertOutcome(
        DiagnosticProbeResult result, string outcome, string stage, string attempts, string considered)
    {
        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal(outcome, EvidenceValue(result, "outcome"));
        Assert.Equal(stage, EvidenceValue(result, "stage"));
        Assert.Equal(attempts, EvidenceValue(result, "attempts"));
        Assert.Equal(considered, EvidenceValue(result, "addresses-considered"));
    }
}
