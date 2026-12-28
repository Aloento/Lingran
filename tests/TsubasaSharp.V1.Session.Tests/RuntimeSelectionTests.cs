using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.V1.Session.Tests;

public sealed class RuntimeSelectionTests
{
    [Fact]
    public async Task Auto_skips_an_unhealthy_quic_candidate_without_connecting_it()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock) { Healthy = false };
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        var gate = new TestAuthenticationGate();
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, gate, SessionTestOps.FastNoProgressOptions(30_000), quic, t1);

        await runtime.StartAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(1, quic.HealthCalls);
        Assert.Equal(0, quic.ConnectCalls);
        Assert.Equal(1, t1.HealthCalls);
        Assert.Equal(1, t1.ConnectCalls);
        Assert.Single(gate.Calls);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, gate.Calls[0].CarrierKind);
        Assert.Equal(1, gate.Calls[0].Generation);
        Assert.Null(runtime.Status.PreviousCarrier);
        Assert.Null(runtime.Status.LastSwitchReason);
        Assert.Null(runtime.Status.LastReconnectReason);
        Assert.Equal(0, runtime.Status.SwitchesInWindow);
    }

    [Fact]
    public async Task Auto_treats_a_health_check_exception_as_unavailable_and_tries_the_next_candidate()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock)
        {
            HealthException = new InvalidOperationException("probe unavailable"),
        };
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic, t1);

        await runtime.StartAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(0, quic.ConnectCalls);
        Assert.Equal(1, t1.ConnectCalls);
    }

    [Fact]
    public async Task Explicit_t1_selection_does_not_contact_the_quic_factory()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        var gate = new TestAuthenticationGate();
        Ts1SessionRuntimeOptions options = SessionTestOps.FastNoProgressOptions(30_000, Ts1CarrierKind.T1TlsHttp2);
        await using var runtime = SessionTestOps.CreateRuntime(clock, gate, options, quic, t1);

        await runtime.StartAsync();

        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Equal(0, quic.HealthCalls);
        Assert.Equal(0, quic.ConnectCalls);
        Assert.Equal(1, t1.ConnectCalls);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, Assert.Single(gate.Calls).CarrierKind);
    }

    [Fact]
    public async Task Explicit_missing_carrier_fails_closed_without_falling_back_to_another_factory()
    {
        var clock = new TestClock();
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        var gate = new TestAuthenticationGate();
        Ts1SessionRuntimeOptions options = SessionTestOps.FastNoProgressOptions(30_000, Ts1CarrierKind.QuicHttp3);
        await using var runtime = SessionTestOps.CreateRuntime(clock, gate, options, t1);

        await runtime.StartAsync();

        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.ActiveSessionId);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Equal(0, t1.HealthCalls);
        Assert.Equal(0, t1.ConnectCalls);
        Assert.Empty(gate.Calls);
        Assert.Contains("No registered carrier", runtime.Status.LastError, StringComparison.Ordinal);
        Assert.False(await runtime.RetryNowAsync());
        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
    }

    [Fact]
    public async Task No_registered_factories_fails_closed()
    {
        var clock = new TestClock();
        var gate = new TestAuthenticationGate();
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, gate, SessionTestOps.FastNoProgressOptions(30_000));

        await runtime.StartAsync();

        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Empty(gate.Calls);
        Assert.Contains("No registered carrier", runtime.Status.LastError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unhealthy_candidates_back_off_then_exhaust_their_connect_budget()
    {
        var clock = new TestClock();
        long startedAt = clock.NowMs;
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock) { Healthy = false };
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock) { Healthy = false };
        var gate = new TestAuthenticationGate();
        Ts1SessionRuntimeOptions options = SessionTestOps.FastNoProgressOptions(30_000) with
        {
            InitialBackoffMs = 1_000,
            MaxBackoffMs = 30_000,
            MaxConnectRounds = 3,
        };
        await using var runtime = SessionTestOps.CreateRuntime(clock, gate, options, quic, t1);

        await runtime.StartAsync();
        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        long firstRetryAt = startedAt + 1_000;
        Assert.Equal(firstRetryAt, runtime.Status.NextRetryAtMs);
        Assert.Equal(1, runtime.Status.FailedConnectRounds);
        Assert.Equal(1, quic.HealthCalls);
        Assert.Equal(1, t1.HealthCalls);
        Assert.Equal(0, quic.ConnectCalls + t1.ConnectCalls);
        Assert.Empty(gate.Calls);

        clock.Advance(999);
        await runtime.PulseAsync();
        Assert.Equal(1, quic.HealthCalls);
        Assert.Equal(firstRetryAt, runtime.Status.NextRetryAtMs);

        clock.Advance(1);
        await runtime.PulseAsync();
        Assert.Equal(2, quic.HealthCalls);
        Assert.Equal(2, t1.HealthCalls);
        Assert.Equal(2, runtime.Status.FailedConnectRounds);
        Assert.Equal(clock.NowMs + 2_000, runtime.Status.NextRetryAtMs);

        clock.Advance(1_999);
        await runtime.PulseAsync();
        Assert.Equal(2, quic.HealthCalls);
        clock.Advance(1);
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);
        Assert.Equal(3, runtime.Status.FailedConnectRounds);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Equal(3, quic.HealthCalls);
        Assert.Equal(3, t1.HealthCalls);
        Assert.Equal(0, quic.ConnectCalls + t1.ConnectCalls);
        Assert.Equal(0, runtime.Status.SwitchesInWindow);

        int healthBeforeWait = quic.HealthCalls;
        clock.Advance(60_000);
        await runtime.PulseAsync();
        Assert.Equal(healthBeforeWait, quic.HealthCalls);
        Assert.Equal(Ts1RuntimeState.Unavailable, runtime.Status.State);

        quic.Healthy = true;
        Assert.True(await runtime.RetryNowAsync());
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.QuicHttp3, runtime.Status.CurrentCarrier);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(1, runtime.Status.Generation);
        Assert.Single(gate.Calls);
    }

    [Fact]
    public async Task Authentication_gate_rejection_faults_and_never_connects_or_falls_back()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        var gate = new TestAuthenticationGate { ThrowOnAuthorize = new UnauthorizedAccessException("gate rejected") };
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, gate, SessionTestOps.FastNoProgressOptions(30_000), quic, t1);

        await runtime.StartAsync();

        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Equal(0, quic.ConnectCalls);
        Assert.Equal(0, t1.HealthCalls);
        Assert.Equal(0, t1.ConnectCalls);
        Assert.Single(gate.Calls);
        Assert.Contains("authentication", runtime.Status.LastError, StringComparison.OrdinalIgnoreCase);

        clock.Advance(60_000);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Equal(0, quic.ConnectCalls);
        Assert.False(await runtime.RetryNowAsync());
    }

    [Fact]
    public async Task Fatal_connect_authentication_failure_does_not_try_a_fallback_carrier()
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock)
        {
            ConnectHandler = (_, _) => throw new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.AuthenticationFailed, "certificate rejected"),
        };
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic, t1);

        await runtime.StartAsync();

        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(0, t1.HealthCalls);
        Assert.Equal(0, t1.ConnectCalls);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Contains("refused", runtime.Status.LastError, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(Ts1CarrierCloseReason.AuthenticationFailed)]
    [InlineData(Ts1CarrierCloseReason.ProtocolError)]
    public async Task Fatal_carrier_closure_faults_without_reconnecting(Ts1CarrierCloseReason reason)
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock);
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic, t1);
        await runtime.StartAsync();
        Ts1Session oldSession = runtime.CurrentSession!;

        quic.LatestClientConnection.SimulateCarrierClosure(reason, "fatal test closure");
        await runtime.PulseAsync();

        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.True(oldSession.Status.IsClosed);
        Assert.True(oldSession.Status.ClosedByCarrier);
        Assert.Equal(1, quic.ConnectCalls);
        Assert.Equal(0, t1.HealthCalls);
        Assert.Equal(0, t1.ConnectCalls);
        Assert.Null(runtime.Status.NextRetryAtMs);
        Assert.Equal(reason, runtime.Status.LastCarrierCloseReason);

        clock.Advance(60_000);
        await runtime.PulseAsync();
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Equal(1, quic.ConnectCalls);
    }

    public static IEnumerable<object[]> InvalidSecurityEvidence()
    {
        yield return new object[] { new Ts1CarrierSecurityEvidence(Ts1TransportSecurity.VerifiedTls13, true, UsedZeroRtt: true) };
        yield return new object[] { new Ts1CarrierSecurityEvidence(Ts1TransportSecurity.VerifiedTls13, Authenticated: false, UsedZeroRtt: false) };
        yield return new object[] { new Ts1CarrierSecurityEvidence(Ts1TransportSecurity.Unknown, true, false) };
        yield return new object[] { default(Ts1CarrierSecurityEvidence) };
    }

    [Theory]
    [MemberData(nameof(InvalidSecurityEvidence))]
    public async Task Invalid_carrier_security_evidence_is_aborted_before_any_ts1_packet(Ts1CarrierSecurityEvidence evidence)
    {
        var clock = new TestClock();
        var quic = new MemoryCarrierFactory(Ts1CarrierKind.QuicHttp3, clock)
        {
            ConfigureClientConnection = connection => connection.Security = evidence,
        };
        var t1 = new MemoryCarrierFactory(Ts1CarrierKind.T1TlsHttp2, clock);
        await using var runtime = SessionTestOps.CreateRuntime(
            clock, new TestAuthenticationGate(), SessionTestOps.FastNoProgressOptions(30_000), quic, t1);

        await runtime.StartAsync();

        Assert.False(evidence.IsProductionReady);
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        MemoryCarrierConnection rejected = quic.LatestClientConnection;
        Assert.Equal(0, rejected.SendCount);
        Assert.True(rejected.AbortCount >= 1);
        Assert.Equal(1, rejected.DisposeCount);
        Assert.Equal(0, rejected.Peer!.SendCount);
        Assert.Equal(0, t1.HealthCalls);
        Assert.Equal(0, t1.ConnectCalls);
        Assert.Null(runtime.Status.NextRetryAtMs);
    }

    [Fact]
    public void Server_helper_rejects_an_unverified_carrier_connection()
    {
        var clock = new TestClock();
        var connection = new MemoryCarrierConnection(Ts1CarrierKind.T1TlsHttp2, 256)
        {
            Security = new Ts1CarrierSecurityEvidence(Ts1TransportSecurity.Unknown, false, false),
        };

        Ts1SessionException exception = Assert.Throws<Ts1SessionException>(
            () => Ts1ServerSession.Create(connection, clock: clock, tickIntervalMs: 0));
        Assert.Equal(Ts1SessionErrorKind.SecurityPolicy, exception.Kind);
    }

}