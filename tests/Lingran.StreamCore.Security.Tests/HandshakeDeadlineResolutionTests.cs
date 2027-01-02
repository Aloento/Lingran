using System.Diagnostics;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Security.Tests;

public sealed class HandshakeDeadlineResolutionTests
{
    private sealed class SilentDatagramTransport : IStreamCoreDatagramTransport
    {
        private int _sent;

        public int Sent => Volatile.Read(ref _sent);

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _sent);
            return ValueTask.CompletedTask;
        }

        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public void Derived_cookie_handshake_options_cover_the_ten_second_default_deadline()
    {
        var options = new StreamCoreTlsClientOptions();
        StreamCoreHandshakeOptions resolved = StreamCoreTlsSecurity.ResolveHandshakeOptions(options);

        Assert.Equal(9_975, resolved.HandshakeTimeoutMs);
        Assert.Equal(50, resolved.RetransmitMs);
        Assert.Null(options.HandshakeOptions);
    }

    [Theory]
    [InlineData(150, 125, 37)]
    [InlineData(700, 675, 50)]
    [InlineData(1_000, 975, 50)]
    [InlineData(30_000, 29_975, 50)]
    public void Derived_cookie_deadline_tracks_HandshakeTimeout(int timeoutMs, int expectedTimeoutMs, int expectedRetransmitMs)
    {
        var options = new StreamCoreTlsClientOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(timeoutMs) };
        StreamCoreHandshakeOptions resolved = StreamCoreTlsSecurity.ResolveHandshakeOptions(options);

        Assert.Equal(expectedTimeoutMs, resolved.HandshakeTimeoutMs);
        Assert.Equal(expectedRetransmitMs, resolved.RetransmitMs);
        Assert.InRange(resolved.HandshakeTimeoutMs, 10, 120_000);
        Assert.InRange(resolved.RetransmitMs, 5, resolved.HandshakeTimeoutMs - 1);
    }

    [Fact]
    public void Derived_cookie_options_clamp_extreme_deadlines_to_streamcore_limits()
    {
        var tiny = new StreamCoreTlsClientOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(1) };
        StreamCoreHandshakeOptions small = StreamCoreTlsSecurity.ResolveHandshakeOptions(tiny);
        Assert.Equal(10, small.HandshakeTimeoutMs);
        Assert.Equal(5, small.RetransmitMs);

        var huge = new StreamCoreTlsClientOptions { HandshakeTimeout = TimeSpan.FromDays(1) };
        StreamCoreHandshakeOptions large = StreamCoreTlsSecurity.ResolveHandshakeOptions(huge);
        Assert.Equal(120_000, large.HandshakeTimeoutMs);
        Assert.Equal(50, large.RetransmitMs);
    }

    [Fact]
    public void Explicit_HandshakeOptions_are_used_unchanged()
    {
        var explicitOptions = new StreamCoreHandshakeOptions { HandshakeTimeoutMs = 3_210, RetransmitMs = 17 };
        var options = new StreamCoreTlsClientOptions { HandshakeOptions = explicitOptions };

        Assert.Same(explicitOptions, StreamCoreTlsSecurity.ResolveHandshakeOptions(options));
    }

    [Fact]
    public async Task Cookie_handshake_honors_a_short_configured_deadline_and_retransmits_before_it()
    {
        using TestCertificateAuthority authority = TestCertificateAuthority.Create();
        const int timeoutMs = 300;
        var transport = new SilentDatagramTransport();
        var options = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost",
            TrustRoots = [authority.Root],
            BearerToken = new string('A', 43),
            HandshakeTimeout = TimeSpan.FromMilliseconds(timeoutMs),
            AdmissionTimeout = TimeSpan.FromMilliseconds(timeoutMs),
            TlsBackend = StreamCoreTlsBackend.Portable,
        };

        var stopwatch = Stopwatch.StartNew();
        StreamCoreTlsException failure = await Assert.ThrowsAsync<StreamCoreTlsException>(() =>
            StreamCoreTlsSecurity.CreateClientAsync(transport, options, CancellationToken.None)
                .WaitAsync(TimeSpan.FromSeconds(5)));
        stopwatch.Stop();

        Assert.True(failure.Kind is StreamCoreTlsFailureKind.StreamCoreError or StreamCoreTlsFailureKind.Timeout, failure.ToString());
        Assert.True(failure.InnerException is TimeoutException or OperationCanceledException, failure.ToString());
        Assert.Contains("The StreamCore cookie handshake", failure.Message, StringComparison.Ordinal);
        Assert.InRange(stopwatch.ElapsedMilliseconds, timeoutMs - 100, 1_500);
        Assert.True(transport.Sent >= 2, $"Expected Hello retransmissions within the derived deadline, observed {transport.Sent} sends.");
    }
}
