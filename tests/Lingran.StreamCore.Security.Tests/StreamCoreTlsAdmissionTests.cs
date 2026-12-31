using System.Text;
using Lingran.Auth;

namespace Lingran.StreamCore.Security.Tests;

public sealed class StreamCoreTlsAdmissionTests
{
    private static readonly string CanonicalToken = new('A', 43);
    private static readonly byte[] HeaderPrefix = [0x54, 0x53, 0x31, 0x51, 0x01, 0x00];

    [Fact]
    public void Constants_match_existing_TS1Q_wire_format()
    {
        Assert.Equal("TS1Q", Encoding.ASCII.GetString(StreamCoreTlsAdmission.Magic));
        Assert.Equal(1, StreamCoreTlsAdmission.Version);
        Assert.Equal(0, StreamCoreTlsAdmission.Reserved);
        Assert.Equal(8, StreamCoreTlsAdmission.HeaderSize);
        Assert.Equal(43, StreamCoreTlsAdmission.MaximumTokenBytes);
        Assert.Equal(51, StreamCoreTlsAdmission.MaximumFrameBytes);
        Assert.Equal(0, StreamCoreTlsAdmission.Accepted);
        Assert.Equal(1, StreamCoreTlsAdmission.Rejected);
    }

    [Fact]
    public void EncodeRequest_produces_the_exact_8_byte_header_and_43_byte_token_frame()
    {
        byte[] frame = StreamCoreTlsAdmission.EncodeRequest(CanonicalToken);

        Assert.Equal(51, frame.Length);
        Assert.Equal(HeaderPrefix, frame[..6]);
        Assert.Equal(43, (frame[6] << 8) | frame[7]);
        Assert.Equal(Encoding.ASCII.GetBytes(CanonicalToken), frame[8..]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+")]
    public void EncodeRequest_rejects_missing_or_noncanonical_credentials(string? token)
    {
        Assert.Throws<ArgumentNullException>(() => StreamCoreTlsAdmission.EncodeRequest(null!));
        if (token is not null)
            Assert.Throws<ArgumentException>(() => StreamCoreTlsAdmission.EncodeRequest(token));
    }

    [Fact]
    public async Task Client_and_server_roundtrip_with_one_byte_fragmented_writes_is_not_EOF()
    {
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (issuedToken, issued) = await TestTokens.IssueAsync(service);
        using (issued)
        {
            (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create(clientChunkSize: 1, serverChunkSize: 1);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            Task<BearerTokenIdentity> acceptTask = StreamCoreTlsAdmission.AcceptAsync(server.Stream, service, timeout.Token).AsTask();
            Task clientTask = StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, issuedToken, timeout.Token).AsTask();
            BearerTokenIdentity identity = await acceptTask;
            await clientTask;

            Assert.Equal(issued.TokenId, identity.TokenId);
            Assert.Equal(issued.DeviceId, identity.DeviceId);
            Assert.Equal(issued.Label, identity.Label);

            // Admission is a bounded in-band prefix; the same stream carries application bytes afterwards.
            byte[] outgoing = Encoding.ASCII.GetBytes("after-admission");
            await client.Stream.WriteAsync(outgoing, timeout.Token);
            byte[] incoming = new byte[outgoing.Length];
            int read = 0;
            while (read < incoming.Length)
            {
                int count = await server.Stream.ReadAsync(incoming.AsMemory(read), timeout.Token);
                Assert.True(count > 0);
                read += count;
            }
            Assert.Equal(outgoing, incoming);
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task ReadRequest_accepts_every_single_write_chunk_without_treating_it_as_EOF()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create(clientChunkSize: 1);
        byte[] frame = StreamCoreTlsAdmission.EncodeRequest(CanonicalToken);
        Task writeTask = client.Stream.WriteAsync(frame).AsTask();
        string token = await StreamCoreTlsAdmission.ReadRequestAsync(server.Stream);
        await writeTask;
        Assert.Equal(CanonicalToken, token);
        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    [Fact]
    public async Task Missing_token_frame_fails_closed_without_calling_the_authenticator()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        byte[] missing = [0x54, 0x53, 0x31, 0x51, 0x01, 0x00, 0x00, 0x00];
        await client.Stream.WriteAsync(missing);
        await client.CompleteWritingAsync();
        int calls = 0;
        StreamCoreTlsException error = await Assert.ThrowsAsync<StreamCoreTlsException>(() =>
            StreamCoreTlsAdmission.AcceptAsync(server.Stream, (_, _) =>
            {
                Interlocked.Increment(ref calls);
                return ValueTask.FromResult(default(BearerTokenAuthenticationResult));
            }).AsTask());
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionMissingToken, error.Kind);
        Assert.Equal(0, calls);
        await AssertNoResponseWasWrittenAsync(client, server, client);
    }

    [Fact]
    public async Task Oversized_token_length_is_rejected_before_reading_body_or_calling_authenticator()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        byte[] oversizedHeader = [0x54, 0x53, 0x31, 0x51, 0x01, 0x00, 0x00, 0x2C]; // 44 > 43
        await client.Stream.WriteAsync(oversizedHeader);
        int calls = 0;
        StreamCoreTlsException error = await Assert.ThrowsAsync<StreamCoreTlsException>(() =>
            StreamCoreTlsAdmission.AcceptAsync(server.Stream, (_, _) =>
            {
                Interlocked.Increment(ref calls);
                return ValueTask.FromResult(default(BearerTokenAuthenticationResult));
            }).AsTask());
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionOversized, error.Kind);
        Assert.Equal(0, calls);
        await AssertNoResponseWasWrittenAsync(client, server, client);
    }

    [Fact]
    public async Task Truncated_header_and_body_fail_closed()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        await client.Stream.WriteAsync(new byte[] { 0x54, 0x53, 0x31 });
        await client.CompleteWritingAsync();
        StreamCoreTlsException headerError = await Assert.ThrowsAsync<StreamCoreTlsException>(() =>
            StreamCoreTlsAdmission.ReadRequestAsync(server.Stream).AsTask());
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionTruncated, headerError.Kind);
        await client.DisposeAsync();
        await server.DisposeAsync();

        (client, server) = TlsTestPair.Create();
        byte[] frame = StreamCoreTlsAdmission.EncodeRequest(CanonicalToken);
        await client.Stream.WriteAsync(frame.AsMemory(0, frame.Length - 3));
        await client.CompleteWritingAsync();
        StreamCoreTlsException bodyError = await Assert.ThrowsAsync<StreamCoreTlsException>(() =>
            StreamCoreTlsAdmission.ReadRequestAsync(server.Stream).AsTask());
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionTruncated, bodyError.Kind);
        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    [Fact]
    public async Task Malformed_magic_version_reserved_and_noncanonical_token_are_rejected()
    {
        byte[][] invalidFrames =
        [
            [0x42, 0x53, 0x31, 0x51, 0x01, 0x00, 0x00, 0x01, (byte)'A'],
            [0x54, 0x53, 0x31, 0x51, 0x02, 0x00, 0x00, 0x01, (byte)'A'],
            [0x54, 0x53, 0x31, 0x51, 0x01, 0x01, 0x00, 0x01, (byte)'A'],
            BuildTokenFrame(new string('A', 42) + "="),
            BuildTokenFrame(new string('A', 42) + "+"),
            BuildTokenFrame(new string('A', 42) + "B"),
            BuildTokenFrame("Bearer " + new string('A', 36)),
        ];

        foreach (byte[] frame in invalidFrames)
        {
            (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
            await client.Stream.WriteAsync(frame);
            StreamCoreTlsException error = await Assert.ThrowsAsync<StreamCoreTlsException>(() =>
                StreamCoreTlsAdmission.ReadRequestAsync(server.Stream).AsTask());
            Assert.Equal(StreamCoreTlsFailureKind.AdmissionMalformed, error.Kind);
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Invalid_and_truncated_admission_responses_are_rejected()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        await server.Stream.WriteAsync(new byte[] { 2 });
        StreamCoreTlsException invalid = await Assert.ThrowsAsync<StreamCoreTlsException>(() =>
            StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, CanonicalToken).AsTask());
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionMalformed, invalid.Kind);
        await client.DisposeAsync();
        await server.DisposeAsync();

        (client, server) = TlsTestPair.Create();
        await server.CompleteWritingAsync();
        StreamCoreTlsException truncated = await Assert.ThrowsAsync<StreamCoreTlsException>(() =>
            StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, CanonicalToken).AsTask());
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionTruncated, truncated.Kind);
        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    [Fact]
    public async Task Accept_with_real_BearerTokenService_succeeds_and_returns_existing_identity()
    {
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service, "laptop");
        using (issued)
        {
            (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
            Task<BearerTokenIdentity> acceptTask = StreamCoreTlsAdmission.AcceptAsync(server.Stream, service).AsTask();
            Task clientTask = StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, token).AsTask();
            BearerTokenIdentity identity = await acceptTask;
            await clientTask;
            Assert.Equal(issued.TokenId, identity.TokenId);
            Assert.Equal(issued.DeviceId, identity.DeviceId);
            Assert.Equal("laptop", identity.Label);
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Wrong_token_is_rejected_with_NotFound_but_client_only_learns_generic_rejection()
    {
        (BearerTokenService service, _) = TestTokens.CreateService();
        string wrongToken = new('A', 43);
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        Task<BearerTokenIdentity> acceptTask = StreamCoreTlsAdmission.AcceptAsync(server.Stream, service).AsTask();
        Task clientTask = StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, wrongToken).AsTask();
        StreamCoreTlsException serverError = await Assert.ThrowsAsync<StreamCoreTlsException>(() => acceptTask);
        StreamCoreTlsException clientError = await Assert.ThrowsAsync<StreamCoreTlsException>(() => clientTask);
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, serverError.Kind);
        Assert.Equal(BearerTokenFailureReason.NotFound, serverError.AdmissionFailureReason);
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, clientError.Kind);
        Assert.Null(clientError.AdmissionFailureReason);
        Assert.DoesNotContain(wrongToken, serverError.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(wrongToken, clientError.Message, StringComparison.Ordinal);
        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    [Fact]
    public async Task Expired_token_is_rejected_at_the_exclusive_expiry_time()
    {
        ManualTimeProvider clock = new(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        (BearerTokenService service, _) = TestTokens.CreateService(clock);
        var (token, issued) = await TestTokens.IssueAsync(service, "expiring", TimeSpan.FromMinutes(1));
        string secret = token;
        issued.Dispose();
        clock.Advance(TimeSpan.FromMinutes(1));

        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        Task<BearerTokenIdentity> acceptTask = StreamCoreTlsAdmission.AcceptAsync(server.Stream, service).AsTask();
        Task clientTask = StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, secret).AsTask();
        StreamCoreTlsException serverError = await Assert.ThrowsAsync<StreamCoreTlsException>(() => acceptTask);
        StreamCoreTlsException clientError = await Assert.ThrowsAsync<StreamCoreTlsException>(() => clientTask);
        Assert.Equal(BearerTokenFailureReason.Expired, serverError.AdmissionFailureReason);
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, clientError.Kind);
        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    [Fact]
    public async Task Revoked_token_is_rejected_immediately()
    {
        (BearerTokenService service, _) = TestTokens.CreateService();
        var (token, issued) = await TestTokens.IssueAsync(service);
        using (issued)
        {
            Assert.True(await service.RevokeAsync(issued.TokenId));
            (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
            Task<BearerTokenIdentity> acceptTask = StreamCoreTlsAdmission.AcceptAsync(server.Stream, service).AsTask();
            Task clientTask = StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, token).AsTask();
            StreamCoreTlsException serverError = await Assert.ThrowsAsync<StreamCoreTlsException>(() => acceptTask);
            StreamCoreTlsException clientError = await Assert.ThrowsAsync<StreamCoreTlsException>(() => clientTask);
            Assert.Equal(BearerTokenFailureReason.Revoked, serverError.AdmissionFailureReason);
            Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, clientError.Kind);
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Authenticator_exception_fails_closed_as_rejection_without_leaking_details()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        Task<BearerTokenAuthenticationResult> throwing = Task.FromException<BearerTokenAuthenticationResult>(new InvalidOperationException("store unavailable"));
        Task<BearerTokenIdentity> acceptTask = StreamCoreTlsAdmission.AcceptAsync(
            server.Stream,
            (_, _) => new ValueTask<BearerTokenAuthenticationResult>(throwing)).AsTask();
        Task clientTask = StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, CanonicalToken).AsTask();
        StreamCoreTlsException serverError = await Assert.ThrowsAsync<StreamCoreTlsException>(() => acceptTask);
        StreamCoreTlsException clientError = await Assert.ThrowsAsync<StreamCoreTlsException>(() => clientTask);
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, serverError.Kind);
        Assert.Equal(BearerTokenFailureReason.None, serverError.AdmissionFailureReason);
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, clientError.Kind);
        Assert.DoesNotContain("store unavailable", serverError.Message, StringComparison.Ordinal);
        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    [Fact]
    public async Task Admission_helpers_honor_cancellation_and_do_not_hang_on_silent_peers()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StreamCoreTlsAdmission.AcceptAsync(server.Stream, (_, _) => ValueTask.FromResult(default(BearerTokenAuthenticationResult)), cts.Token).AsTask());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StreamCoreTlsAdmission.ClientAdmitAsync(client.Stream, CanonicalToken, cts.Token).AsTask());
        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    private static byte[] BuildTokenFrame(string token)
    {
        byte[] body = Encoding.ASCII.GetBytes(token);
        byte[] frame = new byte[8 + body.Length];
        HeaderPrefix.CopyTo(frame, 0);
        frame[6] = (byte)(body.Length >> 8);
        frame[7] = (byte)body.Length;
        body.CopyTo(frame, 8);
        return frame;
    }

    private static async Task AssertNoResponseWasWrittenAsync(InMemoryTlsCarrier client, InMemoryTlsCarrier server, InMemoryTlsCarrier readerSide)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        byte[] probe = new byte[1];
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => readerSide.Stream.ReadAsync(probe, cts.Token).AsTask());
        await client.DisposeAsync();
        await server.DisposeAsync();
    }
}