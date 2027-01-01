using System.Buffers.Binary;
using System.Text;

namespace Lingran.StreamCore.Security.Tests;

public sealed class TlsFlightObserverTests
{
    [Fact]
    public void ClientHello_with_TLS13_and_required_ALPN_is_detected_even_when_split_into_single_bytes()
    {
        var observer = new TlsFlightObserver(observeClientHello: true);
        byte[] record = TlsRecord(22, Handshake(1, ClientHelloBody(tls13: true, "ts1-streamcore/1")));
        foreach (byte value in record)
            observer.Observe([value]);
        Assert.True(observer.ClientHelloSeen);
        Assert.True(observer.ClientOffersTls13);
        Assert.True(observer.ClientOffersRequiredAlpn);
        Assert.Null(observer.LastAlert);
    }

    [Fact]
    public void ClientHello_missing_TLS13_and_wrong_ALPN_are_classified_separately()
    {
        var tls12Only = new TlsFlightObserver(observeClientHello: true);
        tls12Only.Observe(TlsRecord(22, Handshake(1, ClientHelloBody(tls13: false, "ts1-streamcore/1"))));
        Assert.True(tls12Only.ClientHelloSeen);
        Assert.False(tls12Only.ClientOffersTls13);
        Assert.True(tls12Only.ClientOffersRequiredAlpn);

        var wrongAlpn = new TlsFlightObserver(observeClientHello: true);
        wrongAlpn.Observe(TlsRecord(22, Handshake(1, ClientHelloBody(tls13: true, "other/1"))));
        Assert.True(wrongAlpn.ClientHelloSeen);
        Assert.True(wrongAlpn.ClientOffersTls13);
        Assert.False(wrongAlpn.ClientOffersRequiredAlpn);

        var noAlpn = new TlsFlightObserver(observeClientHello: true);
        noAlpn.Observe(TlsRecord(22, Handshake(1, ClientHelloBody(tls13: true))));
        Assert.True(noAlpn.ClientOffersTls13);
        Assert.False(noAlpn.ClientOffersRequiredAlpn);
    }

    [Fact]
    public void ServerHello_selected_version_distinguishes_TLS13_from_legacy_TLS12()
    {
        var tls13 = new TlsFlightObserver(observeClientHello: false);
        tls13.Observe(TlsRecord(22, Handshake(2, ServerHelloBody(0x0304))));
        Assert.True(tls13.ServerHelloSeen);
        Assert.Equal((ushort)0x0304, tls13.ServerSelectedVersion);

        var legacy = new TlsFlightObserver(observeClientHello: false);
        legacy.Observe(TlsRecord(22, Handshake(2, ServerHelloBody(null))));
        Assert.True(legacy.ServerHelloSeen);
        Assert.Equal((ushort)0x0303, legacy.ServerSelectedVersion);
    }

    [Fact]
    public void Plaintext_alerts_are_observed_and_terminal_alerts_stop_observation()
    {
        var handshakeFailure = new TlsFlightObserver(observeClientHello: false);
        handshakeFailure.Observe(TlsRecord(21, [2, 40]));
        Assert.Equal((byte)40, handshakeFailure.LastAlert);
        handshakeFailure.Observe(TlsRecord(22, Handshake(2, ServerHelloBody(0x0304))));
        Assert.True(handshakeFailure.ServerHelloSeen);

        var noApplicationProtocol = new TlsFlightObserver(observeClientHello: false);
        noApplicationProtocol.Observe(TlsRecord(21, [2, 120]));
        Assert.Equal((byte)120, noApplicationProtocol.LastAlert);
        noApplicationProtocol.Observe(TlsRecord(22, Handshake(2, ServerHelloBody(0x0304))));
        Assert.False(noApplicationProtocol.ServerHelloSeen);
    }

    [Fact]
    public void Garbage_truncated_oversized_and_encrypted_records_never_throw_or_misparse()
    {
        var observer = new TlsFlightObserver(observeClientHello: false);
        observer.Observe(ReadOnlySpan<byte>.Empty);
        observer.Observe([0xFF, 0xFF, 0xFF]);
        observer.Observe([0x17, 0x03, 0x03, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04]);
        observer.Observe(TlsRecord(22, Handshake(2, ServerHelloBody(0x0304))));
        Assert.False(observer.ServerHelloSeen);

        var oversizedRecord = new TlsFlightObserver(observeClientHello: false);
        byte[] badLength = [22, 0x03, 0x03, 0x7F, 0xFF];
        oversizedRecord.Observe(badLength);
        Assert.False(oversizedRecord.ServerHelloSeen);

        var fragmentedPrefix = new TlsFlightObserver(observeClientHello: true);
        byte[] record = TlsRecord(22, Handshake(1, ClientHelloBody(tls13: true, "ts1-streamcore/1")));
        fragmentedPrefix.Observe(record.AsSpan(0, 3));
        fragmentedPrefix.Observe(record.AsSpan(3));
        Assert.True(fragmentedPrefix.ClientHelloSeen);
        Assert.True(fragmentedPrefix.ClientOffersTls13);
    }

    [Fact]
    public async Task Carrier_stream_taps_inbound_records_and_preserves_short_reads_until_real_EOF()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create(serverChunkSize: 1);
        var observer = new TlsFlightObserver(observeClientHello: false);
        using var lifetime = new CancellationTokenSource();
        var wrapper = new TlsCarrierStream(client.Stream, lifetime.Token, observer);
        byte[] record = TlsRecord(22, Handshake(2, ServerHelloBody(0x0304)));
        Task writeTask = server.Stream.WriteAsync(record).AsTask();
        byte[] received = new byte[record.Length];
        int read = 0;
        while (read < received.Length)
        {
            int count = await wrapper.ReadAsync(received.AsMemory(read), lifetime.Token);
            Assert.True(count > 0);
            read += count;
        }
        await writeTask;
        Assert.Equal(record, received);
        Assert.True(observer.ServerHelloSeen);
        Assert.Equal((ushort)0x0304, observer.ServerSelectedVersion);

        await server.CompleteWritingAsync();
        Assert.Equal(0, await wrapper.ReadAsync(new byte[16], lifetime.Token));
        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    [Fact]
    public async Task Carrier_stream_links_lifetime_cancellation_and_does_not_dispose_the_inner_stream()
    {
        (InMemoryTlsCarrier client, InMemoryTlsCarrier server) = TlsTestPair.Create();
        using var lifetime = new CancellationTokenSource();
        var wrapper = new TlsCarrierStream(client.Stream, lifetime.Token);
        Assert.False(wrapper.CanSeek);
        Assert.Throws<NotSupportedException>(() => wrapper.Seek(0, SeekOrigin.Begin));

        Task<int> pendingRead = wrapper.ReadAsync(new byte[4], CancellationToken.None).AsTask();
        lifetime.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pendingRead);

        await server.Stream.WriteAsync(new byte[] { 42 });
        wrapper.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => wrapper.ReadAsync(new byte[4]).AsTask());
        byte[] untouched = new byte[1];
        Assert.Equal(1, await client.Stream.ReadAsync(untouched));
        Assert.Equal((byte)42, untouched[0]);

        await client.DisposeAsync();
        await server.DisposeAsync();
    }

    private static byte[] UInt16(int value) => [(byte)(value >> 8), (byte)value];

    private static byte[] Extension(ushort type, byte[] data)
    {
        byte[] extension = new byte[4 + data.Length];
        BinaryPrimitives.WriteUInt16BigEndian(extension.AsSpan(0, 2), type);
        BinaryPrimitives.WriteUInt16BigEndian(extension.AsSpan(2, 2), (ushort)data.Length);
        data.CopyTo(extension, 4);
        return extension;
    }

    private static byte[] ClientHelloBody(bool tls13, params string[] alpnProtocols)
    {
        var body = new List<byte>();
        body.AddRange([0x03, 0x03]);
        body.AddRange(new byte[32]);
        body.Add(0); // session id
        body.AddRange([0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.AddRange([0x01, 0x00]); // compression methods
        var extensions = new List<byte>();
        byte[] versions = tls13 ? [4, 0x03, 0x04, 0x03, 0x03] : [2, 0x03, 0x03];
        extensions.AddRange(Extension(43, versions));
        if (alpnProtocols.Length > 0)
        {
            var protocols = new List<byte>();
            foreach (string protocol in alpnProtocols)
            {
                byte[] bytes = Encoding.ASCII.GetBytes(protocol);
                protocols.Add((byte)bytes.Length);
                protocols.AddRange(bytes);
            }
            byte[] alpn = [(byte)(protocols.Count >> 8), (byte)protocols.Count, .. protocols];
            extensions.AddRange(Extension(16, alpn));
        }
        body.AddRange(UInt16(extensions.Count));
        body.AddRange(extensions);
        return body.ToArray();
    }

    private static byte[] ServerHelloBody(ushort? selectedVersion)
    {
        var body = new List<byte>();
        body.AddRange([0x03, 0x03]);
        body.AddRange(new byte[32]);
        body.Add(0); // session id
        body.AddRange([0x13, 0x01]); // cipher suite
        body.Add(0); // compression
        var extensions = new List<byte>();
        if (selectedVersion is ushort version)
            extensions.AddRange(Extension(43, UInt16(version)));
        body.AddRange(UInt16(extensions.Count));
        body.AddRange(extensions);
        return body.ToArray();
    }

    private static byte[] Handshake(byte messageType, byte[] body)
    {
        byte[] message = new byte[4 + body.Length];
        message[0] = messageType;
        message[1] = (byte)(body.Length >> 16);
        message[2] = (byte)(body.Length >> 8);
        message[3] = (byte)body.Length;
        body.CopyTo(message, 4);
        return message;
    }

    private static byte[] TlsRecord(byte contentType, byte[] payload)
    {
        byte[] record = new byte[5 + payload.Length];
        record[0] = contentType;
        record[1] = 0x03;
        record[2] = 0x03;
        record[3] = (byte)(payload.Length >> 8);
        record[4] = (byte)payload.Length;
        payload.CopyTo(record, 5);
        return record;
    }
}