using System.Net;
using System.Text;
using TsubasaSharp.QuicLook;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class QpackStaticTableConformanceTests
{
    private static SyntheticServerOptions StreamOptions => new(
        InitialMaxStreamsBidi: 10,
        InitialMaxStreamsUni: 3,
        InitialMaxData: 1_048_576,
        InitialMaxStreamDataBidiRemote: 65_536,
        InitialMaxStreamDataUni: 65_536);

    // Transcribed from RFC 9204 Appendix A (Table 4) using the RFC XML source so values
    // split across table lines are joined with their exact whitespace.
    private static readonly (string Name, string Value)[] Rfc9204AppendixAStaticTable =
    [
        (":authority", ""),
        (":path", "/"),
        ("age", "0"),
        ("content-disposition", ""),
        ("content-length", "0"),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("referer", ""),
        ("set-cookie", ""),
        (":method", "CONNECT"),
        (":method", "DELETE"),
        (":method", "GET"),
        (":method", "HEAD"),
        (":method", "OPTIONS"),
        (":method", "POST"),
        (":method", "PUT"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "103"),
        (":status", "200"),
        (":status", "304"),
        (":status", "404"),
        (":status", "503"),
        ("accept", "*/*"),
        ("accept", "application/dns-message"),
        ("accept-encoding", "gzip, deflate, br"),
        ("accept-ranges", "bytes"),
        ("access-control-allow-headers", "cache-control"),
        ("access-control-allow-headers", "content-type"),
        ("access-control-allow-origin", "*"),
        ("cache-control", "max-age=0"),
        ("cache-control", "max-age=2592000"),
        ("cache-control", "max-age=604800"),
        ("cache-control", "no-cache"),
        ("cache-control", "no-store"),
        ("cache-control", "public, max-age=31536000"),
        ("content-encoding", "br"),
        ("content-encoding", "gzip"),
        ("content-type", "application/dns-message"),
        ("content-type", "application/javascript"),
        ("content-type", "application/json"),
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-type", "image/gif"),
        ("content-type", "image/jpeg"),
        ("content-type", "image/png"),
        ("content-type", "text/css"),
        ("content-type", "text/html; charset=utf-8"),
        ("content-type", "text/plain"),
        ("content-type", "text/plain;charset=utf-8"),
        ("range", "bytes=0-"),
        ("strict-transport-security", "max-age=31536000"),
        ("strict-transport-security", "max-age=31536000; includesubdomains"),
        ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
        ("vary", "accept-encoding"),
        ("vary", "origin"),
        ("x-content-type-options", "nosniff"),
        ("x-xss-protection", "1; mode=block"),
        (":status", "100"),
        (":status", "204"),
        (":status", "206"),
        (":status", "302"),
        (":status", "400"),
        (":status", "403"),
        (":status", "421"),
        (":status", "425"),
        (":status", "500"),
        ("accept-language", ""),
        ("access-control-allow-credentials", "FALSE"),
        ("access-control-allow-credentials", "TRUE"),
        ("access-control-allow-headers", "*"),
        ("access-control-allow-methods", "get"),
        ("access-control-allow-methods", "get, post, options"),
        ("access-control-allow-methods", "options"),
        ("access-control-expose-headers", "content-length"),
        ("access-control-request-headers", "content-type"),
        ("access-control-request-method", "get"),
        ("access-control-request-method", "post"),
        ("alt-svc", "clear"),
        ("authorization", ""),
        ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
        ("early-data", "1"),
        ("expect-ct", ""),
        ("forwarded", ""),
        ("if-range", ""),
        ("origin", ""),
        ("purpose", "prefetch"),
        ("server", ""),
        ("timing-allow-origin", "*"),
        ("upgrade-insecure-requests", "1"),
        ("user-agent", ""),
        ("x-forwarded-for", ""),
        ("x-frame-options", "deny"),
        ("x-frame-options", "sameorigin"),
    ];

    private static readonly int[] RepairedResponseIndexes = [25, 30, 41, 44, 45, 47, 52, 54, 57, 58, 85];

    [Fact]
    public void StaticTable_MatchesRfc9204AppendixAByteForByte()
    {
        Assert.Equal(99, Rfc9204AppendixAStaticTable.Length);
        Assert.Equal(99, QpackTables.Static.Length);
        for (int index = 0; index < Rfc9204AppendixAStaticTable.Length; index++)
        {
            (string expectedName, string expectedValue) = Rfc9204AppendixAStaticTable[index];
            (string actualName, string actualValue) = QpackTables.Static[index];
            Assert.True(Encoding.UTF8.GetBytes(expectedName).AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(actualName)),
                $"Static table entry {index} name differs: expected '{expectedName}', got '{actualName}'.");
            Assert.True(Encoding.UTF8.GetBytes(expectedValue).AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(actualValue)),
                $"Static table entry {index} ({actualName}) value differs: expected '{expectedValue}', got '{actualValue}'.");
        }
    }

    [Fact]
    public void StaticTable_CountsAndNameValueLengths_MatchRfc9204AppendixA()
    {
        var table = QpackTables.Static;
        Assert.Equal(99, table.Length);
        Assert.Equal(52, table.Select(entry => entry.Name).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(78, table.Count(entry => entry.Value.Length > 0));
        Assert.Equal(21, table.Count(entry => entry.Value.Length == 0));
        Assert.Equal(14, table.Count(entry => entry.Name == ":status"));
        Assert.Equal(11, table.Count(entry => entry.Name == "content-type"));
        Assert.Equal(6, table.Count(entry => entry.Name == "cache-control"));
        Assert.Equal(7, table.Count(entry => entry.Name == ":method"));
        Assert.Equal(1294, table.Sum(entry => Encoding.UTF8.GetByteCount(entry.Name)));
        Assert.Equal(732, table.Sum(entry => Encoding.UTF8.GetByteCount(entry.Value)));
        Assert.Equal(2026, table.Sum(entry => Encoding.UTF8.GetByteCount(entry.Name) + Encoding.UTF8.GetByteCount(entry.Value)));
        Assert.Equal(32, table.Max(entry => Encoding.UTF8.GetByteCount(entry.Name)));
        Assert.Equal(53, table.Max(entry => Encoding.UTF8.GetByteCount(entry.Value)));
        (int Index, string Name, int NameLength, int ValueLength)[] repaired =
        [
            (30, "accept", 6, 23),
            (41, "cache-control", 13, 24),
            (44, "content-type", 12, 23),
            (45, "content-type", 12, 22),
            (47, "content-type", 12, 33),
            (52, "content-type", 12, 24),
            (54, "content-type", 12, 24),
            (57, "strict-transport-security", 25, 35),
            (58, "strict-transport-security", 25, 44),
            (85, "content-security-policy", 23, 53),
        ];
        foreach (var expected in repaired)
        {
            (string name, string value) = table[expected.Index];
            Assert.Equal(expected.Name, name);
            Assert.Equal(expected.NameLength, Encoding.UTF8.GetByteCount(name));
            Assert.Equal(expected.ValueLength, Encoding.UTF8.GetByteCount(value));
            Assert.Equal(Encoding.UTF8.GetByteCount(Rfc9204AppendixAStaticTable[expected.Index].Value), Encoding.UTF8.GetByteCount(value));
        }
        for (int index = 0; index < table.Length; index++)
        {
            Assert.Equal(Encoding.UTF8.GetByteCount(Rfc9204AppendixAStaticTable[index].Name), Encoding.UTF8.GetByteCount(table[index].Name));
            Assert.Equal(Encoding.UTF8.GetByteCount(Rfc9204AppendixAStaticTable[index].Value), Encoding.UTF8.GetByteCount(table[index].Value));
        }
    }

    [Fact]
    public void StaticTable_RepairedEntriesEncodeAsIndexedFieldLinesAndRoundTrip()
    {
        KeyValuePair<string, string>[] fields = RepairedResponseFields();
        byte[] encoded = QpackCodec.EncodeFieldSection(fields);
        byte[] expected = BuildStaticIndexedFieldSection(RepairedResponseIndexes);
        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(encoded));
        List<KeyValuePair<string, string>> decoded = QpackCodec.DecodeFieldSection(encoded);
        Assert.Equal(fields, decoded);
    }

    [Fact]
    public void QpackCodec_DecodesRepairedStaticEntriesDirectly()
    {
        byte[] fieldSection = BuildStaticIndexedFieldSection(RepairedResponseIndexes);
        List<KeyValuePair<string, string>> decoded = QpackCodec.DecodeFieldSection(fieldSection);
        Assert.Equal(RepairedResponseFields(), decoded);
    }

    [Fact]
    public async Task Http3ResponseHeaders_DecodeRepairedRfc9204StaticEntries()
    {
        using var server = new SyntheticQuicServer(StreamOptions with { Http3Mode = SyntheticHttp3Mode.WrappedStaticResponseHeaders });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using LookHttp3Client client = await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(), new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);
        await using LookHttp3Request request = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
        LookHttp3ResponseHeaders headers = await request.ResponseHeaders.WaitAsync(cts.Token);
        Assert.Equal(200, headers.StatusCode);
        Assert.Equal(RepairedResponseFields(), headers.Fields);
        Assert.Null(client.FatalError);
        Assert.False(client.Connection.IsClosed);
    }

    private static KeyValuePair<string, string>[] RepairedResponseFields() =>
        RepairedResponseIndexes.Select(index => new KeyValuePair<string, string>(
            Rfc9204AppendixAStaticTable[index].Name, Rfc9204AppendixAStaticTable[index].Value)).ToArray();

    private static byte[] BuildStaticIndexedFieldSection(params int[] indexes)
    {
        var output = new List<byte> { 0x00, 0x00 };
        foreach (int index in indexes)
        {
            if (index < 63)
            {
                output.Add((byte)(0xC0 | index));
                continue;
            }
            output.Add(0xFF);
            int remainder = index - 63;
            while (remainder >= 128)
            {
                output.Add((byte)((remainder & 0x7f) | 0x80));
                remainder >>= 7;
            }
            output.Add((byte)remainder);
        }
        return output.ToArray();
    }
}
