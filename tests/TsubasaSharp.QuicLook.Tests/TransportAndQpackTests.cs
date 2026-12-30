using TsubasaSharp.QuicLook;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class TransportAndQpackTests
{
    [Fact]
    public void Transport_parameters_decode_quic_varint_integers()
    {
        byte[] raw =
        [
            0x04, 0x04, 0x80, 0xf0, 0x00, 0x00,
            0x07, 0x04, 0x80, 0x60, 0x00, 0x00,
            0x20, 0x04, 0x80, 0x01, 0x00, 0x00,
        ];
        QuicTransportParameters parameters = QuicTransportParameters.Parse(raw);
        Assert.Equal(15_728_640UL, parameters.InitialMaxData);
        Assert.Equal(6_291_456UL, parameters.InitialMaxStreamDataUni);
        Assert.Equal(65_536UL, parameters.MaxDatagramFrameSize);
    }

    [Fact]
    public void Transport_parameters_reject_duplicate_and_non_varint_integer_values()
    {
        Assert.Throws<QuicProtocolException>(() => QuicTransportParameters.Parse([0x04, 0x01, 0x01, 0x04, 0x01, 0x02]));
        Assert.Throws<QuicProtocolException>(() => QuicTransportParameters.Parse([0x04, 0x03, 0x01, 0x02, 0x03]));
    }

    [Fact]
    public void Qpack_static_field_section_roundtrips()
    {
        var fields = new KeyValuePair<string, string>[]
        {
            new(":method", "GET"),
            new(":path", "/"),
            new(":authority", "localhost"),
            new("x-tsubasa-test", "edge"),
        };
        byte[] encoded = QpackCodec.EncodeFieldSection(fields);
        List<KeyValuePair<string, string>> decoded = QpackCodec.DecodeFieldSection(encoded);
        Assert.Equal(fields, decoded);
    }

    [Fact]
    public void Qpack_rfc9204_b1_vector_decodes_indexed_path()
    {
        byte[] fieldSection = Convert.FromHexString("0000510b2f696e6465782e68746d6c");
        List<KeyValuePair<string, string>> decoded = QpackCodec.DecodeFieldSection(fieldSection);
        KeyValuePair<string, string> field = Assert.Single(decoded);
        Assert.Equal(":path", field.Key);
        Assert.Equal("/index.html", field.Value);
    }

    [Fact]
    public void Qpack_huffman_literal_matches_rfc7541_www_example_com_value()
    {
        List<KeyValuePair<string, string>> decoded = QpackCodec.DecodeFieldSection(
            Convert.FromHexString("0000508cf1e3c2e5f23a6ba0ab90f4ff"));
        KeyValuePair<string, string> field = Assert.Single(decoded);
        Assert.Equal(":authority", field.Key);
        Assert.Equal("www.example.com", field.Value);
    }

    [Fact]
    public void Qpack_rejects_huffman_eos_symbol_and_invalid_padding()
    {
        Assert.Throws<QuicProtocolException>(() => QpackCodec.DecodeFieldSection(Convert.FromHexString("00005184ffffffff")));
        Assert.Throws<QuicProtocolException>(() => QpackCodec.DecodeFieldSection(Convert.FromHexString("0000518100")));
    }

    [Fact]
    public void PacketProtection_MatchesRfc9001A5ChaCha20ShortHeaderVector()
    {
        byte[] secret = Convert.FromHexString("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        QuicPacketProtectionKeys keys = Tls13KeySchedule.DeriveQuicKeys(Tls13CipherSuites.Resolve(0x1303), secret);
        Assert.Equal("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8", Convert.ToHexString(keys.Key).ToLowerInvariant());
        Assert.Equal("e0459b3474bdd0e44a41c144", Convert.ToHexString(keys.Iv).ToLowerInvariant());
        Assert.Equal("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4", Convert.ToHexString(keys.HeaderProtectionKey).ToLowerInvariant());
        byte[] packet = QuicPacketProtection.ProtectShortHeader([], 654360564, 3, false, [0x01], keys, Tls13CipherSuites.Resolve(0x1303));
        Assert.Equal("4cfe4189655e5cd55c41f69080575d7999c25a5bfb", Convert.ToHexString(packet).ToLowerInvariant());
        QuicDecryptedShortHeaderPacket decoded = QuicPacketProtection.UnprotectShortHeader(packet, 0, keys, Tls13CipherSuites.Resolve(0x1303), 654360563);
        Assert.Equal(654360564UL, decoded.PacketNumber);
        Assert.Equal(new byte[] { 0x01 }, decoded.Plaintext);
    }
}
