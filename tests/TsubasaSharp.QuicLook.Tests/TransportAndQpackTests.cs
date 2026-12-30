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
}
