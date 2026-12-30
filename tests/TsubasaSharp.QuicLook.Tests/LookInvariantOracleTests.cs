using System.Buffers.Binary;
using System.Text;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class LookInvariantOracleTests
{
    [Fact]
    public void ValidVariedSet_PassesH3AndH4()
    {
        DecodedFirstFlight[] samples = Enumerable.Range(0, 5).Select(i => new SampleBuilder(i).Build()).ToArray();
        LookSetEvaluation result = LookInvariantOracle.EvaluateSet(samples, "localhost");
        Assert.True(result.Pass, string.Join(Environment.NewLine, result.H3Violations.Concat(result.H4Violations)));
        Assert.Equal(5, result.SampleCount);
        Assert.True(result.DistinctExtensionOrders >= 2);
        Assert.True(result.DistinctEchPayloads >= 2);
        Assert.True(result.DistinctTransportParameterOrders >= 2);
        Assert.True(result.DistinctUnknownTransportParameterIds >= 2);
        Assert.True(result.DistinctUnknownTransportParameterValues >= 2);
        Assert.True(result.DistinctVersionInformationGreaseValues >= 2);
    }

    [Fact]
    public void FewerThanFiveSamples_FailsBothGates()
    {
        DecodedFirstFlight[] samples = Enumerable.Range(0, 4).Select(i => new SampleBuilder(i).Build()).ToArray();
        LookSetEvaluation result = LookInvariantOracle.EvaluateSet(samples, "localhost");
        Assert.False(result.Pass);
        Assert.Contains(result.H3Violations, v => v.Contains("requires n>=5", StringComparison.Ordinal));
        Assert.Contains(result.H4Violations, v => v.Contains("requires n>=5", StringComparison.Ordinal));
    }

    [Fact]
    public void CoreClientHelloMutations_FailH3()
    {
        var cases = new (string Name, Action<SampleBuilder> Mutate)[]
        {
            ("cipher order", b => b.Ciphers = [0x1302, 0x1301, 0x1303]),
            ("legacy cipher", b => b.Ciphers = [0x1301, 0x1302, 0x00ff]),
            ("groups", b => b.Groups = [0x001d, 0x11ec, 0x0017, 0x0018]),
            ("signature algorithms", b => b.SignatureAlgorithms = [0x0403, 0x0401]),
            ("key share length", b => b.KeyShares[0] = new DecodedKeyShare(0x11ec, new byte[1215])),
            ("key share group", b => b.KeyShares[1] = new DecodedKeyShare(0x0017, new byte[32])),
            ("ALPN", b => b.Alpn = ["ts1-quic-stream/1"]),
            ("SNI", b => b.Sni = "other.invalid"),
            ("legacy extension", b => { b.ExtOrder = [.. b.ExtOrder, 0x0016]; b.ExtensionOverrides[0x0016] = [1, 2, 3]; }),
            ("ECH length", b => b.SetEch(new byte[187])),
            ("compress certificate", b => b.ExtensionOverrides[0x1b] = [2, 0, 1]),
            ("ALPS payload", b => b.ExtensionOverrides[0x44cd] = [0, 3, 2, 68, 51]),
            ("decoy prefix", b => b.ExtensionOverrides[0xca34] = Enumerable.Repeat((byte)1, 186).ToArray()),
            ("datagram too large", b => b.FirstDatagramLength = 1251),
            ("datagram too small", b => b.FirstDatagramLength = 1199),
            ("four byte packet number", b => b.PacketNumberLength = 4),
            ("nonzero session id", b => b.SessionId = [1, 2]),
        };
        foreach ((string name, Action<SampleBuilder> mutate) in cases)
        {
            var builder = new SampleBuilder(1);
            mutate(builder);
            LookSampleEvaluation result = LookInvariantOracle.EvaluateSample(builder.Build(), "localhost");
            Assert.False(result.H3Pass, "expected H3 failure for " + name);
            Assert.NotEmpty(result.H3Violations);
        }
    }

    [Fact]
    public void TransportParameterMutations_FailH4()
    {
        var cases = new (string Name, Action<SampleBuilder> Mutate)[]
        {
            ("library id as unknown", b => b.TransportParameters = b.TransportParameters.Select(t => t.Id == b.UnknownId ? new DecodedTransportParameter(0xff04de1b, t.Value, 8) : t).ToList()),
            ("extra unknown parameter", b => b.TransportParameters.Add(new DecodedTransportParameter(0x12345678, [1, 2], 4))),
            ("fixed idle timeout", b => b.TransportParameters = b.TransportParameters.Select(t => t.Id == 0x1 ? new DecodedTransportParameter(0x1, [0, 0, 0x75, 0x30], 1) : t).ToList()),
            ("fixed initial max data", b => b.TransportParameters = b.TransportParameters.Select(t => t.Id == 0x4 ? new DecodedTransportParameter(0x4, [0x81, 0, 0, 0], 1) : t).ToList()),
            ("legacy ack delay exponent", b => b.TransportParameters = b.TransportParameters.Select(t => t.Id == b.UnknownId ? new DecodedTransportParameter(0xa, [3], 1) : t).ToList()),
            ("bad grease nibble", b => b.TransportParameters = b.TransportParameters.Select(t => t.Id == 0x11 ? new DecodedTransportParameter(0x11, [0, 0, 0, 1, 0, 0, 0, 1, 0x11, 0x22, 0x33, 0x44], 1) : t).ToList()),
            ("bad version info length", b => b.TransportParameters = b.TransportParameters.Select(t => t.Id == 0x11 ? new DecodedTransportParameter(0x11, [0, 0, 0, 1, 0, 0, 0, 1], 1) : t).ToList()),
            ("unknown value too long", b => b.TransportParameters = b.TransportParameters.Select(t => t.Id == b.UnknownId ? new DecodedTransportParameter(t.Id, new byte[15], t.EncodedIdLength) : t).ToList()),
            ("unknown value empty", b => b.TransportParameters = b.TransportParameters.Select(t => t.Id == b.UnknownId ? new DecodedTransportParameter(t.Id, [], t.EncodedIdLength) : t).ToList()),
            ("missing fixed parameter", b => b.TransportParameters.RemoveAll(t => t.Id == 0x20)),
            ("duplicate fixed parameter", b => b.TransportParameters.Add(b.TransportParameters.First(t => t.Id == 0x8))),
            ("missing version_information", b => b.TransportParameters.RemoveAll(t => t.Id == 0x11)),
            ("duplicate version_information", b => b.TransportParameters.Add(new DecodedTransportParameter(0x11, b.TransportParameters.First(t => t.Id == 0x11).Value, 1))),
        };
        foreach ((string name, Action<SampleBuilder> mutate) in cases)
        {
            var builder = new SampleBuilder(2);
            mutate(builder);
            LookSampleEvaluation result = LookInvariantOracle.EvaluateSample(builder.Build(), "localhost");
            Assert.False(result.H4Pass, "expected H4 failure for " + name);
            Assert.NotEmpty(result.H4Violations);
        }
    }

    [Fact]
    public void IdenticalSamples_FailDistributionRequirements()
    {
        DecodedFirstFlight[] samples = Enumerable.Range(0, 5).Select(_ => new SampleBuilder(3).Build()).ToArray();
        LookSetEvaluation result = LookInvariantOracle.EvaluateSet(samples, "localhost");
        Assert.False(result.Pass);
        Assert.Contains(result.H3Violations, v => v.Contains("extension orders", StringComparison.Ordinal));
        Assert.Contains(result.H3Violations, v => v.Contains("ECH payloads", StringComparison.Ordinal));
        Assert.Contains(result.H4Violations, v => v.Contains("transport parameter orders", StringComparison.Ordinal));
        Assert.Contains(result.H4Violations, v => v.Contains("unknown transport parameter IDs", StringComparison.Ordinal));
        Assert.Contains(result.H4Violations, v => v.Contains("unknown transport parameter values", StringComparison.Ordinal));
        Assert.Contains(result.H4Violations, v => v.Contains("GREASE values", StringComparison.Ordinal));
    }

    private sealed class SampleBuilder
    {
        private readonly int _seed;
        public int FirstDatagramLength { get; set; } = 1250;
        public int PacketNumberLength { get; set; } = 1;
        public ushort LegacyVersion { get; set; } = 0x0303;
        public byte[] SessionId { get; set; } = [];
        public byte[] CompressionMethods { get; set; } = [0];
        public ushort[] Ciphers { get; set; } = U2LookSpec.CipherSuites.ToArray();
        public ushort[] Groups { get; set; } = U2LookSpec.SupportedGroups.ToArray();
        public ushort[] SignatureAlgorithms { get; set; } = U2LookSpec.SignatureAlgorithms.ToArray();
        public ushort[] Versions { get; set; } = U2LookSpec.SupportedVersions.ToArray();
        public byte[] PskModes { get; set; } = U2LookSpec.PskModes.ToArray();
        public string Sni { get; set; } = "localhost";
        public string[] Alpn { get; set; } = ["h3"];
        public ushort[] ExtOrder { get; set; }
        public Dictionary<ushort, byte[]> ExtensionOverrides { get; } = [];
        public List<DecodedKeyShare> KeyShares { get; set; } =
        [
            new DecodedKeyShare(0x11ec, new byte[1216]),
            new DecodedKeyShare(0x001d, new byte[32]),
        ];
        public ulong UnknownId { get; }
        public List<DecodedTransportParameter> TransportParameters { get; set; }

        public SampleBuilder(int seed)
        {
            _seed = seed;
            ushort[] baseOrder = U2LookSpec.ExtensionIds.ToArray();
            int shift = seed % baseOrder.Length;
            ExtOrder = baseOrder.Skip(shift).Concat(baseOrder.Take(shift)).ToArray();
            var rng = new Random(seed * 7919 + 11);
            UnknownId = 0x100000000000000UL + (ulong)(seed + 1) * 0x1000003UL;
            while (U2LookSpec.IsFixedTransportParameterId(UnknownId) || U2LookSpec.DisallowedUnknownTransportParameterIds.IndexOf(UnknownId) >= 0)
                UnknownId += 0x1000003UL;
            byte[] unknownValue = new byte[1 + seed % 14];
            rng.NextBytes(unknownValue);
            byte[] grease = new byte[4];
            for (int i = 0; i < grease.Length; i++) grease[i] = (byte)((rng.Next(0, 16) << 4) | 0x0a);
            byte[] versionInfo = seed % 2 == 0
                ? [0, 0, 0, 1, .. grease, 0, 0, 0, 1]
                : [0, 0, 0, 1, 0, 0, 0, 1, .. grease];
            TransportParameters = U2LookSpec.FixedTransportParameterValues()
                .Select(kv => new DecodedTransportParameter(kv.Id, Convert.FromHexString(kv.ValueHex), QuicVarInt.GetLength(kv.Id)))
                .Append(new DecodedTransportParameter(0x11, versionInfo, 1))
                .Append(new DecodedTransportParameter(UnknownId, unknownValue, QuicVarInt.GetLength(UnknownId)))
                .ToList();
            for (int i = TransportParameters.Count - 1; i > 0; i--)
            {
                int j = rng.Next(i + 1);
                (TransportParameters[i], TransportParameters[j]) = (TransportParameters[j], TransportParameters[i]);
            }
        }

        public void SetEch(byte[] payload) => ExtensionOverrides[0xfe0d] = payload;

        private byte[]? Custom(ushort id) => ExtensionOverrides.TryGetValue(id, out byte[]? data) ? data : null;

        public DecodedFirstFlight Build()
        {
            byte[] tpRaw = EncodeTransportParameters(TransportParameters);
            var extensions = new List<DecodedExtension>();
            foreach (ushort id in ExtOrder) extensions.Add(new DecodedExtension(id, ExtensionOverrides.TryGetValue(id, out byte[]? custom) ? custom : DefaultExtensionPayload(id, tpRaw)));
            byte[] cipherBytes = U16Bytes(Ciphers);
            byte[] extBytes = Concat(extensions.Select(e => Concat(U16(e.Id), U16((ushort)e.Data.Length), e.Data)));
            byte[] body = Concat(
                U16(LegacyVersion),
                new byte[32],
                Vec8(SessionId),
                Vec16(cipherBytes),
                Vec8(CompressionMethods),
                Vec16(extBytes));
            byte[] handshake = new byte[4 + body.Length];
            handshake[0] = 1;
            handshake[1] = (byte)(body.Length >> 16);
            handshake[2] = (byte)(body.Length >> 8);
            handshake[3] = (byte)body.Length;
            body.CopyTo(handshake, 4);
            DecodedClientHello hello = new(
                handshake.Length, LegacyVersion, new byte[32], SessionId, Ciphers, CompressionMethods, extensions.ToArray(),
                Sni, Alpn, Versions, Groups, SignatureAlgorithms, KeyShares.ToArray(), PskModes,
                Custom(0x1b), tpRaw, TransportParameters.ToArray(),
                Custom(0xfe0d), Custom(0x44cd), Custom(0xca34));
            DecodedPacket[] packets = [new DecodedPacket(FirstDatagramLength, 8, 0, 0, PacketNumberLength, ["CRYPTO"])];
            return new DecodedFirstFlight(FirstDatagramLength, true, packets, handshake.Length, 0, hello);
        }

        private byte[] DefaultExtensionPayload(ushort id, byte[] tpRaw)
        {
            var rng = new Random(_seed * 104729 + 97);
            return id switch
            {
                0x0000 => SniExtension(),
                0x000a => Vec16(U16Bytes(Groups)),
                0x000d => Vec16(U16Bytes(SignatureAlgorithms)),
                0x0010 => Vec16(Concat(Alpn.Select(protocol => Vec8(Encoding.ASCII.GetBytes(protocol))))),
                0x001b => Convert.FromHexString(U2LookSpec.CompressCertificateHex),
                0x002b => Vec8(U16Bytes(Versions)),
                0x002d => Vec8(PskModes),
                0x0033 => Vec16(Concat(KeyShares.Select(ks => Concat(U16(ks.Group), U16((ushort)ks.Key.Length), ks.Key)))),
                0x0039 => tpRaw,
                0x44cd => Convert.FromHexString(U2LookSpec.AlpsHex),
                0xca34 => Convert.FromHexString(U2LookSpec.DecoyCa34PayloadHex),
                0xfe0d => RandomBytes(rng, U2LookSpec.EchLengths[_seed % 4]),
                _ => throw new InvalidOperationException("No payload for extension 0x" + id.ToString("x")),
            };
        }

        private byte[] SniExtension()
        {
            byte[] name = Encoding.ASCII.GetBytes(Sni);
            byte[] entry = new byte[3 + name.Length];
            entry[0] = 0;
            BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(1, 2), (ushort)name.Length);
            name.CopyTo(entry, 3);
            return Vec16(entry);
        }

        private static byte[] EncodeTransportParameters(IEnumerable<DecodedTransportParameter> parameters) =>
            Concat(parameters.Select(p => Concat(QuicVarInt.Encode(p.Id), QuicVarInt.Encode((ulong)p.Value.Length), p.Value)));

        private static byte[] RandomBytes(Random rng, int length)
        {
            byte[] bytes = new byte[length];
            rng.NextBytes(bytes);
            return bytes;
        }

        private static byte[] U16(ushort value)
        {
            byte[] bytes = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
            return bytes;
        }

        private static byte[] U16Bytes(IEnumerable<ushort> values) => Concat(values.Select(U16));

        private static byte[] Vec8(ReadOnlySpan<byte> data)
        {
            byte[] result = new byte[1 + data.Length];
            result[0] = checked((byte)data.Length);
            data.CopyTo(result.AsSpan(1));
            return result;
        }

        private static byte[] Vec16(ReadOnlySpan<byte> data)
        {
            byte[] result = new byte[2 + data.Length];
            BinaryPrimitives.WriteUInt16BigEndian(result, checked((ushort)data.Length));
            data.CopyTo(result.AsSpan(2));
            return result;
        }

        private static byte[] Concat(IEnumerable<byte[]> parts)
        {
            using var stream = new MemoryStream();
            foreach (byte[] part in parts) stream.Write(part);
            return stream.ToArray();
        }

        private static byte[] Concat(params byte[][] parts) => Concat((IEnumerable<byte[]>)parts);
    }
}