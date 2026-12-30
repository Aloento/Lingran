using System.Buffers.Binary;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using TsubasaSharp.QuicLook;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class LookProfileAndInitialTests
{
    private const string Rfc9001PlaintextCryptoFrameHex = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff";
    private const string Rfc9001ProtectedPacketHex =
        "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab" +
        "7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c8eb7539e" +
        "c4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a0" +
        "2252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c2084dce25ff9b06cde5" +
        "35d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760" +
        "b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39" +
        "be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363a" +
        "a5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d874" +
        "3eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663ac698" +
        "90f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00f064c99e3dd97911d39fe9c5d0b23a229a234cb3" +
        "6186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee8" +
        "2e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c" +
        "1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f2541010ae1" +
        "7c1bf202580f6047472fb36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b0610" +
        "85349d73203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3" +
        "d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade" +
        "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc" +
        "39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f35" +
        "5e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271" +
        "a6ecbcb58b936a88cd4e8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbb" +
        "e2e30ecadd220723c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64" +
        "491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d3" +
        "92b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd468" +
        "40647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934";

    [Fact]
    public void ProfilePresentation_IsVariableAndInitialFlightPassesOracle()
    {
        var samples = new List<DecodedFirstFlight>();
        var materials = new List<LookProfileMaterial>();
        var paddingCounts = new List<int>();
        for (int seed = 1; seed <= 8; seed++)
        {
            var profile = new LookProfile("localhost", new SeededLookRandomSource((ulong)seed));
            LookProfileMaterial material = profile.Generate();
            materials.Add(material);
            byte[] hello = ClientHelloBuilder.Build(material);
            QuicInitialFirstFlight flight = QuicInitialPacketizer.CreateFirstFlight(material, hello, new SeededLookRandomSource((ulong)seed + 100));
            DecodedFirstFlight decoded = DecodeFlight(flight);
            samples.Add(decoded);
            Assert.Equal(1250, decoded.FirstDatagramLength);
            Assert.Equal(2, decoded.Packets.Length);
            Assert.Equal(1, decoded.Packets[0].PacketNumberLength);
            Assert.Equal(2, decoded.Packets[1].PacketNumberLength);
            Assert.Equal(hello.Length, decoded.CryptoBytes);
            Assert.Equal(0, decoded.MissingCryptoBytes);
            Assert.Equal(material.ExtensionOrder, decoded.ClientHello.Extensions.Select(e => e.Id).ToArray());
            Assert.Equal(material.EchPayload, decoded.ClientHello.EchPayload);
            Assert.Equal(material.TransportParameters.Select(t => t.Id), decoded.ClientHello.TransportParameters.Select(t => t.Id));
            Assert.Equal(material.TransportParameters.Select(t => Convert.ToHexString(t.Value)), decoded.ClientHello.TransportParameters.Select(t => Convert.ToHexString(t.Value)));
            Assert.Contains("CRYPTO", decoded.Packets[0].Frames);
            Assert.Contains("CRYPTO", decoded.Packets[1].Frames);
            Assert.Contains("PING", decoded.Packets[0].Frames);
            Assert.Contains("PING", decoded.Packets[1].Frames);
            Assert.Contains(decoded.Packets[0].Frames, f => f.StartsWith("PADDING", StringComparison.Ordinal));
            foreach (string frame in decoded.Packets.SelectMany(p => p.Frames).Where(f => f.StartsWith("PADDING(", StringComparison.Ordinal)))
            {
                int open = frame.IndexOf('(');
                int close = frame.IndexOf(')');
                paddingCounts.Add(int.Parse(frame.AsSpan(open + 1, close - open - 1), System.Globalization.CultureInfo.InvariantCulture));
            }
        }
        Assert.Contains(paddingCounts, count => count > 255);
        LookSetEvaluation oracle = LookInvariantOracle.EvaluateSet(samples, "localhost");
        Assert.True(oracle.Pass, string.Join(Environment.NewLine, oracle.H3Violations.Concat(oracle.H4Violations)));
        Assert.Equal(8, oracle.SampleCount);
        Assert.True(oracle.DistinctExtensionOrders >= 2);
        Assert.True(oracle.DistinctEchPayloads >= 2);
        Assert.True(oracle.DistinctTransportParameterOrders >= 2);
        Assert.True(oracle.DistinctUnknownTransportParameterIds >= 2);
        Assert.True(oracle.DistinctUnknownTransportParameterValues >= 2);
        Assert.True(oracle.DistinctVersionInformationGreaseValues >= 2);
        Assert.All(materials, m =>
        {
            Assert.Equal(12, m.ExtensionOrder.Length);
            Assert.Equal(12, m.ExtensionOrder.Distinct().Count());
            Assert.Equal(U2LookSpec.ExtensionIds.ToArray().OrderBy(x => x), m.ExtensionOrder.OrderBy(x => x));
            Assert.True(U2LookSpec.IsAllowedEchLength(m.EchPayload.Length));
            Assert.Equal(Convert.FromHexString("0000010001be0020"), m.EchPayload.AsSpan(0, 8).ToArray());
            Assert.Equal(m.EchPayload.Length - 42, BinaryPrimitives.ReadUInt16BigEndian(m.EchPayload.AsSpan(40, 2)));
        });
    }

    [Fact]
    public void FreshProductionProfiles_PassOracleWithRealKeyShares()
    {
        var samples = new List<DecodedFirstFlight>();
        for (int i = 0; i < 5; i++)
        {
            LookProfileMaterial material = new LookProfile("localhost").Generate();
            Assert.Equal(1216, material.KeyShares.HybridShare.Length);
            Assert.Equal(32, material.KeyShares.X25519Share.Length);
            byte[] hello = ClientHelloBuilder.Build(material);
            QuicInitialFirstFlight flight = QuicInitialPacketizer.CreateFirstFlight(material, hello);
            samples.Add(DecodeFlight(flight));
            VerifyKeyShareMaterial(material);
        }
        LookSetEvaluation oracle = LookInvariantOracle.EvaluateSet(samples, "localhost");
        Assert.True(oracle.Pass, string.Join(Environment.NewLine, oracle.H3Violations.Concat(oracle.H4Violations)));
    }

    [Fact]
    public void KeyShareMaterial_IsRealMlKem768AndX25519()
    {
        LookProfileMaterial material = new LookProfile("localhost", new SeededLookRandomSource(42)).Generate();
        VerifyKeyShareMaterial(material);
        var peer = new X25519PrivateKeyParameters(new SecureRandom());
        X25519PublicKeyParameters peerPublic = peer.GeneratePublicKey();
        var clientAgreement = new X25519Agreement();
        clientAgreement.Init(material.KeyShares.HybridX25519PrivateKey);
        byte[] clientSecret = new byte[32];
        clientAgreement.CalculateAgreement(peerPublic, clientSecret, 0);
        var peerAgreement = new X25519Agreement();
        peerAgreement.Init(peer);
        byte[] peerSecret = new byte[32];
        peerAgreement.CalculateAgreement(new X25519PublicKeyParameters(material.KeyShares.HybridX25519PrivateKey.GeneratePublicKey().GetEncoded()), peerSecret, 0);
        Assert.Equal(clientSecret, peerSecret);
    }

    [Fact]
    public void InitialFraming_IsRandomizedButReassemblesIdenticalClientHello()
    {
        LookProfileMaterial material = new LookProfile("localhost", new SeededLookRandomSource(7)).Generate();
        byte[] hello = ClientHelloBuilder.Build(material);
        byte[] dcid = Convert.FromHexString("0102030405060708");
        QuicInitialFirstFlight first = QuicInitialPacketizer.CreateFirstFlight(material, hello, new SeededLookRandomSource(1), dcid);
        QuicInitialFirstFlight second = QuicInitialPacketizer.CreateFirstFlight(material, hello, new SeededLookRandomSource(2), dcid);
        Assert.Equal(first.DestinationConnectionId, second.DestinationConnectionId);
        Assert.NotEqual(first.Datagrams[0], second.Datagrams[0]);
        Assert.NotEqual(first.Datagrams[1], second.Datagrams[1]);
        Assert.Equal(2, first.Datagrams.Count);
        Assert.All(first.Datagrams, d => Assert.Equal(1250, d.Length));
        DecodedFirstFlight decodedFirst = DecodeFlight(first);
        DecodedFirstFlight decodedSecond = DecodeFlight(second);
        Assert.Equal(decodedFirst.CryptoBytes, decodedSecond.CryptoBytes);
        Assert.Equal(decodedFirst.ClientHello.Extensions.Select(e => e.Id), decodedSecond.ClientHello.Extensions.Select(e => e.Id));
        Assert.True(LookInvariantOracle.EvaluateSample(decodedFirst, "localhost").Pass);
    }

    [Fact]
    public void Decoder_DedupesRetransmittedCryptoAndRejectsConflictingChunk()
    {
        LookProfileMaterial material = new LookProfile("localhost", new SeededLookRandomSource(9)).Generate();
        byte[] hello = ClientHelloBuilder.Build(material);
        QuicInitialFirstFlight flight = QuicInitialPacketizer.CreateFirstFlight(material, hello, new SeededLookRandomSource(10), Convert.FromHexString("1112131415161718"));
        CaptureDatagram[] retransmitted =
        [
            CaptureDatagram.FromBytes(0, "c2s", flight.Datagrams[0]),
            CaptureDatagram.FromBytes(1, "c2s", flight.Datagrams[1]),
            CaptureDatagram.FromBytes(2, "c2s", flight.Datagrams[0]),
        ];
        DecodedFirstFlight decoded = QuicInitialCaptureDecoder.Decode(retransmitted);
        Assert.Equal(0, decoded.MissingCryptoBytes);
        byte[] conflictingPlaintext = new byte[64];
        conflictingPlaintext[0] = 6;
        conflictingPlaintext[1] = 0;
        conflictingPlaintext[2] = 8;
        conflictingPlaintext[3] = 0xde;
        conflictingPlaintext[4] = 0xad;
        byte[] conflictingPacket = QuicInitialPacketizer.BuildInitialPacket(flight.DestinationConnectionId, [], [], 2, 1, conflictingPlaintext);
        CaptureDatagram[] conflicting =
        [
            .. retransmitted,
            CaptureDatagram.FromBytes(3, "c2s", conflictingPacket),
        ];
        InvalidDataException error = Assert.Throws<InvalidDataException>(() => QuicInitialCaptureDecoder.Decode(conflicting));
        Assert.Contains("Conflicting CRYPTO chunk", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Rfc9001ClientInitialVector_MatchesProtectedPacketExactly()
    {
        byte[] cryptoFrame = Convert.FromHexString(Rfc9001PlaintextCryptoFrameHex);
        byte[] plaintext = new byte[1162];
        cryptoFrame.CopyTo(plaintext, 0);
        byte[] dcid = Convert.FromHexString("8394c8f03e515708");
        byte[] packet = QuicInitialPacketizer.BuildInitialPacket(dcid, [], [], packetNumber: 2, packetNumberLength: 4, plaintext);
        byte[] expected = Convert.FromHexString(Rfc9001ProtectedPacketHex);
        Assert.Equal(1200, packet.Length);
        Assert.Equal(Convert.FromHexString("c000000001088394c8f03e5157080000449e7b9aec34"), packet.AsSpan(0, 22).ToArray());
        Assert.Equal(expected, packet);
    }

    [Fact]
    public void UnknownTransportParameterIds_CoverObserved15And16HexDigits()
    {
        var ids = new List<ulong>();
        for (ulong seed = 1; seed <= 128; seed++)
        {
            LookProfileMaterial material = new LookProfile("localhost", new SeededLookRandomSource(seed)).Generate();
            LookTransportParameter unknown = Assert.Single(material.TransportParameters, t => !U2LookSpec.IsFixedTransportParameterId(t.Id));
            ids.Add(unknown.Id);
        }
        Assert.Contains(ids, id => id.ToString("x").Length == 15);
        Assert.Contains(ids, id => id.ToString("x").Length == 16);
        Assert.All(ids, id =>
        {
            Assert.InRange(id, 0x0100000000000000UL, 0x3FFFFFFFFFFFFFFFUL);
            Assert.Contains(id.ToString("x").Length, new[] { 15, 16 });
        });
    }

    [Fact]
    public void ProfileAndBuilder_FailClosedOnInvalidInput()
    {
        Assert.Throws<ArgumentException>(() => new LookProfile(""));
        Assert.Throws<ArgumentException>(() => new LookProfile("has space"));
        LookProfileMaterial material = new LookProfile("localhost", new SeededLookRandomSource(5)).Generate();
        material.ExtensionOrder[0] = material.ExtensionOrder[1];
        Assert.Throws<ArgumentException>(() => ClientHelloBuilder.Build(material));
        LookProfileMaterial good = new LookProfile("localhost", new SeededLookRandomSource(6)).Generate();
        byte[] hello = ClientHelloBuilder.Build(good);
        Assert.Throws<ArgumentException>(() => QuicInitialPacketizer.CreateFirstFlight(good, hello, destinationConnectionId: new byte[7]));
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicInitialPacketizer.BuildInitialPacket(new byte[8], [], [], 0, 5, new byte[64]));
    }

    private static void VerifyKeyShareMaterial(LookProfileMaterial material)
    {
        LookShareMaterial shares = material.KeyShares;
        byte[] mlKemPublic = shares.MlKemPrivateKey.GetPublicKeyEncoded();
        Assert.Equal(1184, mlKemPublic.Length);
        Assert.Equal(mlKemPublic, shares.HybridShare.AsSpan(0, 1184).ToArray());
        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        encapsulator.Init(MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, mlKemPublic));
        byte[] ciphertext = new byte[encapsulator.EncapsulationLength];
        byte[] shared1 = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, shared1, 0, shared1.Length);
        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        decapsulator.Init(shares.MlKemPrivateKey);
        byte[] shared2 = new byte[32];
        decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, shared2, 0, shared2.Length);
        Assert.Equal(shared1, shared2);
        byte[] hybridX25519Public = shares.HybridX25519PrivateKey.GeneratePublicKey().GetEncoded();
        Assert.Equal(32, hybridX25519Public.Length);
        Assert.Equal(hybridX25519Public, shares.HybridShare.AsSpan(1184, 32).ToArray());
        Assert.Equal(shares.X25519PrivateKey.GeneratePublicKey().GetEncoded(), shares.X25519Share);
    }

    private static DecodedFirstFlight DecodeFlight(QuicInitialFirstFlight flight)
    {
        var lines = new List<CaptureDatagram>();
        for (int i = 0; i < flight.Datagrams.Count; i++)
            lines.Add(CaptureDatagram.FromBytes(i, "c2s", flight.Datagrams[i]));
        return QuicInitialCaptureDecoder.Decode(lines);
    }
}