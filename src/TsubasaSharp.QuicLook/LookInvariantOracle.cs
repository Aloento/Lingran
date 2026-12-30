using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

public sealed record LookSampleEvaluation(IReadOnlyList<string> H3Violations, IReadOnlyList<string> H4Violations)
{
    public bool H3Pass => H3Violations.Count == 0;
    public bool H4Pass => H4Violations.Count == 0;
    public bool Pass => H3Pass && H4Pass;
}

public sealed record LookSetEvaluation(
    IReadOnlyList<string> H3Violations,
    IReadOnlyList<string> H4Violations,
    int SampleCount,
    int DistinctExtensionOrders,
    int DistinctEchPayloads,
    int DistinctTransportParameterOrders,
    int DistinctUnknownTransportParameterIds,
    int DistinctUnknownTransportParameterValues,
    int DistinctVersionInformationGreaseValues)
{
    public bool H3Pass => H3Violations.Count == 0;
    public bool H4Pass => H4Violations.Count == 0;
    public bool Pass => H3Pass && H4Pass;
}

/// <summary>Black-box oracle implementing the approved H3/H4 clauses of evaluation plan v1.1 (Amendment 01).</summary>
public static class LookInvariantOracle
{
    private static readonly byte[] VersionOne = [0, 0, 0, 1];

    public static LookSampleEvaluation EvaluateSample(DecodedFirstFlight flight, string expectedSni)
    {
        ArgumentNullException.ThrowIfNull(flight);
        ArgumentException.ThrowIfNullOrEmpty(expectedSni);
        var h3 = new List<string>();
        var h4 = new List<string>();

        if (!flight.FirstDatagramIsInitial)
        {
            h3.Add("first client datagram is not an Initial packet");
            h4.Add("first client datagram is not an Initial packet");
        }
        if (flight.FirstDatagramLength < U2LookSpec.InitialDatagramMinLength ||
            flight.FirstDatagramLength > U2LookSpec.InitialDatagramMaxLength)
        {
            string message = "first datagram length " + flight.FirstDatagramLength + " is outside 1200-1250 B";
            h3.Add(message);
            h4.Add(message);
        }
        if (flight.Packets.Length == 0) h3.Add("no client Initial packets decoded");
        foreach (DecodedPacket packet in flight.Packets)
        {
            if (packet.PacketNumberLength == 4) h3.Add("forbidden 4-byte packet number length");
        }

        DecodedClientHello hello = flight.ClientHello;
        if (hello.LegacyVersion != 0x0303) h3.Add("legacy_version is not 0x0303");
        if (hello.SessionId.Length != 0) h3.Add("session id is not empty");
        if (!hello.CompressionMethods.AsSpan().SequenceEqual([(byte)0])) h3.Add("compression methods are not [0x00]");
        if (!hello.CipherSuites.AsSpan().SequenceEqual(U2LookSpec.CipherSuites))
            h3.Add("cipher suites " + FormatU16(hello.CipherSuites) + " differ from U2 invariant");
        if (!hello.SupportedVersions.AsSpan().SequenceEqual(U2LookSpec.SupportedVersions))
            h3.Add("supported_versions differ from [0x0304]");
        if (!hello.SupportedGroups.AsSpan().SequenceEqual(U2LookSpec.SupportedGroups))
            h3.Add("supported_groups " + FormatU16(hello.SupportedGroups) + " differ from U2 invariant");
        if (!hello.SignatureAlgorithms.AsSpan().SequenceEqual(U2LookSpec.SignatureAlgorithms))
            h3.Add("signature_algorithms differ from U2 invariant");
        if (!hello.PskModes.AsSpan().SequenceEqual(U2LookSpec.PskModes))
            h3.Add("psk_key_exchange_modes differ from [0x1]");
        if (hello.AlpnProtocols.Length != 1 || hello.AlpnProtocols[0] != U2LookSpec.Alpn)
            h3.Add("ALPN is not exactly [h3]");
        if (hello.ServerName != expectedSni)
            h3.Add("SNI '" + (hello.ServerName ?? "<missing>") + "' differs from configured look-name '" + expectedSni + "'");

        if (hello.KeyShares.Length != U2LookSpec.KeyShareGroups.Length) h3.Add("key_shares count differs from U2 invariant");
        for (int i = 0; i < Math.Min(hello.KeyShares.Length, U2LookSpec.KeyShareGroups.Length); i++)
        {
            if (hello.KeyShares[i].Group != U2LookSpec.KeyShareGroups[i] || hello.KeyShares[i].Key.Length != U2LookSpec.KeyShareLengths[i])
                h3.Add("key_share[" + i + "] differs from U2 invariant");
        }

        CheckExtensionsAndPayloads(hello, h3);
        CheckTransportParameters(hello, h4);
        return new LookSampleEvaluation(h3, h4);
    }

    public static LookSetEvaluation EvaluateSet(IReadOnlyList<DecodedFirstFlight> samples, string expectedSni)
    {
        ArgumentNullException.ThrowIfNull(samples);
        ArgumentException.ThrowIfNullOrEmpty(expectedSni);
        var h3 = new List<string>();
        var h4 = new List<string>();
        if (samples.Count < U2LookSpec.MinimumSamples)
        {
            string message = "requires n>=" + U2LookSpec.MinimumSamples + " fresh valid captures, got " + samples.Count;
            h3.Add(message);
            h4.Add(message);
        }
        var extOrders = new HashSet<string>(StringComparer.Ordinal);
        var echPayloads = new HashSet<string>(StringComparer.Ordinal);
        var tpOrders = new HashSet<string>(StringComparer.Ordinal);
        var unknownIds = new HashSet<string>(StringComparer.Ordinal);
        var unknownValues = new HashSet<string>(StringComparer.Ordinal);
        var greaseValues = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < samples.Count; i++)
        {
            DecodedFirstFlight flight = samples[i];
            LookSampleEvaluation sample = EvaluateSample(flight, expectedSni);
            foreach (string violation in sample.H3Violations) h3.Add("sample[" + i + "]: " + violation);
            foreach (string violation in sample.H4Violations) h4.Add("sample[" + i + "]: " + violation);
            DecodedClientHello hello = flight.ClientHello;
            extOrders.Add(string.Join(",", hello.Extensions.Select(e => "0x" + e.Id.ToString("x"))));
            DecodedExtension? ech = hello.FindExtension(0xfe0d);
            if (ech is not null) echPayloads.Add(Convert.ToHexString(ech.Data));
            tpOrders.Add(string.Join(",", hello.TransportParameters.Select(t => "0x" + t.Id.ToString("x"))));
            DecodedTransportParameter? unknown = hello.TransportParameters.FirstOrDefault(t => !U2LookSpec.IsFixedTransportParameterId(t.Id));
            if (unknown is not null)
            {
                unknownIds.Add("0x" + unknown.Id.ToString("x"));
                unknownValues.Add(Convert.ToHexString(unknown.Value));
            }
            DecodedTransportParameter? versionInfo = hello.TransportParameters.FirstOrDefault(t => t.Id == U2LookSpec.VersionInformationTransportParameterId);
            if (versionInfo is not null && TryParseVersionInformation(versionInfo.Value, out byte[] grease))
                greaseValues.Add(Convert.ToHexString(grease));
        }
        RequireDistinct(h3, "extension orders", extOrders.Count);
        RequireDistinct(h3, "ECH payloads", echPayloads.Count);
        RequireDistinct(h4, "transport parameter orders", tpOrders.Count);
        RequireDistinct(h4, "unknown transport parameter IDs", unknownIds.Count);
        RequireDistinct(h4, "unknown transport parameter values", unknownValues.Count);
        RequireDistinct(h4, "version_information GREASE values", greaseValues.Count);
        return new LookSetEvaluation(h3, h4, samples.Count, extOrders.Count, echPayloads.Count, tpOrders.Count, unknownIds.Count, unknownValues.Count, greaseValues.Count);
    }

    private static void CheckExtensionsAndPayloads(DecodedClientHello hello, List<string> h3)
    {
        var seen = new HashSet<ushort>();
        foreach (DecodedExtension extension in hello.Extensions)
        {
            if (!seen.Add(extension.Id)) h3.Add("duplicate extension 0x" + extension.Id.ToString("x"));
        }
        ushort[] expected = U2LookSpec.ExtensionIds.ToArray();
        foreach (ushort id in expected)
        {
            if (!seen.Contains(id)) h3.Add("missing extension 0x" + id.ToString("x"));
        }
        foreach (ushort id in seen)
        {
            if (!expected.Contains(id)) h3.Add("unexpected extension 0x" + id.ToString("x"));
        }
        if (hello.FindExtension(0x39) is null) h3.Add("QUIC transport_parameters extension 0x39 is absent");
        if (hello.FindExtension(0x1b) is { } compress && !compress.Data.AsSpan().SequenceEqual(Convert.FromHexString(U2LookSpec.CompressCertificateHex)))
            h3.Add("0x1b compress_certificate payload differs from 020002");
        if (hello.FindExtension(0x44cd) is { } alps && !alps.Data.AsSpan().SequenceEqual(Convert.FromHexString(U2LookSpec.AlpsHex)))
            h3.Add("0x44cd payload differs from 0003026833");
        if (hello.FindExtension(0xca34) is { } ca34)
        {
            if (ca34.Data.Length != U2LookSpec.DecoyCa34Length)
                h3.Add("0xca34 length " + ca34.Data.Length + " differs from 186");
            if (!ca34.Data.AsSpan().StartsWith(Convert.FromHexString(U2LookSpec.DecoyCa34PrefixHex)))
                h3.Add("0xca34 payload does not start with U2 constant prefix");
        }
        if (hello.FindExtension(0xfe0d) is { } ech && !U2LookSpec.IsAllowedEchLength(ech.Data.Length))
            h3.Add("ECH payload length " + ech.Data.Length + " is outside U2 support {186,218,250,282}");
    }

    private static void CheckTransportParameters(DecodedClientHello hello, List<string> h4)
    {
        DecodedTransportParameter[] tps = hello.TransportParameters;
        if (hello.FindExtension(0x39) is null || tps.Length == 0)
        {
            h4.Add("QUIC transport parameters are absent");
            return;
        }
        foreach (var group in tps.GroupBy(t => t.Id))
        {
            if (group.Count() > 1) h4.Add("transport parameter 0x" + group.Key.ToString("x") + " appears more than once");
        }
        foreach ((ulong id, string valueHex) in U2LookSpec.FixedTransportParameterValues())
        {
            DecodedTransportParameter[] matches = tps.Where(t => t.Id == id).ToArray();
            if (matches.Length != 1) h4.Add("fixed transport parameter 0x" + id.ToString("x") + " expected exactly once, got " + matches.Length);
            else if (!matches[0].Value.AsSpan().SequenceEqual(Convert.FromHexString(valueHex)))
                h4.Add("fixed transport parameter 0x" + id.ToString("x") + " value " + Convert.ToHexString(matches[0].Value) + " differs from " + valueHex);
        }
        DecodedTransportParameter[] versions = tps.Where(t => t.Id == U2LookSpec.VersionInformationTransportParameterId).ToArray();
        if (versions.Length != 1)
            h4.Add("version_information transport parameter 0x11 expected exactly once, got " + versions.Length);
        else if (!TryParseVersionInformation(versions[0].Value, out _))
            h4.Add("version_information is not 00000001 + {00000001, 4-byte GREASE} in either order");
        DecodedTransportParameter[] unknown = tps.Where(t => !U2LookSpec.IsFixedTransportParameterId(t.Id)).ToArray();
        if (unknown.Length != 1) h4.Add("expected exactly one unknown random transport parameter, got " + unknown.Length);
        foreach (DecodedTransportParameter parameter in unknown)
        {
            if (U2LookSpec.DisallowedUnknownTransportParameterIds.IndexOf(parameter.Id) >= 0)
                h4.Add("unknown transport parameter ID 0x" + parameter.Id.ToString("x") + " is not permitted");
            if (parameter.Value.Length < U2LookSpec.UnknownTransportParameterValueMinLength ||
                parameter.Value.Length > U2LookSpec.UnknownTransportParameterValueMaxLength)
                h4.Add("unknown transport parameter value length " + parameter.Value.Length + " is outside 1-14 B");
        }
    }

    private static bool TryParseVersionInformation(byte[] value, out byte[] grease)
    {
        grease = [];
        if (value.Length != 12 || !value.AsSpan(0, 4).SequenceEqual(VersionOne)) return false;
        ReadOnlySpan<byte> first = value.AsSpan(4, 4);
        ReadOnlySpan<byte> second = value.AsSpan(8, 4);
        if (first.SequenceEqual(VersionOne) && U2LookSpec.IsGreaseVersion(second))
        {
            grease = second.ToArray();
            return true;
        }
        if (second.SequenceEqual(VersionOne) && U2LookSpec.IsGreaseVersion(first))
        {
            grease = first.ToArray();
            return true;
        }
        return false;
    }

    private static void RequireDistinct(List<string> violations, string field, int count)
    {
        if (count < 2) violations.Add("candidate set must show >=2 distinct " + field + ", got " + count);
    }

    private static string FormatU16(IEnumerable<ushort> values) =>
        "[" + string.Join(",", values.Select(v => "0x" + v.ToString("x4"))) + "]";
}