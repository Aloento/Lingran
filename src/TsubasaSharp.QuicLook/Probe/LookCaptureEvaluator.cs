using System.Text.Json;

namespace TsubasaSharp.QuicLook.Probe;

public sealed record CapturedSampleProof(
    int Index,
    string File,
    int DatagramCount,
    int FirstDatagramLength,
    int FirstFlightPackets,
    int InitialCryptoBytes,
    int MissingCryptoBytes,
    int ClientHelloLength,
    int[] PacketNumberLengths,
    string[] Ciphers,
    string[] ExtensionOrder,
    string[] TransportParameterOrder,
    string[] FrameSummary,
    string? DecodeError);

public sealed record LookCaptureEvaluationReport(
    bool Passed,
    string Sni,
    int SampleCount,
    IReadOnlyList<string> Violations,
    LookSetEvaluation? Look,
    IReadOnlyList<CapturedSampleProof> Samples);

/// <summary>Repeatable local capture acceptance check using the approved H3/H4 oracle over n&gt;=5 fresh captures.</summary>
public static class LookCaptureEvaluator
{
    public static LookCaptureEvaluationReport CheckDirectory(string captureDirectory, string sni)
    {
        ArgumentException.ThrowIfNullOrEmpty(captureDirectory);
        ArgumentException.ThrowIfNullOrEmpty(sni);
        if (!Directory.Exists(captureDirectory))
        {
            return new LookCaptureEvaluationReport(false, sni, 0, ["capture directory missing: " + captureDirectory], null, []);
        }
        string[] files = Directory.GetFiles(captureDirectory, "*.jsonl", SearchOption.TopDirectoryOnly)
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToArray();
        return CheckFiles(files, sni);
    }

    public static LookCaptureEvaluationReport CheckFiles(IEnumerable<string> captureFiles, string sni)
    {
        ArgumentNullException.ThrowIfNull(captureFiles);
        ArgumentException.ThrowIfNullOrEmpty(sni);
        var violations = new List<string>();
        var proofs = new List<CapturedSampleProof>();
        var samples = new List<DecodedFirstFlight>();
        int index = 0;
        foreach (string file in captureFiles)
        {
            try
            {
                IReadOnlyList<CaptureDatagram> lines = CaptureFile.Load(file);
                DecodedFirstFlight flight = QuicInitialCaptureDecoder.Decode(lines);
                samples.Add(flight);
                DecodedClientHello hello = flight.ClientHello;
                proofs.Add(new CapturedSampleProof(
                    index,
                    file,
                    lines.Count,
                    flight.FirstDatagramLength,
                    flight.Packets.Length,
                    flight.CryptoBytes,
                    flight.MissingCryptoBytes,
                    hello.TotalLength,
                    flight.Packets.Select(p => p.PacketNumberLength).ToArray(),
                    hello.CipherSuites.Select(v => "0x" + v.ToString("x")).ToArray(),
                    hello.Extensions.Select(e => "0x" + e.Id.ToString("x")).ToArray(),
                    hello.TransportParameters.Select(t => "0x" + t.Id.ToString("x")).ToArray(),
                    flight.Packets.Select(p => string.Join("+", p.Frames)).ToArray(),
                    null));
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException)
            {
                violations.Add(file + ": " + ex.Message);
                proofs.Add(new CapturedSampleProof(index, file, 0, 0, 0, 0, 0, 0, [], [], [], [], [], ex.Message));
            }
            index++;
        }
        if (samples.Count < U2LookSpec.MinimumSamples)
            violations.Add("capture set requires n>=" + U2LookSpec.MinimumSamples + " decodable fresh captures, got " + samples.Count);
        LookSetEvaluation? look = null;
        if (samples.Count > 0)
        {
            look = LookInvariantOracle.EvaluateSet(samples, sni);
            foreach (string violation in look.H3Violations) violations.Add("H3: " + violation);
            foreach (string violation in look.H4Violations) violations.Add("H4: " + violation);
        }
        bool passed = violations.Count == 0 && look is not null && look.Pass && samples.Count >= U2LookSpec.MinimumSamples;
        return new LookCaptureEvaluationReport(passed, sni, samples.Count, violations, look, proofs);
    }
}