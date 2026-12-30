using TsubasaSharp.QuicLook;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class CaptureEvaluatorTests
{
    [Fact]
    public void CheckDirectory_FiveFreshCapturesPass_AndRejectWrongSniOrMissingDirectory()
    {
        string temp = Path.Combine(Path.GetTempPath(), "tsubasa-look-capture-" + Guid.NewGuid().ToString("n"));
        try
        {
            Directory.CreateDirectory(temp);
            for (int i = 0; i < 5; i++)
            {
                WriteValidCapture(Path.Combine(temp, "candidate-" + i + ".jsonl"));
            }
            LookCaptureEvaluationReport report = LookCaptureEvaluator.CheckDirectory(temp, "localhost");
            Assert.True(report.Passed, string.Join(Environment.NewLine, report.Violations));
            Assert.Equal(5, report.SampleCount);
            Assert.NotNull(report.Look);
            Assert.True(report.Look!.H3Pass);
            Assert.True(report.Look.H4Pass);
            Assert.All(report.Samples, sample =>
            {
                Assert.Equal(1250, sample.FirstDatagramLength);
                Assert.Equal(2, sample.FirstFlightPackets);
                Assert.Null(sample.DecodeError);
            });

            LookCaptureEvaluationReport wrongSni = LookCaptureEvaluator.CheckDirectory(temp, "other.invalid");
            Assert.False(wrongSni.Passed);
            Assert.Contains(wrongSni.Violations, v => v.Contains("SNI", StringComparison.Ordinal));

            LookCaptureEvaluationReport missing = LookCaptureEvaluator.CheckDirectory(Path.Combine(temp, "missing"), "localhost");
            Assert.False(missing.Passed);
            Assert.Contains(missing.Violations, v => v.Contains("capture directory missing", StringComparison.Ordinal));
        }
        finally
        {
            if (Directory.Exists(temp)) Directory.Delete(temp, recursive: true);
        }
    }

    [Fact]
    public void CheckDirectory_TooFewOrMalformedCaptures_FailsClosed()
    {
        string temp = Path.Combine(Path.GetTempPath(), "tsubasa-look-capture-bad-" + Guid.NewGuid().ToString("n"));
        try
        {
            Directory.CreateDirectory(temp);
            for (int i = 0; i < 4; i++)
            {
                WriteValidCapture(Path.Combine(temp, "candidate-" + i + ".jsonl"));
            }
            File.WriteAllText(Path.Combine(temp, "malformed.jsonl"), "{not-json");
            LookCaptureEvaluationReport report = LookCaptureEvaluator.CheckDirectory(temp, "localhost");
            Assert.False(report.Passed);
            Assert.Equal(4, report.SampleCount);
            Assert.Contains(report.Violations, v => v.Contains("requires n>=5", StringComparison.Ordinal));
            Assert.Contains(report.Violations, v => v.Contains("malformed.jsonl", StringComparison.Ordinal));
            Assert.Contains(report.Samples, sample => sample.DecodeError is not null);
        }
        finally
        {
            if (Directory.Exists(temp)) Directory.Delete(temp, recursive: true);
        }
    }

    private static void WriteValidCapture(string path)
    {
        LookProfileMaterial material = new LookProfile("localhost").Generate();
        byte[] hello = ClientHelloBuilder.Build(material);
        QuicInitialFirstFlight flight = QuicInitialPacketizer.CreateFirstFlight(material, hello);
        CaptureDatagram[] lines = flight.Datagrams
            .Select((datagram, index) => CaptureDatagram.FromBytes(index, "c2s", datagram))
            .ToArray();
        CaptureFile.Save(path, lines);
    }
}