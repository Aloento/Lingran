using System.Text.Json;
using TsubasaSharp.QuicLook;
using TsubasaSharp.QuicLook.Probe;

var jsonOptions = new JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
if (args.Length == 0 || args[0] == "--help" || args[0] == "help")
{
    PrintUsage();
    return args.Length == 0 ? 2 : 0;
}
try
{
    return args[0] switch
    {
        "verify-u2" => VerifyU2(args, jsonOptions),
        "decode" => DecodeCapture(args, jsonOptions),
        _ => UnknownCommand(args[0]),
    };
}
catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException or ArgumentException)
{
    Console.Error.WriteLine("error: " + ex.Message);
    return 2;
}

static int VerifyU2(string[] args, JsonSerializerOptions jsonOptions)
{
    if (!TryGetOption(args, "--reports", out string? reports) || !TryGetOption(args, "--evidence", out string? evidence))
    {
        Console.Error.WriteLine("usage: verify-u2 --reports <reports-dir> --evidence <u2-invariants-run-dir> [--json-out <file>]");
        return 2;
    }
    ReferenceEvidenceReport report = ReferenceEvidenceVerifier.Verify(reports, evidence);
    string json = JsonSerializer.Serialize(report, jsonOptions);
    if (TryGetOption(args, "--json-out", out string? jsonOut))
    {
        string? directory = Path.GetDirectoryName(Path.GetFullPath(jsonOut));
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(jsonOut, json);
    }
    Console.WriteLine(json);
    return report.Passed ? 0 : 1;
}

static int DecodeCapture(string[] args, JsonSerializerOptions jsonOptions)
{
    string? path = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal));
    if (path is null)
    {
        Console.Error.WriteLine("usage: decode <capture.jsonl> [--sni <look-name>] [--require-pass] [--json-out <file>]");
        return 2;
    }
    string sni = TryGetOption(args, "--sni", out string? sniOption) ? sniOption : "localhost";
    DecodedFirstFlight flight = QuicInitialCaptureDecoder.DecodeFile(path);
    LookSampleEvaluation evaluation = LookInvariantOracle.EvaluateSample(flight, sni);
    LookSetEvaluation setEvaluation = LookInvariantOracle.EvaluateSet([flight], sni);
    DecodedClientHello hello = flight.ClientHello;
    var summary = new
    {
        path,
        firstDatagramLength = flight.FirstDatagramLength,
        firstFlightPackets = flight.Packets.Length,
        initialCryptoBytes = flight.CryptoBytes,
        missingCryptoBytes = flight.MissingCryptoBytes,
        clientHelloLength = hello.TotalLength,
        cipherSuites = hello.CipherSuites.Select(v => "0x" + v.ToString("x4")).ToArray(),
        extensionOrder = hello.Extensions.Select(e => "0x" + e.Id.ToString("x")).ToArray(),
        sni = hello.ServerName,
        alpn = hello.AlpnProtocols,
        groups = hello.SupportedGroups.Select(v => "0x" + v.ToString("x4")).ToArray(),
        signatureAlgorithms = hello.SignatureAlgorithms.Select(v => "0x" + v.ToString("x4")).ToArray(),
        keyShares = hello.KeyShares.Select(k => new { group = "0x" + k.Group.ToString("x4"), length = k.Key.Length }).ToArray(),
        supportedVersions = hello.SupportedVersions.Select(v => "0x" + v.ToString("x4")).ToArray(),
        transportParameters = hello.TransportParameters.Select(t => new { id = "0x" + t.Id.ToString("x"), length = t.Value.Length, valueHex = Convert.ToHexString(t.Value).ToLowerInvariant() }).ToArray(),
        sampleEvaluation = evaluation,
        setEvaluation,
    };
    string json = JsonSerializer.Serialize(summary, jsonOptions);
    if (TryGetOption(args, "--json-out", out string? jsonOut)) File.WriteAllText(jsonOut, json);
    Console.WriteLine(json);
    if (args.Contains("--require-pass", StringComparer.Ordinal)) return evaluation.Pass ? 0 : 1;
    return 0;
}

static int UnknownCommand(string command)
{
    Console.Error.WriteLine("error: unknown command '" + command + "'");
    PrintUsage();
    return 2;
}

static void PrintUsage()
{
    Console.WriteLine("TsubasaSharp.QuicLook.Probe");
    Console.WriteLine("  verify-u2 --reports <reports-dir> --evidence <u2-invariants-run-dir> [--json-out <file>]");
    Console.WriteLine("  decode <capture.jsonl> [--sni <look-name>] [--require-pass] [--json-out <file>]");
}

static bool TryGetOption(string[] args, string name, out string value)
{
    value = "";
    for (int i = 0; i < args.Length - 1; i++)
    {
        if (args[i] == name)
        {
            value = args[i + 1];
            return true;
        }
    }
    return false;
}