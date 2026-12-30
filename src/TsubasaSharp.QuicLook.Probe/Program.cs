using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
        "check-captures" => CheckCaptures(args, jsonOptions),
        "m1-proof" => M1Proof(args, jsonOptions),
        "m2-handshake" => M2Handshake(args, jsonOptions),
        "m2-proof" => M2Proof(args, jsonOptions),
        _ => UnknownCommand(args[0]),
    };
}
catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException or ArgumentException or SocketException or InvalidOperationException)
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
    WriteJsonOutput(JsonSerializer.Serialize(report, jsonOptions), args);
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
    string sni = GetSni(args);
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
        extensions = hello.Extensions.Select(e => new { id = "0x" + e.Id.ToString("x"), length = e.Data.Length, dataHex = e.Id == 0x33 ? null : Convert.ToHexString(e.Data).ToLowerInvariant() }).ToArray(),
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
    WriteJsonOutput(JsonSerializer.Serialize(summary, jsonOptions), args);
    if (args.Contains("--require-pass", StringComparer.Ordinal)) return evaluation.Pass ? 0 : 1;
    return 0;
}

static int CheckCaptures(string[] args, JsonSerializerOptions jsonOptions)
{
    if (!TryGetOption(args, "--dir", out string? directory))
    {
        Console.Error.WriteLine("usage: check-captures --dir <captures-dir> [--sni <look-name>] [--json-out <file>]");
        return 2;
    }
    LookCaptureEvaluationReport report = LookCaptureEvaluator.CheckDirectory(directory, GetSni(args));
    WriteJsonOutput(JsonSerializer.Serialize(report, jsonOptions), args);
    return report.Passed ? 0 : 1;
}

static int M1Proof(string[] args, JsonSerializerOptions jsonOptions)
{
    if (!TryGetOption(args, "--out", out string? outDirectory))
    {
        Console.Error.WriteLine("usage: m1-proof --out <output-dir> [--count 6] [--sni <look-name>] [--reports <reports-dir> --evidence <u2-invariants-run-dir>]");
        return 2;
    }
    string sni = GetSni(args);
    int count = 6;
    if (TryGetOption(args, "--count", out string? countText) && (!int.TryParse(countText, out count) || count < U2LookSpec.MinimumSamples))
    {
        Console.Error.WriteLine("error: --count must be an integer >= 5");
        return 2;
    }
    bool hasReports = TryGetOption(args, "--reports", out string? reports);
    bool hasEvidence = TryGetOption(args, "--evidence", out string? evidence);
    if (hasReports != hasEvidence)
    {
        Console.Error.WriteLine("error: --reports and --evidence must be supplied together");
        return 2;
    }
    Directory.CreateDirectory(outDirectory);
    string rawDirectory = Path.Combine(outDirectory, "raw");
    Directory.CreateDirectory(rawDirectory);
    using var sink = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    using var sender = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    sink.Client.ReceiveTimeout = 3000;
    var sinkEndpoint = (IPEndPoint)sink.Client.LocalEndPoint!;
    var totalWatch = Stopwatch.StartNew();
    sender.Send([0x00], 1, sinkEndpoint);
    var socketWarmRemote = new IPEndPoint(IPAddress.Any, 0);
    _ = sink.Receive(ref socketWarmRemote);
    var warmupWatch = Stopwatch.StartNew();
    for (int warm = 0; warm < 2; warm++)
    {
        LookProfileMaterial warmupMaterial = new LookProfile(sni).Generate();
        byte[] warmupHello = ClientHelloBuilder.Build(warmupMaterial);
        QuicInitialFirstFlight warmupFlight = QuicInitialPacketizer.CreateFirstFlight(warmupMaterial, warmupHello);
        foreach (byte[] warmupDatagram in warmupFlight.Datagrams)
        {
            sender.Send(warmupDatagram, warmupDatagram.Length, sinkEndpoint);
            var warmupRemote = new IPEndPoint(IPAddress.Any, 0);
            byte[] warmupReceived = sink.Receive(ref warmupRemote);
            if (!warmupReceived.AsSpan().SequenceEqual(warmupDatagram))
                throw new InvalidOperationException("UDP sink warm-up datagram mismatch.");
            _ = CaptureDatagram.FromBytes(totalWatch.Elapsed.TotalMilliseconds, "c2s", warmupReceived);
        }
    }
    warmupWatch.Stop();
    totalWatch.Restart();
    var files = new List<string>();
    var sampleMilliseconds = new List<double>();
    var stageMilliseconds = new List<(double Profile, double Hello, double Packets, double Udp)>();
    for (int i = 0; i < count; i++)
    {
        var sampleWatch = Stopwatch.StartNew();
        var stageWatch = Stopwatch.StartNew();
        LookProfileMaterial material = new LookProfile(sni).Generate();
        double profileMs = stageWatch.Elapsed.TotalMilliseconds;
        stageWatch.Restart();
        byte[] hello = ClientHelloBuilder.Build(material);
        double helloMs = stageWatch.Elapsed.TotalMilliseconds;
        stageWatch.Restart();
        QuicInitialFirstFlight flight = QuicInitialPacketizer.CreateFirstFlight(material, hello);
        double packetsMs = stageWatch.Elapsed.TotalMilliseconds;
        stageWatch.Restart();
        var lines = new List<CaptureDatagram>();
        foreach (byte[] datagram in flight.Datagrams)
        {
            sender.Send(datagram, datagram.Length, sinkEndpoint);
            var remote = new IPEndPoint(IPAddress.Any, 0);
            byte[] received = sink.Receive(ref remote);
            if (!received.AsSpan().SequenceEqual(datagram))
                throw new InvalidOperationException("UDP sink received a datagram different from the sent Initial packet.");
            lines.Add(CaptureDatagram.FromBytes(totalWatch.Elapsed.TotalMilliseconds, "c2s", received));
        }
        double udpMs = stageWatch.Elapsed.TotalMilliseconds;
        sampleMilliseconds.Add(sampleWatch.Elapsed.TotalMilliseconds);
        stageMilliseconds.Add((profileMs, helloMs, packetsMs, udpMs));
        string file = Path.Combine(rawDirectory, "candidate-" + i + ".jsonl");
        CaptureFile.Save(file, lines);
        files.Add(file);
    }
    totalWatch.Stop();
    LookCaptureEvaluationReport candidate = LookCaptureEvaluator.CheckFiles(files, sni);
    ReferenceEvidenceReport? u2 = hasReports ? ReferenceEvidenceVerifier.Verify(reports!, evidence!) : null;
    double[] sorted = sampleMilliseconds.OrderBy(value => value).ToArray();
    var timing = new
    {
        measurement = "profile+ClientHello+packetizer+loopback UDP receive; excludes JSONL persistence",
        coldWarmUpMilliseconds = Math.Round(warmupWatch.Elapsed.TotalMilliseconds, 3),
        totalMilliseconds = Math.Round(totalWatch.Elapsed.TotalMilliseconds, 3),
        medianSampleMilliseconds = Math.Round(sorted[sorted.Length / 2], 3),
        maxSampleMilliseconds = Math.Round(sorted[^1], 3),
        perSampleMilliseconds = sampleMilliseconds.Select(value => Math.Round(value, 3)).ToArray(),
        profileMilliseconds = stageMilliseconds.Select(value => Math.Round(value.Profile, 3)).ToArray(),
        helloMilliseconds = stageMilliseconds.Select(value => Math.Round(value.Hello, 3)).ToArray(),
        packetsMilliseconds = stageMilliseconds.Select(value => Math.Round(value.Packets, 3)).ToArray(),
        udpCaptureMilliseconds = stageMilliseconds.Select(value => Math.Round(value.Udp, 3)).ToArray(),
        loopbackSinkPackets = count * 2,
    };
    bool passed = candidate.Passed && (u2 is null || u2.Passed);
    var rawCaptures = files.Select(path => new
    {
        file = Path.GetFileName(path),
        bytes = new FileInfo(path).Length,
        sha256 = ComputeFileSha256(path),
    }).ToArray();
    var (probeBinaryName, probeBinarySha256) = GetProbeBinaryIdentity();
    var report = new
    {
        passed,
        generatedAtUtc = DateTimeOffset.UtcNow.ToString("O"),
        sourceCommit = GetSourceCommit(),
        sourceDirty = GetSourceDirty(),
        sourceState = GetSourceState(),
        probeBinaryName,
        probeBinarySha256,
        captureMode = "mock-udp-sink-no-server",
        realQuicHandshake = false,
        captureScope = "Synthetic loopback UDP sink only: verifies ClientHello/QUIC Initial structural H3/H4 invariants (and pinned U2 reference when requested); no QUIC/TLS server, no handshake, no server acceptance.",
        sni,
        sampleCount = count,
        rawDirectory = Path.GetFullPath(rawDirectory),
        rawCaptures,
        captureTiming = timing,
        candidateCaptures = candidate,
        u2Reference = u2,
        u2ReferenceChecked = u2 is not null,
    };
    string json = JsonSerializer.Serialize(report, jsonOptions);
    File.WriteAllText(Path.Combine(outDirectory, "candidate-proof.json"), json);
    Console.WriteLine(json);
    return passed ? 0 : 1;
}

static int M2Handshake(string[] args, JsonSerializerOptions jsonOptions)
{
    if (!TryGetOption(args, "--port", out string? portText) || !int.TryParse(portText, out int port) || port <= 0 || port > 65535 ||
        !TryGetOption(args, "--root", out string? rootPath))
    {
        Console.Error.WriteLine("usage: m2-handshake --port <udp-port> --root <trust-root.pem> [--host 127.0.0.1] [--sni localhost] [--timeout-ms 15000] [--trace-out <trace.jsonl>] [--json-out <file>]");
        return 2;
    }
    string host = TryGetOption(args, "--host", out string? hostOption) ? hostOption : "127.0.0.1";
    string sni = GetSni(args);
    int timeoutMs = 15000;
    if (TryGetOption(args, "--timeout-ms", out string? timeoutText) && (!int.TryParse(timeoutText, out timeoutMs) || timeoutMs < 1000))
    {
        Console.Error.WriteLine("error: --timeout-ms must be an integer >= 1000");
        return 2;
    }
    string? traceOut = TryGetOption(args, "--trace-out", out string? tracePath) ? tracePath : null;
    var (probeName, probeSha) = GetProbeBinaryIdentity();
    string sourceCommit = GetSourceCommit();
    string sourceDirty = GetSourceDirty();
    string sourceState = GetSourceState();
    string generatedAt = DateTimeOffset.UtcNow.ToString("O");
    try
    {
        X509Certificate2Collection roots = LookCertificateValidator.LoadTrustRootsFromPemFile(rootPath);
        var options = new LookCertificateValidationOptions { TrustRoots = roots, ExpectedServerName = sni };
        QuicHandshakeResult result = QuicHandshakeClient.Connect(host, port, options, timeoutMs);
        DecodedFirstFlight decoded = QuicInitialCaptureDecoder.Decode(result.FirstFlightCapture);
        LookSampleEvaluation sampleEvaluation = LookInvariantOracle.EvaluateSample(decoded, sni);
        if (traceOut is not null) { EnsureParentDirectory(traceOut); CaptureFile.Save(traceOut, result.Trace.ToList()); }
        bool passed = result.HandshakeDoneReceived && result.ClientFinishedSent && result.ClientInitialAcknowledged && sampleEvaluation.Pass;
        var report = new
        {
            passed,
            generatedAtUtc = generatedAt,
            sourceCommit,
            sourceDirty,
            sourceState,
            probeBinaryName = probeName,
            probeBinarySha256 = probeSha,
            captureMode = "real-quic-handshake",
            realQuicHandshake = true,
            host,
            port,
            sni,
            timeoutMilliseconds = timeoutMs,
            handshakeMilliseconds = result.HandshakeMilliseconds,
            cipherSuite = "0x" + result.CipherSuiteId.ToString("x4"),
            cipherSuiteName = result.CipherSuiteName,
            keyShareGroup = "0x" + result.KeyShareGroup.ToString("x4"),
            serverCertificate = result.ServerCertificate,
            destinationConnectionId = Convert.ToHexString(result.DestinationConnectionId).ToLowerInvariant(),
            serverConnectionId = Convert.ToHexString(result.ServerConnectionId).ToLowerInvariant(),
            serverInitialPackets = result.ServerInitialPackets,
            serverHandshakePackets = result.ServerHandshakePackets,
            serverApplicationPackets = result.ServerApplicationPackets,
            clientInitialPackets = result.ClientInitialPackets,
            clientHandshakePackets = result.ClientHandshakePackets,
            clientInitialAcknowledged = result.ClientInitialAcknowledged,
            clientFinishedSent = result.ClientFinishedSent,
            handshakeDoneReceived = result.HandshakeDoneReceived,
            firstFlightDatagramLengths = result.FirstFlightDatagrams.Select(datagram => datagram.Length).ToArray(),
            firstFlightEvaluation = sampleEvaluation,
            traceDatagramCount = result.Trace.Count,
            traceOut = traceOut is null ? null : Path.GetFullPath(traceOut),
        };
        WriteJsonOutput(JsonSerializer.Serialize(report, jsonOptions), args);
        return passed ? 0 : 1;
    }
    catch (Exception ex) when (ex is not OutOfMemoryException)
    {
        IReadOnlyList<CaptureDatagram>? trace = ex is QuicHandshakeException handshakeException ? handshakeException.Trace : null;
        if (traceOut is not null && trace is not null) { EnsureParentDirectory(traceOut); CaptureFile.Save(traceOut, trace.ToList()); }
        var report = new
        {
            passed = false,
            generatedAtUtc = generatedAt,
            sourceCommit,
            sourceDirty,
            sourceState,
            probeBinaryName = probeName,
            probeBinarySha256 = probeSha,
            captureMode = "real-quic-handshake",
            realQuicHandshake = true,
            host,
            port,
            sni,
            timeoutMilliseconds = timeoutMs,
            error = ex.Message,
            errorType = ex.GetType().Name,
            innerError = ex.InnerException?.Message,
            traceDatagramCount = trace?.Count ?? 0,
            traceOut = traceOut is null ? null : Path.GetFullPath(traceOut),
        };
        WriteJsonOutput(JsonSerializer.Serialize(report, jsonOptions), args);
        return 1;
    }
}

static int M2Proof(string[] args, JsonSerializerOptions jsonOptions)
{
    if (!TryGetOption(args, "--out", out string? outDirectory) ||
        !TryGetOption(args, "--port", out string? portText) || !int.TryParse(portText, out int port) || port <= 0 || port > 65535 ||
        !TryGetOption(args, "--root", out string? rootPath))
    {
        Console.Error.WriteLine("usage: m2-proof --out <output-dir> --port <udp-port> --root <trust-root.pem> [--host 127.0.0.1] [--sni localhost] [--count 6] [--timeout-ms 15000] [--reports <reports-dir> --evidence <u2-invariants-run-dir>]");
        return 2;
    }
    string host = TryGetOption(args, "--host", out string? hostOption) ? hostOption : "127.0.0.1";
    string sni = GetSni(args);
    int count = 6;
    if (TryGetOption(args, "--count", out string? countText) && (!int.TryParse(countText, out count) || count < U2LookSpec.MinimumSamples))
    {
        Console.Error.WriteLine("error: --count must be an integer >= 5");
        return 2;
    }
    int timeoutMs = 15000;
    if (TryGetOption(args, "--timeout-ms", out string? timeoutText) && (!int.TryParse(timeoutText, out timeoutMs) || timeoutMs < 1000))
    {
        Console.Error.WriteLine("error: --timeout-ms must be an integer >= 1000");
        return 2;
    }
    bool hasReports = TryGetOption(args, "--reports", out string? reports);
    bool hasEvidence = TryGetOption(args, "--evidence", out string? evidence);
    if (hasReports != hasEvidence)
    {
        Console.Error.WriteLine("error: --reports and --evidence must be supplied together");
        return 2;
    }
    X509Certificate2Collection roots = LookCertificateValidator.LoadTrustRootsFromPemFile(rootPath);
    var options = new LookCertificateValidationOptions { TrustRoots = roots, ExpectedServerName = sni };
    Directory.CreateDirectory(outDirectory);
    string rawDirectory = Path.Combine(outDirectory, "raw");
    string traceDirectory = Path.Combine(outDirectory, "traces");
    Directory.CreateDirectory(rawDirectory);
    Directory.CreateDirectory(traceDirectory);
    var files = new List<string>();
    var handshakes = new List<object>();
    var failures = new List<object>();
    for (int i = 0; i < count; i++)
    {
        try
        {
            QuicHandshakeResult result = QuicHandshakeClient.Connect(host, port, options, timeoutMs);
            string rawFile = Path.Combine(rawDirectory, "candidate-" + i + ".jsonl");
            CaptureFile.Save(rawFile, result.FirstFlightCapture.ToList());
            string traceFile = Path.Combine(traceDirectory, "trace-" + i + ".jsonl");
            CaptureFile.Save(traceFile, result.Trace.ToList());
            files.Add(rawFile);
            DecodedFirstFlight decoded = QuicInitialCaptureDecoder.Decode(result.FirstFlightCapture);
            LookSampleEvaluation sampleEvaluation = LookInvariantOracle.EvaluateSample(decoded, sni);
            handshakes.Add(new
            {
                index = i,
                rawFile = Path.GetFileName(rawFile),
                traceFile = Path.GetFileName(traceFile),
                rawSha256 = ComputeFileSha256(rawFile),
                handshakeMilliseconds = result.HandshakeMilliseconds,
                cipherSuite = "0x" + result.CipherSuiteId.ToString("x4"),
                cipherSuiteName = result.CipherSuiteName,
                keyShareGroup = "0x" + result.KeyShareGroup.ToString("x4"),
                serverCertificate = result.ServerCertificate,
                destinationConnectionId = Convert.ToHexString(result.DestinationConnectionId).ToLowerInvariant(),
                serverConnectionId = Convert.ToHexString(result.ServerConnectionId).ToLowerInvariant(),
                serverInitialPackets = result.ServerInitialPackets,
                serverHandshakePackets = result.ServerHandshakePackets,
                serverApplicationPackets = result.ServerApplicationPackets,
                clientInitialPackets = result.ClientInitialPackets,
                clientHandshakePackets = result.ClientHandshakePackets,
                clientInitialAcknowledged = result.ClientInitialAcknowledged,
                clientFinishedSent = result.ClientFinishedSent,
                handshakeDoneReceived = result.HandshakeDoneReceived,
                firstFlightDatagramLengths = result.FirstFlightDatagrams.Select(datagram => datagram.Length).ToArray(),
                firstFlightEvaluation = sampleEvaluation,
                traceDatagramCount = result.Trace.Count,
            });
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            IReadOnlyList<CaptureDatagram>? trace = ex is QuicHandshakeException handshakeException ? handshakeException.Trace : null;
            string? failureTraceFile = null;
            if (trace is not null)
            {
                failureTraceFile = Path.Combine(traceDirectory, "failure-" + i + ".jsonl");
                CaptureFile.Save(failureTraceFile, trace.ToList());
            }
            failures.Add(new
            {
                index = i,
                error = ex.Message,
                errorType = ex.GetType().Name,
                innerError = ex.InnerException?.Message,
                traceFile = failureTraceFile is null ? null : Path.GetFileName(failureTraceFile),
                traceDatagramCount = trace?.Count ?? 0,
            });
        }
    }
    LookCaptureEvaluationReport candidate = LookCaptureEvaluator.CheckFiles(files, sni);
    ReferenceEvidenceReport? u2 = hasReports ? ReferenceEvidenceVerifier.Verify(reports!, evidence!) : null;
    var rawCaptures = files.Select(path => new { file = Path.GetFileName(path), bytes = new FileInfo(path).Length, sha256 = ComputeFileSha256(path) }).ToArray();
    var (probeBinaryName, probeBinarySha256) = GetProbeBinaryIdentity();
    bool passed = failures.Count == 0 && candidate.Passed && (u2 is null || u2.Passed);
    var report = new
    {
        passed,
        generatedAtUtc = DateTimeOffset.UtcNow.ToString("O"),
        sourceCommit = GetSourceCommit(),
        sourceDirty = GetSourceDirty(),
        sourceState = GetSourceState(),
        probeBinaryName,
        probeBinarySha256,
        captureMode = "real-quic-handshake",
        realQuicHandshake = true,
        host,
        port,
        sni,
        timeoutMilliseconds = timeoutMs,
        sampleCount = count,
        completedHandshakes = handshakes.Count,
        rawDirectory = Path.GetFullPath(rawDirectory),
        traceDirectory = Path.GetFullPath(traceDirectory),
        rawCaptures,
        candidateCaptures = candidate,
        u2Reference = u2,
        u2ReferenceChecked = u2 is not null,
        handshakes = handshakes.ToArray(),
        failures = failures.ToArray(),
    };
    string json = JsonSerializer.Serialize(report, jsonOptions);
    File.WriteAllText(Path.Combine(outDirectory, "handshake-proof.json"), json);
    WriteJsonOutput(json, args);
    return passed ? 0 : 1;
}

static void EnsureParentDirectory(string path)
{
    string? directory = Path.GetDirectoryName(Path.GetFullPath(path));
    if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
}

static string GetSni(string[] args) => TryGetOption(args, "--sni", out string? sni) ? sni : "localhost";

static string GetSourceCommit()
{
    string? metadata = Assembly.GetEntryAssembly()?.GetCustomAttributes<AssemblyMetadataAttribute>()
        .FirstOrDefault(attribute => attribute.Key == "SourceCommit")?.Value?.Trim();
    if (!string.IsNullOrEmpty(metadata)) return metadata;
    string? env = Environment.GetEnvironmentVariable("TSUBASHARP_SOURCE_COMMIT")?.Trim();
    return string.IsNullOrEmpty(env) ? "unknown" : env;
}

static string GetSourceDirty() => GetAssemblyMetadata("SourceDirty", "unknown");

static string GetSourceState() => GetAssemblyMetadata("SourceState", "unknown");

static string GetAssemblyMetadata(string key, string fallback)
{
    string? value = Assembly.GetEntryAssembly()?.GetCustomAttributes<AssemblyMetadataAttribute>()
        .FirstOrDefault(attribute => attribute.Key == key)?.Value?.Trim();
    return string.IsNullOrEmpty(value) ? fallback : value;
}

static (string Name, string Sha256) GetProbeBinaryIdentity()
{
    string location = Assembly.GetEntryAssembly()!.Location;
    return (Path.GetFileName(location), ComputeFileSha256(location));
}

static string ComputeFileSha256(string path)
{
    using FileStream stream = File.OpenRead(path);
    return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
}

static void WriteJsonOutput(string json, string[] args)
{
    if (TryGetOption(args, "--json-out", out string? jsonOut))
    {
        string? directory = Path.GetDirectoryName(Path.GetFullPath(jsonOut));
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(jsonOut, json);
    }
    Console.WriteLine(json);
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
    Console.WriteLine("  check-captures --dir <captures-dir> [--sni <look-name>] [--json-out <file>]");
    Console.WriteLine("  m1-proof --out <output-dir> [--count 6] [--sni <look-name>] [--reports <reports-dir> --evidence <u2-invariants-run-dir>]");
    Console.WriteLine("  m2-handshake --port <udp-port> --root <trust-root.pem> [--host 127.0.0.1] [--sni <look-name>] [--timeout-ms 15000] [--trace-out <trace.jsonl>] [--json-out <file>]");
    Console.WriteLine("  m2-proof --out <output-dir> --port <udp-port> --root <trust-root.pem> [--host 127.0.0.1] [--sni <look-name>] [--count 6] [--timeout-ms 15000] [--reports <reports-dir> --evidence <u2-invariants-run-dir>]");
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
