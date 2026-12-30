using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Config;

namespace TsubasaSharp.ServerHost.Tests;

/// <summary>Builders for explicit schema-v1 server documents used only by synthetic tests.</summary>
internal static class HostConfigJson
{
    public const string Domain = "cover.example";
    public const string BrandName = "Cover Host Test";

    public static JsonObject SelfSigned(
        bool acknowledgeRisk = true,
        int port = 18443,
        string bind = "127.0.0.1",
        string mode = "welcome",
        string? brandName = BrandName,
        string? staticRoot = null,
        string? upstreamUrl = null)
    {
        return new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray { Domain },
            ["listeners"] = new JsonArray
            {
                new JsonObject { ["id"] = "primary", ["bind"] = bind, ["port"] = port },
            },
            ["certificate"] = new JsonObject { ["kind"] = "selfSigned", ["acknowledgeRisk"] = acknowledgeRisk },
            ["cover"] = Cover(mode, brandName, staticRoot, upstreamUrl),
        };
    }

    public static JsonObject Cover(
        string mode, string? brandName = BrandName, string? staticRoot = null, string? upstreamUrl = null)
    {
        var cover = new JsonObject { ["mode"] = mode };
        switch (mode)
        {
            case "welcome":
            {
                var welcome = new JsonObject();
                if (brandName is not null) welcome["brandName"] = brandName;
                cover["welcome"] = welcome;
                break;
            }
            case "static":
                cover["static"] = new JsonObject
                {
                    ["rootDirectory"] = staticRoot ?? throw new ArgumentException("staticRoot is required.", nameof(staticRoot)),
                };
                break;
            case "mirror":
                cover["mirror"] = new JsonObject { ["upstreamUrl"] = upstreamUrl ?? "https://origin.example/" };
                break;
            default:
                throw new ArgumentException("Unknown cover mode.", nameof(mode));
        }
        return cover;
    }

    public static JsonObject PathReference(string path) => new() { ["path"] = path };

    public static JsonObject SecretReference(JsonObject value) => new() { ["secret"] = value };

    public static JsonObject Secret(string kind, string name) => new() { ["kind"] = kind, ["name"] = name };

    public static JsonObject ManualPem(JsonObject certificate, JsonObject privateKey, JsonObject? password = null)
    {
        var value = new JsonObject { ["kind"] = "manualPem", ["certificate"] = certificate, ["privateKey"] = privateKey };
        if (password is not null) value["privateKeyPassword"] = password;
        return value;
    }

    public static JsonObject ManualPfx(JsonObject file, JsonObject? password = null)
    {
        var value = new JsonObject { ["kind"] = "manualPfx", ["file"] = file };
        if (password is not null) value["password"] = password;
        return value;
    }


    public static JsonObject Acme(JsonObject account) => new()
    {
        ["kind"] = "acme",
        ["account"] = account,
        ["directoryUrl"] = "https://acme.invalid/acme/directory",
        ["termsOfServiceAgreed"] = true,
        ["allowIssuance"] = true,
        ["stateDirectory"] = Path.Combine(Path.GetTempPath(), "tsubasa-acme-tests", "state"),
        ["challenges"] = new JsonObject { ["http01"] = new JsonObject { ["bind"] = "127.0.0.1", ["port"] = 5002 } },
        ["renewal"] = new JsonObject { ["checkIntervalSeconds"] = 3600 },
    };


    public static JsonObject WithCertificate(JsonObject document, JsonObject certificate)
    {
        document["certificate"] = certificate;
        return document;
    }

    public static ServerConfig Parse(JsonObject document)
    {
        var result = ConfigCodec.ParseServer(document.ToJsonString());
        Assert.True(result.IsValid, string.Join("; ", result.Diagnostics.Select(diagnostic => diagnostic.ToString())));
        return result.GetDocumentOrThrow();
    }

    public static string Write(TestDirectory directory, JsonObject document, string relativePath = "server.json")
        => directory.WriteText(relativePath, document.ToJsonString());

    public static string Describe(IEnumerable<HostDiagnostic> diagnostics)
        => string.Join(" | ", diagnostics.Select(diagnostic => diagnostic.Code + " " + diagnostic.Path + ": " + diagnostic.Message));
}

/// <summary>Writes synthetic leaf/chain PEM, encrypted-key and PKCS#12 fixtures at runtime.</summary>
internal sealed record TestPkiFiles(string CertificatePath, string KeyPath, string PfxPath);

internal static class TestPkiFilesFactory
{
    public static TestPkiFiles Write(
        TestDirectory directory,
        TestCertificateAuthority authority,
        IssuedTestCertificate leaf,
        string? pemPassword = null,
        string? pfxPassword = null,
        string prefix = "cover")
    {
        var certificatePem = leaf.CertificatePem.TrimEnd() + "\n"
            + authority.Certificate.ExportCertificatePem().TrimEnd() + "\n";
        var certificatePath = directory.WriteText(prefix + ".pem", certificatePem);
        var keyContent = pemPassword is null ? leaf.PrivateKeyPem : leaf.ExportEncryptedPrivateKeyPem(pemPassword);
        var keyPath = directory.WriteText(prefix + "-key.pem", keyContent);
        var pfxPath = directory.WriteBytes(
            prefix + ".pfx", TestCertificates.ExportPfx(leaf.Certificate, [authority.Certificate], pfxPassword));
        return new TestPkiFiles(certificatePath, keyPath, pfxPath);
    }
}

/// <summary>Counting provider seam; handler is invoked for every call and may deliberately throw.</summary>
internal sealed class StubCertificateMaterialProvider : ICertificateMaterialProvider
{
    private readonly Func<CertificateMaterialRequest, CertificateMaterialResult> _handler;

    public StubCertificateMaterialProvider(Func<CertificateMaterialRequest, CertificateMaterialResult> handler)
    {
        _handler = handler;
    }

    public int Calls { get; private set; }
    public CertificateMaterialRequest? LastRequest { get; private set; }

    public ValueTask<CertificateMaterialResult> CreateAsync(
        CertificateMaterialRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Calls++;
        LastRequest = request;
        return ValueTask.FromResult(_handler(request));
    }
}

internal sealed record HostProcessOutcome(int ExitCode, string StandardOutput, string StandardError);

/// <summary>Starts the actual host assembly as a child process and observes its public streams.</summary>
internal static class HostProcess
{
    private static readonly Lazy<(string Assembly, string Root)> Location = new(Find);

    public static void WaitUntilPortCanBindAsync(int port, TimeSpan? timeout = null)
    {
        WaitUntilCanBind(() =>
        {
            using var probe = new TcpListener(IPAddress.Loopback, port);
            probe.Start();
            probe.Stop();
        }, timeout);
    }

    public static void WaitUntilUdpPortCanBindAsync(int port, TimeSpan? timeout = null)
    {
        // Linux MsQuic signals listener stop before the epoll datapath processes the queued
        // socket shutdown, so a disposed host's UDP port can remain briefly bound.
        WaitUntilCanBind(() =>
        {
            using var probe = new UdpClient();
            probe.Client.ExclusiveAddressUse = true;
            probe.Client.Bind(new IPEndPoint(IPAddress.Loopback, port));
        }, timeout);
    }

    private static void WaitUntilCanBind(Action bind, TimeSpan? timeout)
    {
        var limit = timeout ?? TimeSpan.FromSeconds(10);
        var watch = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                bind();
                return;
            }
            catch (SocketException) when (watch.Elapsed < limit)
            {
                Thread.Sleep(50);
            }
        }
    }

    public static int FindFreeLoopbackPort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    public static Process Start(IReadOnlyList<string> arguments, IReadOnlyDictionary<string, string>? environment = null)
    {
        var info = new ProcessStartInfo
        {
            FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } hostPath ? hostPath : "dotnet",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Location.Value.Root,
            CreateNoWindow = true,
        };
        info.ArgumentList.Add(Location.Value.Assembly);
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        if (environment is not null)
            foreach (var pair in environment) info.Environment[pair.Key] = pair.Value;
        return Process.Start(info) ?? throw new InvalidOperationException("The host process could not be started.");
    }

    public static async Task<HostProcessOutcome> RunAsync(
        IReadOnlyList<string> arguments,
        IReadOnlyDictionary<string, string>? environment = null,
        TimeSpan? timeout = null)
    {
        using var process = Start(arguments, environment);
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var cancellation = new CancellationTokenSource(timeout ?? TimeSpan.FromSeconds(45));
        try
        {
            await process.WaitForExitAsync(cancellation.Token);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            await process.WaitForExitAsync();
            throw new TimeoutException("The host process did not exit in time.");
        }
        return new HostProcessOutcome(process.ExitCode, await stdout, await stderr);
    }

    public static async Task<string> ReadLineAsync(StreamReader reader, TimeSpan timeout)
    {
        using var cancellation = new CancellationTokenSource(timeout);
        try
        {
            return await reader.ReadLineAsync(cancellation.Token)
                ?? throw new EndOfStreamException("The host process closed its output before the expected line.");
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException("Timed out waiting for a host process output line.");
        }
    }

    public static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string failureMessage)
    {
        var watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.Elapsed > timeout) throw new TimeoutException(failureMessage);
            await Task.Delay(25);
        }
    }

    private static (string Assembly, string Root) Find()
    {
        var baseDirectory = new DirectoryInfo(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory));
        // Self-contained test builds place output under <tfm>/<rid>; the host assembly stays under <tfm>.
        var tfmDirectory = baseDirectory;
        while (!tfmDirectory.Name.StartsWith("net", StringComparison.Ordinal))
            tfmDirectory = tfmDirectory.Parent ?? throw new DirectoryNotFoundException("The test output target-framework directory is missing.");
        var tfm = tfmDirectory.Name;
        var configuration = tfmDirectory.Parent?.Name
            ?? throw new DirectoryNotFoundException("The test output configuration directory is missing.");
        var cursor = new DirectoryInfo(baseDirectory.FullName);
        while (cursor is not null && !File.Exists(Path.Combine(cursor.FullName, "TsubasaSharp.slnx")))
            cursor = cursor.Parent;
        var root = cursor?.FullName ?? throw new DirectoryNotFoundException("The repository root could not be located.");
        var assembly = Path.Combine(root, "src", "TsubasaSharp.ServerHost", "bin", configuration, tfm,
            "TsubasaSharp.ServerHost.dll");
        if (!File.Exists(assembly)) throw new FileNotFoundException("The built host assembly was not found.", assembly);
        return (assembly, root);
    }
}

/// <summary>Synchronized in-memory text writer for in-process CLI tests.</summary>
internal sealed class CapturingTextWriter : TextWriter
{
    private readonly object _gate = new();
    private readonly StringBuilder _builder = new();

    public override Encoding Encoding => Encoding.UTF8;

    public string Text
    {
        get { lock (_gate) { return _builder.ToString(); } }
    }

    public override void Flush() { }

    public override void Write(char value)
    {
        lock (_gate) { _builder.Append(value); }
    }

    public override void Write(string? value)
    {
        if (value is null) return;
        lock (_gate) { _builder.Append(value); }
    }

    public override void WriteLine()
    {
        lock (_gate) { _builder.Append(Environment.NewLine); }
    }

    public override void WriteLine(string? value)
    {
        lock (_gate) { _builder.Append(value).Append(Environment.NewLine); }
    }
}
