using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// Marks an opt-in integration test that drives the real Pebble test CA. The Pebble and
/// pebble-challtestsrv v2.10.3 executables are supplied by the test runner through
/// TSUBASA_PEBBLE_EXE and TSUBASA_CHALLTESTSRV_EXE. Nothing here is a product dependency and no
/// real CA, DNS, or remote host is contacted: all listeners bind loopback and use example.com
/// names resolved by the local challenge test server.
/// </summary>
internal sealed class PebbleFactAttribute : FactAttribute
{
    public PebbleFactAttribute()
    {
        string? unavailable = PebbleTestEnvironment.GetAvailabilityError();
        if (unavailable is not null)
        {
            Skip = unavailable;
        }
    }
}

/// <summary>
/// Owns a Pebble test CA process and a pebble-challtestsrv process for one test. Both are
/// stopped and their synthetic runtime directory is removed on disposal. The ACME API uses a
/// freshly generated localhost TLS certificate pinned by thumbprint; Pebble's throwaway CA root
/// is passed explicitly to the certificate validator and never installed in an OS trust store.
/// </summary>
internal sealed class PebbleTestEnvironment : IAsyncDisposable
{
    public const string PebbleExecutableVariable = "TSUBASA_PEBBLE_EXE";
    public const string ChallengeServerExecutableVariable = "TSUBASA_CHALLTESTSRV_EXE";

    private readonly HttpClient _http;
    private string _workDirectory = string.Empty;
    private ProcessCapture? _pebble;
    private ProcessCapture? _challengeServer;
    private X509Certificate2? _rootCertificate;
    private string _serverCertificateThumbprint = string.Empty;
    private Uri _challengeManagementUri = null!;
    private int _dnsPort;

    private PebbleTestEnvironment()
    {
        HttpClientHandler handler = new()
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = static (_, certificate, _, _) => false,
        };
        // The static lambda above is replaced immediately so the callback can read the pinned
        // thumbprint field assigned for this instance.
        handler.ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
            certificate is not null &&
            string.Equals(certificate.Thumbprint, _serverCertificateThumbprint, StringComparison.OrdinalIgnoreCase);
        _http = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("TsubasaSharp.Acme.PebbleTests/0.1");
    }

    public Uri DirectoryUrl { get; private set; } = null!;

    public HttpClient HttpClient => _http;

    public X509Certificate2 RootCertificate => _rootCertificate ?? throw new InvalidOperationException("The environment has not started.");

    public IPEndPoint ChallengeDnsEndpoint => new(IPAddress.Loopback, _dnsPort);

    public static string? GetAvailabilityError()
    {
        string? pebble = Environment.GetEnvironmentVariable(PebbleExecutableVariable);
        string? challengeServer = Environment.GetEnvironmentVariable(ChallengeServerExecutableVariable);
        if (string.IsNullOrWhiteSpace(pebble) || !File.Exists(pebble))
        {
            return $"Opt-in Pebble test requires {PebbleExecutableVariable} to point at pebble.exe (v2.10.3).";
        }

        if (string.IsNullOrWhiteSpace(challengeServer) || !File.Exists(challengeServer))
        {
            return $"Opt-in Pebble test requires {ChallengeServerExecutableVariable} to point at pebble-challtestsrv.exe (v2.10.3).";
        }

        return null;
    }

    public static int FindFreePort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    /// <summary>
    /// Starts a fresh isolated CA. httpPort and tlsPort must be the ports on which the caller
    /// already listens for the challenge type under test; Pebble connects to them at loopback.
    /// </summary>
    public static async Task<PebbleTestEnvironment> StartAsync(int httpPort, int tlsPort, CancellationToken cancellationToken = default)
    {
        string? unavailable = GetAvailabilityError();
        if (unavailable is not null)
        {
            throw new InvalidOperationException(unavailable);
        }

        if (httpPort is < 1 or > 65535 || tlsPort is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(httpPort), "Test validation ports must be concrete TCP ports.");
        }

        PebbleTestEnvironment environment = new();
        try
        {
            await environment.StartCoreAsync(httpPort, tlsPort, cancellationToken);
            return environment;
        }
        catch
        {
            await environment.DisposeAsync();
            throw;
        }
    }

    private async Task StartCoreAsync(int httpPort, int tlsPort, CancellationToken cancellationToken)
    {
        _workDirectory = Path.Combine(AppContext.BaseDirectory, "pebble-runtime", "run-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_workDirectory);

        string serverCertificatePath = Path.Combine(_workDirectory, "acme-endpoint-cert.pem");
        string serverKeyPath = Path.Combine(_workDirectory, "acme-endpoint-key.pem");
        WriteSyntheticEndpointCertificate(serverCertificatePath, serverKeyPath);

        _dnsPort = FindFreePort();
        int challengeManagementPort = FindFreePort();
        _challengeManagementUri = new Uri($"http://127.0.0.1:{challengeManagementPort}/");

        ProcessStartInfo challengeInfo = new()
        {
            FileName = Environment.GetEnvironmentVariable(ChallengeServerExecutableVariable)!,
            WorkingDirectory = _workDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        AddArguments(challengeInfo,
            "-defaultIPv4", "127.0.0.1",
            "-defaultIPv6", "",
            "-dnsserver", $"127.0.0.1:{_dnsPort}",
            "-management", $"127.0.0.1:{challengeManagementPort}",
            "-http01", "",
            "-https01", "",
            "-tlsalpn01", "");
        _challengeServer = new ProcessCapture("pebble-challtestsrv", challengeInfo);
        await WaitForHttpAsync(_challengeManagementUri, requireSuccess: false, "pebble-challtestsrv management", _challengeServer, cancellationToken);

        int acmePort = FindFreePort();
        int pebbleManagementPort = FindFreePort();
        string configPath = Path.Combine(_workDirectory, "pebble-config.json");
        var config = new
        {
            pebble = new
            {
                listenAddress = $"127.0.0.1:{acmePort}",
                managementListenAddress = $"127.0.0.1:{pebbleManagementPort}",
                certificate = serverCertificatePath,
                privateKey = serverKeyPath,
                httpPort,
                tlsPort,
                ocspResponderURL = "",
                externalAccountBindingRequired = false,
                domainBlocklist = Array.Empty<string>(),
                retryAfter = new { authz = 1, order = 1 },
                keyAlgorithm = "ecdsa",
                profiles = new Dictionary<string, object>
                {
                    ["default"] = new { description = "Local test profile", validityPeriod = 7776000 },
                    ["shortlived"] = new { description = "Local short test profile", validityPeriod = 518400 },
                },
            },
        };
        await File.WriteAllTextAsync(configPath, JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true }), cancellationToken);

        ProcessStartInfo pebbleInfo = new()
        {
            FileName = Environment.GetEnvironmentVariable(PebbleExecutableVariable)!,
            WorkingDirectory = _workDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        AddArguments(pebbleInfo, "-config", configPath, "-dnsserver", $"127.0.0.1:{_dnsPort}");
        pebbleInfo.Environment["PEBBLE_VA_NOSLEEP"] = "1";
        pebbleInfo.Environment["PEBBLE_WFE_NONCEREJECT"] = "0";
        _pebble = new ProcessCapture("pebble", pebbleInfo);

        DirectoryUrl = new Uri($"https://127.0.0.1:{acmePort}/dir");
        await WaitForHttpAsync(DirectoryUrl, requireSuccess: true, "Pebble ACME directory", _pebble, cancellationToken);

        Uri rootUri = new($"https://127.0.0.1:{pebbleManagementPort}/roots/0");
        string rootPem = await GetStringWithRetryAsync(rootUri, "Pebble root certificate", _pebble, cancellationToken);
        _rootCertificate = X509Certificate2.CreateFromPem(rootPem);
    }

    private static void AddArguments(ProcessStartInfo info, params string[] arguments)
    {
        foreach (string argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }
    }

    private void WriteSyntheticEndpointCertificate(string certificatePath, string keyPath)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        SubjectAlternativeNameBuilder san = new();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(2));
        _serverCertificateThumbprint = certificate.Thumbprint;
        File.WriteAllText(certificatePath, certificate.ExportCertificatePem());
        File.WriteAllText(keyPath, key.ExportPkcs8PrivateKeyPem());
    }

    private async Task WaitForHttpAsync(Uri uri, bool requireSuccess, string label, ProcessCapture process, CancellationToken cancellationToken)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(20);
        Exception? lastError = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (process.HasExited)
            {
                throw new InvalidOperationException($"{label} process exited before becoming ready (code {process.ExitCode}). {process.Tail()}");
            }

            try
            {
                using HttpRequestMessage request = new(HttpMethod.Get, uri);
                using HttpResponseMessage response = await _http.SendAsync(request, cancellationToken);
                if (!requireSuccess || response.IsSuccessStatusCode)
                {
                    return;
                }

                string responseBody = await response.Content.ReadAsStringAsync(cancellationToken);
                lastError = new HttpRequestException($"{label} returned HTTP {(int)response.StatusCode}: {responseBody}");
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
            {
                lastError = ex;
            }

            await Task.Delay(75, cancellationToken);
        }

        throw new TimeoutException($"{label} did not become ready. {lastError?.Message} {process.Tail()}");
    }

    private async Task<string> GetStringWithRetryAsync(Uri uri, string label, ProcessCapture process, CancellationToken cancellationToken)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(15);
        Exception? lastError = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (process.HasExited)
            {
                throw new InvalidOperationException($"{label} failed because the process exited (code {process.ExitCode}). {process.Tail()}");
            }

            try
            {
                using HttpResponseMessage response = await _http.GetAsync(uri, cancellationToken);
                if (response.IsSuccessStatusCode)
                {
                    return await response.Content.ReadAsStringAsync(cancellationToken);
                }

                lastError = new HttpRequestException($"{label} returned HTTP {(int)response.StatusCode}.");
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
            {
                lastError = ex;
            }

            await Task.Delay(75, cancellationToken);
        }

        throw new TimeoutException($"{label} was not readable. {lastError?.Message} {process.Tail()}");
    }

    /// <summary>Publishes a TXT answer to the local challenge-test DNS server only.</summary>
    public Task SetTxtAsync(string recordName, string value, CancellationToken cancellationToken = default)
    {
        return PostChallengeManagementAsync("set-txt", new { host = AbsoluteDnsName(recordName), value }, cancellationToken);
    }

    /// <summary>Removes a TXT answer from the local challenge-test DNS server only.</summary>
    public Task ClearTxtAsync(string recordName, CancellationToken cancellationToken = default)
    {
        return PostChallengeManagementAsync("clear-txt", new { host = AbsoluteDnsName(recordName) }, cancellationToken);
    }

    private static string AbsoluteDnsName(string recordName)
    {
        string name = recordName.Trim();
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("A record name is required.", nameof(recordName));
        }

        return name.EndsWith('.') ? name : name + ".";
    }

    private async Task PostChallengeManagementAsync(string path, object payload, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, new Uri(_challengeManagementUri, path))
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json"),
        };
        using HttpResponseMessage response = await _http.SendAsync(request, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"pebble-challtestsrv {path} returned HTTP {(int)response.StatusCode}.");
        }
    }

    public async ValueTask DisposeAsync()
    {
        _pebble?.Dispose();
        _challengeServer?.Dispose();
        _rootCertificate?.Dispose();
        _http.Dispose();
        if (!string.IsNullOrEmpty(_workDirectory))
        {
            try
            {
                if (Directory.Exists(_workDirectory))
                {
                    Directory.Delete(_workDirectory, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        await ValueTask.CompletedTask;
    }

    private sealed class ProcessCapture : IDisposable
    {
        private readonly Process _process;
        private readonly StringBuilder _stdout = new();
        private readonly StringBuilder _stderr = new();
        private readonly object _logGate = new();
        private readonly string _label;
        private bool _disposed;

        public ProcessCapture(string label, ProcessStartInfo info)
        {
            _label = label;
            _process = new Process { StartInfo = info, EnableRaisingEvents = true };
            _process.OutputDataReceived += (_, eventArgs) => Append(_stdout, eventArgs.Data);
            _process.ErrorDataReceived += (_, eventArgs) => Append(_stderr, eventArgs.Data);
            if (!_process.Start())
            {
                throw new InvalidOperationException($"Could not start {label}.");
            }

            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();
        }

        public bool HasExited
        {
            get
            {
                try
                {
                    return _process.HasExited;
                }
                catch (InvalidOperationException)
                {
                    return true;
                }
            }
        }

        public int ExitCode => _process.ExitCode;

        private void Append(StringBuilder builder, string? line)
        {
            if (line is null || builder.Length > 32_000)
            {
                return;
            }

            lock (_logGate)
            {
                builder.AppendLine(line);
            }
        }

        public string Tail(int maxCharacters = 4000)
        {
            lock (_logGate)
            {
                string combined = _label + " output: " + _stdout + " " + _label + " errors: " + _stderr;
                return combined.Length <= maxCharacters ? combined : combined[^maxCharacters..];
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                }
            }
            catch (InvalidOperationException)
            {
            }
            catch (System.ComponentModel.Win32Exception)
            {
            }

            try
            {
                _process.WaitForExit(5000);
            }
            catch (InvalidOperationException)
            {
            }

            _process.Dispose();
        }
    }
}
