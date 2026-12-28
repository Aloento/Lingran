using System.Diagnostics;
using System.Globalization;
using System.Text.Json;

namespace TsubasaSharp.V1.H3Client.Tests;

internal sealed record H3HostReady(
    string Key,
    string Bearer,
    string Subject,
    string TokenId,
    string Introspection,
    string Fabric);

internal sealed class H3IntegrationHost : IAsyncDisposable
{
    private readonly Process _process;
    private readonly Task _stderrPump;
    private readonly SemaphoreSlim _commandGate = new(1, 1);
    private int _disposed;

    private H3IntegrationHost(Process process, Task stderrPump, H3HostReady ready)
    {
        _process = process;
        _stderrPump = stderrPump;
        Ready = ready;
    }

    public H3HostReady Ready { get; }

    public static async Task<H3IntegrationHost> StartAsync(
        string mode,
        int expectedMaxDatagramPayload,
        CancellationToken cancellationToken = default)
    {
        if (mode is not ("ts1" or "raw"))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        string hostDll = H3IntegrationEnvironment.Required(H3IntegrationEnvironment.HostVariable);
        string dotnet = H3IntegrationEnvironment.Required(H3IntegrationEnvironment.DotnetVariable);
        var startInfo = new ProcessStartInfo(dotnet)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add(hostDll);
        if (mode == "ts1") startInfo.ArgumentList.Add("ts1");
        startInfo.ArgumentList.Add(expectedMaxDatagramPayload.ToString(CultureInfo.InvariantCulture));
        var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException("The integration host did not start.");
        }

        Task stderrPump = H3ProcessUtilities.DrainAsync(process.StandardError);
        try
        {
            string? line = await H3ProcessUtilities.ReadLineAsync(
                process.StandardOutput, TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
            if (line is null)
            {
                throw new EndOfStreamException("The integration host exited before reporting readiness.");
            }

            H3HostReady? ready = JsonSerializer.Deserialize<H3HostReady>(line, H3ClientWire.JsonOptions);
            if (ready is null
                || string.IsNullOrWhiteSpace(ready.Key)
                || string.IsNullOrWhiteSpace(ready.Bearer)
                || string.IsNullOrWhiteSpace(ready.Introspection)
                || string.IsNullOrWhiteSpace(ready.Fabric))
            {
                throw new InvalidDataException("The integration host readiness line was invalid.");
            }

            return new H3IntegrationHost(process, stderrPump, ready);
        }
        catch
        {
            try
            {
                process.StandardInput.Close();
            }
            catch (InvalidOperationException)
            {
            }

            await H3ProcessUtilities.TerminateAsync(process, stderrPump).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<JsonElement> CommandAsync(string line, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _commandGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _process.StandardInput.WriteLineAsync(line.AsMemory(), cancellationToken).ConfigureAwait(false);
            await _process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
            string? response = await H3ProcessUtilities.ReadLineAsync(
                _process.StandardOutput, TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
            if (response is null)
            {
                throw new EndOfStreamException("The integration host exited while awaiting a command acknowledgement.");
            }

            using JsonDocument document = JsonDocument.Parse(response);
            return document.RootElement.Clone();
        }
        finally
        {
            _commandGate.Release();
        }
    }

    public async Task<bool> RevokeAsync(CancellationToken cancellationToken = default)
    {
        JsonElement ack = await CommandAsync("revoke", cancellationToken).ConfigureAwait(false);
        return ack.GetProperty("ok").GetBoolean();
    }

    public async Task<bool> InjectAsync(int bytes, CancellationToken cancellationToken = default)
    {
        JsonElement ack = await CommandAsync("inject " + bytes.ToString(CultureInfo.InvariantCulture), cancellationToken)
            .ConfigureAwait(false);
        return ack.GetProperty("ok").GetBoolean();
    }

    public async Task<string> IssueAsync(int lifetimeMs, CancellationToken cancellationToken = default)
    {
        JsonElement ack = await CommandAsync("issue " + lifetimeMs.ToString(CultureInfo.InvariantCulture), cancellationToken)
            .ConfigureAwait(false);
        if (!ack.GetProperty("ok").GetBoolean())
        {
            throw new InvalidOperationException("The integration host rejected the issue command.");
        }

        return ack.GetProperty("bearer").GetString()
            ?? throw new InvalidDataException("The integration host issue acknowledgement omitted the bearer.");
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _process.StandardInput.Close();
        }
        catch (InvalidOperationException)
        {
        }
        catch (IOException)
        {
        }

        await H3ProcessUtilities.TerminateAsync(_process, _stderrPump).ConfigureAwait(false);
        _commandGate.Dispose();
    }
}

internal sealed class H3EdgeProcess : IAsyncDisposable
{
    private readonly Process _process;
    private readonly Task _stderrPump;
    private readonly Task _stdoutPump;
    private int _disposed;

    private H3EdgeProcess(Process process, int port, Task stderrPump, Task stdoutPump)
    {
        _process = process;
        Port = port;
        _stderrPump = stderrPump;
        _stdoutPump = stdoutPump;
    }

    public int Port { get; }

    public Uri Endpoint => new("https://127.0.0.1:" + Port.ToString(CultureInfo.InvariantCulture) + "/api/stream");

    public static async Task<H3EdgeProcess> StartAsync(
        H3TestCertificate certificate,
        H3HostReady host,
        int maxDatagramPayload = 1200,
        int? listenPort = null,
        int maxLanes = 64,
        int? revalidateIntervalMs = null,
        CancellationToken cancellationToken = default)
    {
        string edge = H3IntegrationEnvironment.Required(H3IntegrationEnvironment.EdgeVariable);
        var startInfo = new ProcessStartInfo(edge)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.Environment["H3_EDGE_LOCAL_TRUST_KEY"] = host.Key;
        startInfo.ArgumentList.Add("-listen");
        startInfo.ArgumentList.Add(listenPort is int requested
            ? "127.0.0.1:" + requested.ToString(CultureInfo.InvariantCulture)
            : "127.0.0.1:0");
        startInfo.ArgumentList.Add("-cert");
        startInfo.ArgumentList.Add(certificate.CertificatePath);
        startInfo.ArgumentList.Add("-key");
        startInfo.ArgumentList.Add(certificate.PrivateKeyPath);
        startInfo.ArgumentList.Add("-origin");
        startInfo.ArgumentList.Add("http://127.0.0.1:9");
        startInfo.ArgumentList.Add("-introspect");
        startInfo.ArgumentList.Add(host.Introspection);
        startInfo.ArgumentList.Add("-fabric");
        startInfo.ArgumentList.Add(host.Fabric);
        startInfo.ArgumentList.Add("-max-datagram-payload");
        startInfo.ArgumentList.Add(maxDatagramPayload.ToString(CultureInfo.InvariantCulture));
        startInfo.ArgumentList.Add("-max-lanes");
        startInfo.ArgumentList.Add(maxLanes.ToString(CultureInfo.InvariantCulture));
        if (revalidateIntervalMs is int interval)
        {
            startInfo.ArgumentList.Add("-revalidate-interval");
            startInfo.ArgumentList.Add(interval.ToString(CultureInfo.InvariantCulture) + "ms");
        }

        var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException("The H3 edge did not start.");
        }

        var ready = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task stderrPump = PumpStderrAsync(process.StandardError, process, ready);
        Task stdoutPump = H3ProcessUtilities.DrainAsync(process.StandardOutput);
        try
        {
            int port = await ready.Task.WaitAsync(TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
            return new H3EdgeProcess(process, port, stderrPump, stdoutPump);
        }
        catch
        {
            await H3ProcessUtilities.TerminateAsync(process, stderrPump, stdoutPump).ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await H3ProcessUtilities.TerminateAsync(_process, _stderrPump, _stdoutPump).ConfigureAwait(false);
    }

    private static async Task PumpStderrAsync(
        StreamReader stderr,
        Process process,
        TaskCompletionSource<int> ready)
    {
        try
        {
            while (await stderr.ReadLineAsync().ConfigureAwait(false) is string line)
            {
                if (ready.Task.IsCompleted
                    || !line.Contains("h3-edge listening", StringComparison.Ordinal))
                {
                    continue;
                }

                int index = line.IndexOf("listen=", StringComparison.Ordinal);
                if (index < 0)
                {
                    continue;
                }

                ReadOnlySpan<char> tail = line.AsSpan(index + "listen=".Length);
                int end = 0;
                while (end < tail.Length && !char.IsWhiteSpace(tail[end]))
                {
                    end++;
                }

                string address = tail[..end].Trim('"').ToString();
                int colon = address.LastIndexOf(':');
                if (colon >= 0
                    && int.TryParse(address.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int port)
                    && port is > 0 and <= 65535)
                {
                    ready.TrySetResult(port);
                }
            }

            if (!ready.Task.IsCompleted)
            {
                ready.TrySetException(new EndOfStreamException("The H3 edge exited before reporting its listen address."));
            }
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException or InvalidOperationException)
        {
            ready.TrySetException(exception);
        }
    }
}
