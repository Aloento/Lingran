using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using TsubasaSharp.Session;

namespace TsubasaSharp.H3Client;

/// <summary>Owns one live helper process and its one-shot stdio configuration exchange.</summary>
internal sealed class H3HelperSession : IDisposable
{
    private const int TLS13 = 0x0304;
    private readonly Process _process;
    private readonly byte[] _ipcKey = RandomNumberGenerator.GetBytes(32);

    private H3HelperSession(Process process)
    {
        _process = process;
        // The local IPC carries one bounded authenticated frame per datagram. A 64 KiB buffer amortizes
        // the many small pipe reads and lets the helper's bounded egress queue drain promptly.
        Input = new BufferedStream(process.StandardInput.BaseStream, 64 * 1024);
        Output = new BufferedStream(process.StandardOutput.BaseStream, 64 * 1024);
        _ = process.StandardError.BaseStream.CopyToAsync(Stream.Null).ContinueWith(
            static task => _ = task.Exception,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    public Stream Input { get; }

    public Stream Output { get; }

    public H3ReadyDto Ready { get; private set; } = new();

    internal string IpcKeyEncoded
    {
        get
        {
            string standard = Convert.ToBase64String(_ipcKey);
            return standard.TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
    }

    internal ValueTask<H3ClientWire.Frame> ReadFrameAsync(int maxPayload, CancellationToken cancellationToken) =>
        H3ClientWire.ReadFrameAsync(Output, _ipcKey, maxPayload, cancellationToken);

    internal ValueTask WriteFrameAsync(byte type, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken) =>
        H3ClientWire.WriteFrameAsync(Input, _ipcKey, type, payload, cancellationToken);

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

    internal int ProcessId => _process.Id;

    public static async ValueTask<H3HelperSession> ConnectAsync(H3ClientSettings settings, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Process? process = null;
        H3HelperSession? session = null;
        using var startupCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        startupCts.CancelAfter(settings.StartupTimeoutMs);
        try
        {
            if (!File.Exists(settings.HelperExecutablePath))
            {
                throw new Ts1CarrierConnectException(
                    Ts1CarrierConnectFailure.Unavailable,
                    "The configured HTTP/3 helper executable does not exist.");
            }
            ProcessStartInfo startInfo = new()
            {
                FileName = settings.HelperExecutablePath,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            process = new Process { StartInfo = startInfo };
            try
            {
                if (!process.Start())
                {
                    throw new Ts1CarrierConnectException(
                        Ts1CarrierConnectFailure.Unavailable,
                        "The configured HTTP/3 helper could not be started.");
                }
            }
            catch (Win32Exception exception)
            {
                throw new Ts1CarrierConnectException(
                    Ts1CarrierConnectFailure.Unavailable,
                    "The configured HTTP/3 helper could not be started.",
                    exception);
            }
            session = new H3HelperSession(process);
            process = null;

            byte[] hello = JsonSerializer.SerializeToUtf8Bytes(
                new H3HelloDto
                {
                    IpcKey = session.IpcKeyEncoded,
                    Endpoint = settings.Endpoint.AbsoluteUri,
                    ServerName = settings.ServerName,
                    BearerToken = settings.BearerToken,
                    TrustRootsPem = settings.TrustRootsPem,
                    MaxPacketSize = settings.MaxPacketSize,
                    InitialPacketSize = settings.QuicInitialPacketSize,
                    HandshakeTimeoutMs = settings.HandshakeTimeoutMs,
                    IdleTimeoutMs = settings.IdleTimeoutMs,
                    KeepAliveMs = settings.KeepAliveMs,
                    SettingsTimeoutMs = settings.SettingsTimeoutMs,
                },
                H3ClientWire.JsonOptions);
            try
            {
                await H3ClientWire.WriteFrameAsync(session.Input, null, H3ClientWire.FrameHello, hello, startupCts.Token).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hello);
            }

            H3ClientWire.Frame frame = await session
                .ReadFrameAsync(H3ClientWire.MaxControlPayload, startupCts.Token)
                .ConfigureAwait(false);
            if (frame.Type == H3ClientWire.FrameError)
            {
                H3ErrorDto? error = JsonSerializer.Deserialize<H3ErrorDto>(frame.Payload, H3ClientWire.JsonOptions);
                throw Classify(error);
            }
            if (frame.Type != H3ClientWire.FrameReady)
            {
                throw new Ts1CarrierConnectException(
                    Ts1CarrierConnectFailure.SecurityPolicy,
                    "The HTTP/3 helper returned an unexpected startup frame instead of a transport attestation.");
            }
            H3ReadyDto? ready = JsonSerializer.Deserialize<H3ReadyDto>(frame.Payload, H3ClientWire.JsonOptions);
            if (ready is null)
            {
                throw new Ts1CarrierConnectException(
                    Ts1CarrierConnectFailure.SecurityPolicy,
                    "The HTTP/3 helper returned an empty transport attestation.");
            }
            ValidateReady(ready, settings);
            session.Ready = ready;
            return session;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            await ForceStopAsync(session, process).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.Unavailable,
                "The HTTP/3 helper did not complete startup within the configured timeout.");
        }
        catch (OperationCanceledException)
        {
            await ForceStopAsync(session, process).ConfigureAwait(false);
            throw;
        }
        catch (Ts1CarrierConnectException)
        {
            await ForceStopAsync(session, process).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception) when (exception is IOException or EndOfStreamException or InvalidDataException or JsonException)
        {
            await ForceStopAsync(session, process).ConfigureAwait(false);
            throw new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.Unavailable,
                "The HTTP/3 helper failed during startup or closed its standard stream.",
                exception);
        }
        catch
        {
            await ForceStopAsync(session, process).ConfigureAwait(false);
            throw;
        }
    }

    public void CloseInput()
    {
        try
        {
            Input.Dispose();
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException)
        {
        }
    }

    public async ValueTask WaitForExitAsync(TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            await _process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (InvalidOperationException)
        {
        }
    }

    public void Kill()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException or Win32Exception or NotSupportedException)
        {
        }
    }

    public void Dispose()
    {
        try
        {
            Input.Dispose();
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException)
        {
        }
        try
        {
            Output.Dispose();
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException)
        {
        }
        CryptographicOperations.ZeroMemory(_ipcKey);
        _process.Dispose();
    }

    private static void ValidateReady(H3ReadyDto ready, H3ClientSettings settings)
    {
        int requiredCapability = H3ClientOptions.GetDatagramPayloadCapability(settings.QuicInitialPacketSize);
        bool valid =
            ready.TLSVersion == TLS13 &&
            string.Equals(ready.ALPN, "h3", StringComparison.Ordinal) &&
            ready.QUICVersion == 1 &&
            !ready.DidResume &&
            !ready.Used0Rtt &&
            ready.RemoteDatagrams &&
            ready.LocalDatagrams &&
            ready.ExtendedConnect &&
            ready.MaxPacketSize == settings.MaxPacketSize &&
            ready.DatagramPayloadCap == requiredCapability;
        if (!valid)
        {
            throw new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.SecurityPolicy,
                "The HTTP/3 helper did not attest TLS 1.3 with ALPN h3, QUIC v1, RFC 9221/9297 datagrams, extended CONNECT ts1, no resumption and no 0-RTT.");
        }
    }

    private static Ts1CarrierConnectException Classify(H3ErrorDto? error)
    {
        if (error is null)
        {
            return new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.Unavailable,
                "The HTTP/3 helper returned an unreadable startup error.");
        }
        Ts1CarrierConnectFailure failure = error.Kind switch
        {
            "authentication_failed" => Ts1CarrierConnectFailure.AuthenticationFailed,
            "security_policy" or "protocol_error" or "configuration_error" => Ts1CarrierConnectFailure.SecurityPolicy,
            _ => Ts1CarrierConnectFailure.Unavailable,
        };
        string detail = string.IsNullOrWhiteSpace(error.Message) ? error.Code : error.Message;
        if (detail.Length > 512)
        {
            detail = detail[..512];
        }
        return new Ts1CarrierConnectException(
            failure,
            $"The HTTP/3 helper refused the connection ({error.Kind}/{error.Code}): {detail}");
    }

    private static async ValueTask ForceStopAsync(H3HelperSession? session, Process? process)
    {
        if (session is not null)
        {
            session.Kill();
            await session.WaitForExitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
            session.Dispose();
        }
        if (process is not null)
        {
            try
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
            }
            catch (Exception exception) when (exception is InvalidOperationException or Win32Exception or NotSupportedException)
            {
            }
            await Task.Yield();
            process.Dispose();
        }
    }
}
