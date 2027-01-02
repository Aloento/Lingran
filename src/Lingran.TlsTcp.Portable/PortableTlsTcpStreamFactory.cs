using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Lingran.TlsPortable;

namespace Lingran.TlsTcp.Portable;

/// <summary>
/// TLS-TCP backend over the pure-C# portable TLS 1.3 implementation (<see cref="PortableTls13"/>).
/// Used on platforms whose native TLS stack cannot negotiate TLS 1.3 (for example Windows 10 Schannel);
/// both peers still speak standard TLS 1.3 with the standard HTTPS ALPN <c>h2</c>. The returned stream owns the
/// transport (LeaveTransportOpen=false). Portable handshakes use their bounded default 10 s deadline and
/// are canceled by the caller token from TLS-TCP.
/// </summary>
public sealed class PortableTlsTcpStreamFactory : ITlsTcpStreamFactory
{
    /// <summary>Shared stateless instance of the portable backend.</summary>
    public static PortableTlsTcpStreamFactory Instance { get; } = new();

    /// <summary>
    /// Selects the default TLS-TCP (TLS-TCP) TLS backend for this host. On Linux the native OpenSSL 3 backend is preferred
    /// when its shared libraries are available (with kernel TLS enabled by default); other platforms use platform
    /// <see cref="SslStream"/> where native TLS 1.3 is available (Windows 11 / Server 2022+, modern macOS), otherwise
    /// this portable pure-C# TLS 1.3 backend. LINGRAN_TLS_TCP_TLS_BACKEND=platform|portable|openssl|auto overrides the
    /// selection; an unavailable explicit native request logs and falls back to platform TLS.
    /// </summary>
    public static ITlsTcpStreamFactory CreateForCurrentPlatform()
    {
        string? requested = Environment.GetEnvironmentVariable("LINGRAN_TLS_TCP_TLS_BACKEND")?.Trim();
        if (string.Equals(requested, "portable", StringComparison.OrdinalIgnoreCase)) return Instance;
        if (string.Equals(requested, "platform", StringComparison.OrdinalIgnoreCase))
            return PlatformSupportsNativeTls13() ? SslTcpStreamFactory.Instance : Instance;
        bool nativeRequested = string.Equals(requested, "openssl", StringComparison.OrdinalIgnoreCase);
        bool automatic = string.IsNullOrEmpty(requested) || string.Equals(requested, "auto", StringComparison.OrdinalIgnoreCase);
        if (nativeRequested || (automatic && OperatingSystem.IsLinux()))
        {
            if (NativeOpenSslTcpStreamFactory.IsAvailable(out string? error)) return NativeOpenSslTcpStreamFactory.Instance;
            if (nativeRequested) Console.Error.WriteLine("tls-tcp-native-tls: requested backend unavailable (" + error + "); using platform TLS.");
        }
        return PlatformSupportsNativeTls13() ? SslTcpStreamFactory.Instance : Instance;
    }

    /// <summary>True when the platform SslStream is expected to negotiate TLS 1.3.</summary>
    public static bool PlatformSupportsNativeTls13()
        => !RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || Environment.OSVersion.Version.Build >= 20348;

    /// <inheritdoc />
    public async ValueTask<Stream> AuthenticateAsClientAsync(Stream transport, TlsTcpClientAuthenticationOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        try
        {
            return await PortableTls13.ConnectAsync(transport, new PortableTls13ClientOptions
            {
                TargetHost = options.TargetHost,
                TrustRoots = options.TrustRoots,
                AlpnProtocol = TlsTcpProtocol.Alpn,
                TimeProvider = options.TimeProvider,
                LeaveTransportOpen = false,
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (AuthenticationException exception)
        {
            throw new TlsTcpAuthenticationException("tls.portable_handshake_failed", "The portable TLS 1.3 client handshake was rejected.", exception);
        }
    }

    /// <inheritdoc />
    public async ValueTask<Stream> AuthenticateAsServerAsync(Stream transport, TlsTcpServerAuthenticationOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        IReadOnlyList<string> applicationProtocols = TlsTcpStreamNegotiation.ValidateServerApplicationProtocols(options.ApplicationProtocols);
        try
        {
            Stream stream = await PortableTls13.AcceptAsync(transport, new PortableTls13ServerOptions
            {
                ServerCertificate = options.ServerCertificate,
                IntermediateCertificates = options.IntermediateCertificates,
                AlpnProtocols = applicationProtocols.ToArray(),
                AllowNoApplicationProtocol = options.AllowNoApplicationProtocol,
                LeaveTransportOpen = false,
            }, cancellationToken).ConfigureAwait(false);
            string negotiated = stream is PortableTls13Stream portable
                ? portable.NegotiatedApplicationProtocol
                : throw new InvalidOperationException("The portable TLS 1.3 backend returned an unexpected stream type.");
            return new TlsTcpNegotiatedStream(stream, negotiated);
        }
        catch (AuthenticationException exception)
        {
            throw new TlsTcpAuthenticationException("tls.portable_handshake_failed", "The portable TLS 1.3 server handshake was rejected.", exception);
        }
    }
}
