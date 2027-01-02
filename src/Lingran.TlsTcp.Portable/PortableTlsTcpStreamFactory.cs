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
    /// Selects the default TLS-TCP backend for this host: platform <see cref="SslStream"/> where native
    /// TLS 1.3 is available (Windows 11 / Server 2022+, modern Linux/macOS), otherwise this portable
    /// pure-C# TLS 1.3 backend. Hosts that inject an explicit factory bypass this selection.
    /// </summary>
    public static ITlsTcpStreamFactory CreateForCurrentPlatform()
    {
        // Opt-in TLS-TCP path: use the system OpenSSL 3 backend (optionally with Linux kTLS).
        // The default remains the platform SslStream / portable TLS 1.3 selection below.
        string? requested = Environment.GetEnvironmentVariable("LINGRAN_TLS_TCP_TLS_BACKEND")?.Trim();
        if (string.Equals(requested, "openssl", StringComparison.OrdinalIgnoreCase))
        {
            if (NativeOpenSslTcpStreamFactory.IsAvailable(out string? error)) return NativeOpenSslTcpStreamFactory.Instance;
            Console.Error.WriteLine("tls-tcp-native-tls: requested backend unavailable (" + error + "); using platform TLS.");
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
        try
        {
            return await PortableTls13.AcceptAsync(transport, new PortableTls13ServerOptions
            {
                ServerCertificate = options.ServerCertificate,
                IntermediateCertificates = options.IntermediateCertificates,
                AlpnProtocol = TlsTcpProtocol.Alpn,
                LeaveTransportOpen = false,
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (AuthenticationException exception)
        {
            throw new TlsTcpAuthenticationException("tls.portable_handshake_failed", "The portable TLS 1.3 server handshake was rejected.", exception);
        }
    }
}
