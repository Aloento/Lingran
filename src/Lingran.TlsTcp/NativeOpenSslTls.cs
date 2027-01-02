using System.Net.Sockets;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Lingran.TlsTcp;

/// <summary>
/// Native OpenSSL 3 backend for TLS-TCP (TLS-TCP). It performs a standard TLS 1.3 handshake with the standard HTTPS ALPN h2
/// through the system libssl/libcrypto and can hand the record layer to the Linux kernel TLS ULP
/// (OpenSSL SSL_OP_ENABLE_KTLS). It is selected by default on Linux when available, with fallback to the
/// platform TLS backend otherwise; LINGRAN_TLS_TCP_TLS_BACKEND=platform or portable opts out and openssl forces it.
/// No early data / 0-RTT API is ever called, session tickets and renegotiation are disabled, and the presented
/// certificate chain is validated by the same TLS-TCP explicit-root validator before any application byte is
/// accepted or returned. LINGRAN_TLS_TCP_KTLS=0 disables kernel TLS on Linux; kTLS is attempted by default on Linux.
/// </summary>
internal static class NativeOpenSsl
{
    internal const string SslLibrary = "lingran-openssl-ssl";
    internal const string CryptoLibrary = "lingran-openssl-crypto";
    internal const int Tls13Version = 0x0304;
    // OpenSSL option bits. NO_TICKET and NO_RENEGOTIATION kept their numeric values in 3.5, but 3.5
    // switched options to SSL_OP_BIT(n): SSL_OP_ENABLE_KTLS moved from 0x8000 (pre-3.5) to 1<<3 = 0x8.
    internal const ulong SslOpNoTicket = 0x00004000UL;
    internal const ulong SslOpEnableKtlsLegacy = 0x00008000UL;
    internal const ulong SslOpEnableKtls35 = 0x00000008UL;
    internal const ulong SslOpNoRenegotiation = 0x40000000UL;
    private const int BioNoClose = 0;
    private const int SslVerifyNone = 0;
    private const int SslErrorWantRead = 2;
    private const int SslErrorWantWrite = 3;
    private const int SslErrorSyscall = 5;
    private const int SslErrorZeroReturn = 6;
    private const int TlsTxOption = 1;
    private const int TlsRxOption = 2;
    private const int SolTls = 282;
    // sizeof(tls12_crypto_info_aes_gcm_256 / chacha20_poly1305) = 56, sizeof(tls12_crypto_info_aes_gcm_128) = 40.
    private static readonly uint[] KtlsCryptoInfoLengths = { 56, 40 };

    private static readonly object ResolverGate = new();
    private static bool _resolverInstalled;

    static NativeOpenSsl()
    {
        // Keep the ALPN protocol bytes pinned for the lifetime of the process: OpenSSL's select callback
        // returns a pointer into this buffer during every server handshake.
        AlpnWire = BuildAlpnWire(TlsTcpProtocol.Alpn);
        AlpnExpected = Encoding.ASCII.GetBytes(TlsTcpProtocol.Alpn);
        AlpnPinned = GCHandle.Alloc(AlpnWire, GCHandleType.Pinned);
        AlpnCallback = SelectAlpn;
    }

    internal static readonly byte[] AlpnWire;
    internal static readonly byte[] AlpnExpected;
    internal static readonly GCHandle AlpnPinned;
    internal static readonly AlpnSelectCb AlpnCallback;

    internal sealed class AlpnPinning
    {
        public AlpnPinning(byte[] wire)
        {
            Wire = wire;
            Handle = GCHandle.Alloc(wire, GCHandleType.Pinned);
        }

        public byte[] Wire { get; }
        public GCHandle Handle { get; }
        public IntPtr HandlePtr => GCHandle.ToIntPtr(Handle);
        public IntPtr Addr => Handle.AddrOfPinnedObject();
    }

    private static readonly ConcurrentDictionary<string, AlpnPinning> AlpnPins = new(StringComparer.Ordinal);

    // Server ALPN lists are pinned for the process lifetime (bounded: the TLS-TCP engine uses at most the single
    // protocol h2 list and the shared h2+http/1.1 cover-parity list). OpenSSL keeps a pointer into the selected
    // protocol bytes for the lifetime of the SSL object, so the pin must outlive every handshake.
    internal static AlpnPinning PinAlpnList(IReadOnlyList<string> protocols)
    {
        string key = string.Join("\n", protocols);
        return AlpnPins.GetOrAdd(key, static (_, list) =>
        {
            var bytes = new List<byte>();
            foreach (string protocol in list)
            {
                byte[] text = Encoding.ASCII.GetBytes(protocol);
                if (text.Length is 0 or > 255) throw new TlsTcpAuthenticationException("tls.alpn_mismatch", "Invalid server ALPN protocol identifier.");
                bytes.Add((byte)text.Length);
                bytes.AddRange(text);
            }
            return new AlpnPinning(bytes.ToArray());
        }, protocols);
    }

    private static byte[] BuildAlpnWire(string protocol)
    {
        byte[] text = Encoding.ASCII.GetBytes(protocol);
        if (text.Length is 0 or > 255) throw new ArgumentOutOfRangeException(nameof(protocol));
        byte[] wire = new byte[text.Length + 1];
        wire[0] = (byte)text.Length;
        text.CopyTo(wire, 1);
        return wire;
    }

    private sealed class ResolverMarker { }

    internal static void EnsureResolver()
    {
        if (_resolverInstalled) return;
        lock (ResolverGate)
        {
            if (_resolverInstalled) return;
            NativeLibrary.SetDllImportResolver(typeof(NativeOpenSsl).Assembly, ResolveLibrary);
            _resolverInstalled = true;
        }
    }

    private static IntPtr ResolveLibrary(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        string? environment = libraryName switch
        {
            SslLibrary => "LINGRAN_TLS_TCP_OPENSSL_SSL",
            CryptoLibrary => "LINGRAN_TLS_TCP_OPENSSL_CRYPTO",
            _ => null,
        };
        if (environment is null) return IntPtr.Zero;
        string? explicitPath = Environment.GetEnvironmentVariable(environment)?.Trim();
        if (!string.IsNullOrEmpty(explicitPath)) return NativeLibrary.Load(explicitPath);
        if (OperatingSystem.IsWindows())
        {
            // Windows is only supported for local non-kTLS PoC tests when the environment gives explicit paths.
            return IntPtr.Zero;
        }
        string defaultName = libraryName == SslLibrary ? "libssl.so.3" : "libcrypto.so.3";
        return NativeLibrary.Load(defaultName, assembly, searchPath);
    }

    internal static bool IsAvailable(out string? error)
    {
        error = null;
        try
        {
            EnsureResolver();
            Debug("IsAvailable: loading libs");
            IntPtr version = OpenSSL_version(0);
            Debug("IsAvailable: version=" + Marshal.PtrToStringAnsi(version));
            if (version == IntPtr.Zero) { error = "OpenSSL_version returned null"; return false; }
            return true;
        }
        catch (Exception exception) when (exception is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or TypeInitializationException)
        {
            error = exception.GetBaseException().Message;
            return false;
        }
    }

    internal static bool KtlsRequested()
    {
        string? value = Environment.GetEnvironmentVariable("LINGRAN_TLS_TCP_KTLS")?.Trim();
        if (string.Equals(value, "0", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "false", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "off", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "no", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        bool explicitRequest = string.Equals(value, "1", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "on", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "yes", StringComparison.OrdinalIgnoreCase);
        if (!OperatingSystem.IsLinux())
        {
            if (explicitRequest) Console.Error.WriteLine("tls-tcp-native-tls: LINGRAN_TLS_TCP_KTLS is only supported on Linux; ignored.");
            return false;
        }
        return true;
    }

    internal static ulong KtlsOptionMask()
    {
        // OPENSSL_VERSION_NUMBER style value: 3.5.x is >= 0x30500000; older 3.x used 0x00008000.
        ulong version = OpenSSL_version_num();
        return version >= 0x30500000UL ? SslOpEnableKtls35 : SslOpEnableKtlsLegacy;
    }

    /// <summary>
    /// Probes the kernel TLS ULP state on the connected socket. Returns an explicit "1" only when the kernel
    /// accepts getsockopt(SOL_TLS, TLS_TX/TLS_RX); otherwise reports the probe error/errno so a failed probe
    /// can never be mistaken for a negotiated kTLS state. Linux requires optlen to be exactly the installed
    /// struct tls_crypto_info length (56 bytes for AES-256-GCM/CHACHA20-POLY1305, 40 bytes for AES-128-GCM/CCM);
    /// any other size is rejected with EINVAL even on a fully active kTLS socket, so both known lengths are tried.
    /// </summary>
    internal static string DescribeKtlsState(IntPtr socketHandle)
    {
        if (!OperatingSystem.IsLinux()) return "ktls_tx=unsupported_platform ktls_rx=unsupported_platform";
        try
        {
            int fd = unchecked((int)socketHandle.ToInt64());
            bool txActive = ProbeKtlsDirection(fd, TlsTxOption, out int txError);
            bool rxActive = ProbeKtlsDirection(fd, TlsRxOption, out int rxError);
            string tx = txActive ? "1" : "probe_error(errno=" + txError + ")";
            string rx = rxActive ? "1" : "probe_error(errno=" + rxError + ")";
            return "ktls_tx=" + tx + " ktls_rx=" + rx;
        }
        catch (Exception exception) { return "ktls_probe_exception=" + exception.GetType().Name; }
    }

    private static bool ProbeKtlsDirection(int fd, int option, out int lastError)
    {
        byte[] buffer = new byte[56];
        lastError = 0;
        foreach (uint candidate in KtlsCryptoInfoLengths)
        {
            uint length = candidate;
            int result = getsockopt(fd, SolTls, option, buffer, ref length);
            if (result == 0) return true;
            lastError = Marshal.GetLastPInvokeError();
        }
        return false;
    }

    internal static string LastError()
    {
        var builder = new StringBuilder();
        byte[] text = new byte[256];
        for (int i = 0; i < 8; i++)
        {
            ulong code = ERR_get_error();
            if (code == 0) break;
            ERR_error_string_n(code, text, (nuint)text.Length);
            int zero = Array.IndexOf(text, (byte)0);
            builder.Append(Encoding.ASCII.GetString(text, 0, zero < 0 ? text.Length : zero)).Append(" | ");
        }
        return builder.Length == 0 ? "no OpenSSL error" : builder.ToString();
    }

    internal static void Debug(string message)
    {
        if (Environment.GetEnvironmentVariable("LINGRAN_TLS_TCP_NATIVE_DEBUG") == "1")
            Console.Error.WriteLine("tls-tcp-native-debug: " + message);
    }

    internal static IntPtr ParseX509(byte[] der)
    {
        IntPtr buffer = Marshal.AllocHGlobal(der.Length);
        try
        {
            Marshal.Copy(der, 0, buffer, der.Length);
            IntPtr cursor = buffer;
            IntPtr certificate = d2i_X509(IntPtr.Zero, ref cursor, der.Length);
            if (certificate == IntPtr.Zero) throw new CryptographicException("OpenSSL could not parse the X.509 certificate: " + LastError());
            return certificate;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    internal static IntPtr ParsePrivateKey(byte[] pkcs8)
    {
        IntPtr buffer = Marshal.AllocHGlobal(pkcs8.Length);
        try
        {
            Marshal.Copy(pkcs8, 0, buffer, pkcs8.Length);
            IntPtr cursor = buffer;
            IntPtr key = d2i_AutoPrivateKey(IntPtr.Zero, ref cursor, pkcs8.Length);
            if (key == IntPtr.Zero) throw new CryptographicException("OpenSSL could not parse the private key: " + LastError());
            return key;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    internal static byte[] ExportX509(IntPtr certificate)
    {
        IntPtr none = IntPtr.Zero;
        int length = i2d_X509(certificate, ref none);
        if (length <= 0) throw new CryptographicException("OpenSSL could not encode the peer certificate: " + LastError());
        IntPtr buffer = Marshal.AllocHGlobal(length);
        try
        {
            IntPtr cursor = buffer;
            int written = i2d_X509(certificate, ref cursor);
            if (written <= 0) throw new CryptographicException("OpenSSL could not encode the peer certificate: " + LastError());
            byte[] der = new byte[written];
            Marshal.Copy(buffer, der, 0, written);
            return der;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int AlpnSelectCb(IntPtr ssl, IntPtr outputPointer, IntPtr outlenPointer, IntPtr input, uint inlen, IntPtr arg);

    private static int SelectAlpn(IntPtr ssl, IntPtr outputPointer, IntPtr outlenPointer, IntPtr input, uint inlen, IntPtr arg)
    {
        IntPtr serverWire = AlpnPinned.AddrOfPinnedObject();
        uint serverWireLength = (uint)AlpnWire.Length;
        if (arg != IntPtr.Zero && GCHandle.FromIntPtr(arg).Target is AlpnPinning pinning)
        {
            serverWire = pinning.Addr;
            serverWireLength = (uint)pinning.Wire.Length;
        }
        int selected = SSL_select_next_proto(outputPointer, outlenPointer, input, inlen, serverWire, serverWireLength);
        Debug("alpn callback inlen=" + inlen + " selected=" + selected);
        return selected == 1 ? 0 : 2;
    }

    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr TLS_client_method();
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr TLS_server_method();
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr SSL_CTX_new(IntPtr method);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr SSL_CTX_new_ex(IntPtr libctx, IntPtr propq, IntPtr method);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void SSL_CTX_free(IntPtr ctx);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_CTX_set_min_proto_version(IntPtr ctx, int version);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_CTX_set_max_proto_version(IntPtr ctx, int version);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_CTX_ctrl(IntPtr ctx, int command, nint larg, IntPtr parg);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern ulong SSL_CTX_set_options(IntPtr ctx, ulong options);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern ulong SSL_set_options(IntPtr ssl, ulong options);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void SSL_CTX_set_verify(IntPtr ctx, int mode, IntPtr callback);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_CTX_set_max_early_data(IntPtr ctx, uint earlyData);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_CTX_use_certificate(IntPtr ctx, IntPtr certificate);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_CTX_use_PrivateKey(IntPtr ctx, IntPtr key);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_CTX_check_private_key(IntPtr ctx);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_CTX_add_extra_chain_cert(IntPtr ctx, IntPtr certificate);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void SSL_CTX_set_alpn_select_cb(IntPtr ctx, AlpnSelectCb callback, IntPtr arg);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr SSL_new(IntPtr ctx);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void SSL_free(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_set_fd(IntPtr ssl, int fd);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void SSL_set_bio(IntPtr ssl, IntPtr readBio, IntPtr writeBio);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void SSL_set_connect_state(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void SSL_set_accept_state(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_connect(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_accept(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_read(IntPtr ssl, ref byte buffer, int length);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_write(IntPtr ssl, ref byte buffer, int length);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_get_error(IntPtr ssl, int result);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_shutdown(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_version(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_get0_alpn_selected(IntPtr ssl, out IntPtr data, out uint length);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr SSL_get1_peer_certificate(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr SSL_get_peer_cert_chain(IntPtr ssl);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_select_next_proto(IntPtr output, IntPtr outlen, IntPtr server, uint serverLen, IntPtr client, uint clientLen);
    [DllImport(SslLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int SSL_set_alpn_protos(IntPtr ssl, byte[] protocols, uint length);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr BIO_new_socket(int socket, int closeFlag);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int BIO_free(IntPtr bio);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr d2i_X509(IntPtr target, ref IntPtr input, nint length);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int i2d_X509(IntPtr certificate, ref IntPtr output);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void X509_free(IntPtr certificate);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr d2i_AutoPrivateKey(IntPtr target, ref IntPtr input, nint length);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void EVP_PKEY_free(IntPtr key);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern int OPENSSL_sk_num(IntPtr stack);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr OPENSSL_sk_value(IntPtr stack, int index);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern ulong ERR_get_error();
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern void ERR_error_string_n(ulong code, byte[] buffer, nuint length);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern IntPtr OpenSSL_version(int type);
    [DllImport(CryptoLibrary, CallingConvention = CallingConvention.Cdecl)] internal static extern ulong OpenSSL_version_num();
    [DllImport("libc", SetLastError = true)] private static extern int getsockopt(int socket, int level, int option, byte[] value, ref uint length);
}

internal sealed class NativeOpenSslTlsStream : Stream
{
    private readonly Stream _transport;
    private readonly Socket _socket;
    private readonly string _negotiatedApplicationProtocol;
    private IntPtr _ctx;
    private IntPtr _ssl;
    private int _disposed;
    private int _activeOperations;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly object _cancelGate = new();
    private CancellationToken _cancelToken;
    private CancellationTokenRegistration _cancelRegistration;
    private readonly bool _ktls;
    private readonly bool _isServer;
    private int _ktlsTxLogged;
    private int _ktlsRxLogged;

    private NativeOpenSslTlsStream(Stream transport, Socket socket, IntPtr ctx, IntPtr ssl, bool ktls, bool isServer, string negotiatedApplicationProtocol)
    {
        _transport = transport; _socket = socket; _ctx = ctx; _ssl = ssl; _ktls = ktls; _isServer = isServer;
        _negotiatedApplicationProtocol = negotiatedApplicationProtocol;
    }

    internal string NegotiatedApplicationProtocol => _negotiatedApplicationProtocol;

    internal static NativeOpenSslTlsStream Handshake(Stream transport, Socket socket, bool server, TlsTcpClientAuthenticationOptions? clientOptions, TlsTcpServerAuthenticationOptions? serverOptions, bool ktls, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        IntPtr ctx = IntPtr.Zero, ssl = IntPtr.Zero;
        using CancellationTokenRegistration cancellation = cancellationToken.Register(static state =>
        {
            try { ((Socket)state!).Shutdown(SocketShutdown.Both); } catch (Exception) { }
        }, socket);
        try
        {
            IntPtr method = server ? NativeOpenSsl.TLS_server_method() : NativeOpenSsl.TLS_client_method();
            NativeOpenSsl.Debug("handshake start server=" + server + " method=" + method.ToString("X"));
            ctx = NativeOpenSsl.SSL_CTX_new_ex(IntPtr.Zero, IntPtr.Zero, method);
            NativeOpenSsl.Debug("ctx=" + ctx.ToString("X"));
            if (ctx == IntPtr.Zero) throw new TlsTcpAuthenticationException("tls.context_failed", "OpenSSL could not create a TLS context: " + NativeOpenSsl.LastError());
            // SSL_CTX_set_min_proto_version / max are OpenSSL macros over SSL_CTX_ctrl (123 / 124).
            if (NativeOpenSsl.SSL_CTX_ctrl(ctx, 123, NativeOpenSsl.Tls13Version, IntPtr.Zero) != 1
                || NativeOpenSsl.SSL_CTX_ctrl(ctx, 124, NativeOpenSsl.Tls13Version, IntPtr.Zero) != 1)
                throw new TlsTcpAuthenticationException("tls.version_rejected", "OpenSSL could not restrict the handshake to TLS 1.3.");
            ulong ktlsOption = ktls ? NativeOpenSsl.KtlsOptionMask() : 0UL;
            ulong options = NativeOpenSsl.SslOpNoTicket | NativeOpenSsl.SslOpNoRenegotiation | ktlsOption;
            ulong applied = NativeOpenSsl.SSL_CTX_set_options(ctx, options);
            if (ktls) NativeOpenSsl.Debug("ktls option_bit=0x" + ktlsOption.ToString("x") + " applied_options=0x" + applied.ToString("x"));
            if (NativeOpenSsl.SSL_CTX_set_max_early_data(ctx, 0) != 1)
                throw new TlsTcpAuthenticationException("tls.handshake_failed", "OpenSSL could not disable early data.");
            NativeOpenSsl.SSL_CTX_set_verify(ctx, 0, IntPtr.Zero);
            TlsTcpServerAuthenticationOptions? requiredServer = server ? serverOptions ?? throw new ArgumentNullException(nameof(serverOptions)) : null;
            if (server)
            {
                InstallServerCertificate(ctx, requiredServer!);
                NativeOpenSsl.Debug("server cert installed");
                IReadOnlyList<string> serverProtocols = TlsTcpStreamNegotiation.ValidateServerApplicationProtocols(requiredServer!.ApplicationProtocols);
                NativeOpenSsl.AlpnPinning pinning = NativeOpenSsl.PinAlpnList(serverProtocols);
                NativeOpenSsl.SSL_CTX_set_alpn_select_cb(ctx, NativeOpenSsl.AlpnCallback, pinning.HandlePtr);
            }
            ssl = NativeOpenSsl.SSL_new(ctx);
            NativeOpenSsl.Debug("ssl=" + ssl.ToString("X"));
            if (ssl == IntPtr.Zero) throw new TlsTcpAuthenticationException("tls.handshake_failed", "OpenSSL could not allocate a TLS session: " + NativeOpenSsl.LastError());
            if (ktls)
            {
                ulong sslApplied = NativeOpenSsl.SSL_set_options(ssl, ktlsOption);
                NativeOpenSsl.Debug("ktls ssl_options=0x" + sslApplied.ToString("x"));
            }
            if (!server)
            {
                if (NativeOpenSsl.SSL_set_alpn_protos(ssl, NativeOpenSsl.AlpnWire, (uint)NativeOpenSsl.AlpnWire.Length) != 0)
                    throw new TlsTcpAuthenticationException("tls.alpn_mismatch", "OpenSSL could not configure the TLS-TCP ALPN protocol.");
            }
            NativeOpenSsl.Debug("alpn configured");
            int fd = unchecked((int)socket.Handle.ToInt64());
            IntPtr bio = NativeOpenSsl.BIO_new_socket(fd, 0);
            NativeOpenSsl.Debug("bio=" + bio.ToString("X") + " fd=" + fd);
            if (bio == IntPtr.Zero) throw new TlsTcpAuthenticationException("tls.handshake_failed", "OpenSSL could not attach the TCP socket: " + NativeOpenSsl.LastError());
            NativeOpenSsl.SSL_set_bio(ssl, bio, bio);
            if (server) NativeOpenSsl.SSL_set_accept_state(ssl); else NativeOpenSsl.SSL_set_connect_state(ssl);
            NativeOpenSsl.Debug("calling SSL_accept/connect");
            int result = server ? NativeOpenSsl.SSL_accept(ssl) : NativeOpenSsl.SSL_connect(ssl);
            NativeOpenSsl.Debug("handshake result=" + result);
            if (result != 1)
            {
                int handshakeError = NativeOpenSsl.SSL_get_error(ssl, result);
                NativeOpenSsl.Debug("handshake failed server=" + server + " ssl_error=" + handshakeError + " queue=" + NativeOpenSsl.LastError());
                if (cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
                throw new TlsTcpAuthenticationException("tls.handshake_failed", (server ? "OpenSSL server" : "OpenSSL client") + " TLS 1.3 handshake failed: " + NativeOpenSsl.LastError());
            }
            if (NativeOpenSsl.SSL_version(ssl) != NativeOpenSsl.Tls13Version)
                throw new TlsTcpAuthenticationException("tls.version_rejected", "The TLS-TCP peer did not negotiate TLS 1.3.");
            string negotiatedAlpn = VerifyAlpn(ssl, server, requiredServer);
            NativeOpenSsl.Debug("version+alpn ok");
            if (!server)
            {
                TlsTcpClientAuthenticationOptions required = clientOptions ?? throw new ArgumentNullException(nameof(clientOptions));
                VerifyPeerCertificate(ssl, required);
                NativeOpenSsl.Debug("peer certificate ok");
            }
            string versionText = Marshal.PtrToStringAnsi(NativeOpenSsl.OpenSSL_version(0)) ?? "OpenSSL";
            string ktlsState = ktls
                ? "ktls_option=0x" + ktlsOption.ToString("x") + " " + NativeOpenSsl.DescribeKtlsState(socket.Handle)
                : "ktls_tx=not_requested ktls_rx=not_requested";
            Console.Error.WriteLine("tls-tcp-native-tls: backend=openssl version=" + versionText.Replace(' ', '_') + " ktls_requested=" + (ktls ? 1 : 0) + " " + ktlsState);
            var stream = new NativeOpenSslTlsStream(transport, socket, ctx, ssl, ktls, server, negotiatedAlpn);
            ctx = IntPtr.Zero; ssl = IntPtr.Zero;
            return stream;
        }
        catch (Exception exception)
        {
            NativeOpenSsl.Debug("handshake exception server=" + server + " " + exception.GetType().Name + ": " + exception.Message);
            if (ssl != IntPtr.Zero) NativeOpenSsl.SSL_free(ssl);
            if (ctx != IntPtr.Zero) NativeOpenSsl.SSL_CTX_free(ctx);
            try { socket.Shutdown(SocketShutdown.Both); } catch (Exception) { }
            try { transport.Dispose(); } catch (Exception) { }
            try { socket.Dispose(); } catch (Exception) { }
            if (exception is OperationCanceledException or TlsTcpAuthenticationException) throw;
            throw new TlsTcpAuthenticationException("tls.handshake_failed", "The native OpenSSL TLS 1.3 handshake failed.", exception);
        }
    }

    private static void InstallServerCertificate(IntPtr ctx, TlsTcpServerAuthenticationOptions options)
    {
        X509Certificate2 leafCertificate = options.ServerCertificate;
        IntPtr certificate = NativeOpenSsl.ParseX509(leafCertificate.RawData);
        try
        {
            if (NativeOpenSsl.SSL_CTX_use_certificate(ctx, certificate) != 1)
                throw new TlsTcpAuthenticationException("tls.server_certificate_invalid", "OpenSSL rejected the TLS-TCP server certificate: " + NativeOpenSsl.LastError());
            NativeOpenSsl.Debug("server leaf certificate accepted");
        }
        finally { NativeOpenSsl.X509_free(certificate); }
        byte[] pkcs8;
        NativeOpenSsl.Debug("exporting server private key");
        using (ECDsa? ecdsa = leafCertificate.GetECDsaPrivateKey())
        {
            if (ecdsa is not null) pkcs8 = ecdsa.ExportPkcs8PrivateKey();
            else
            {
                using RSA? rsa = leafCertificate.GetRSAPrivateKey();
                if (rsa is null) throw new TlsTcpAuthenticationException("tls.server_certificate_invalid", "The TLS-TCP server certificate has no supported private key.");
                pkcs8 = rsa.ExportPkcs8PrivateKey();
            }
        }
        IntPtr key = IntPtr.Zero;
        try
        {
            key = NativeOpenSsl.ParsePrivateKey(pkcs8);
            if (NativeOpenSsl.SSL_CTX_use_PrivateKey(ctx, key) != 1)
                throw new TlsTcpAuthenticationException("tls.server_certificate_invalid", "OpenSSL rejected the TLS-TCP server private key: " + NativeOpenSsl.LastError());
            NativeOpenSsl.Debug("server private key accepted");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
            if (key != IntPtr.Zero) NativeOpenSsl.EVP_PKEY_free(key);
        }
        if (options.IntermediateCertificates is not null)
        {
            foreach (X509Certificate2 intermediate in options.IntermediateCertificates)
            {
                if (intermediate.RawDataMemory.Span.SequenceEqual(leafCertificate.RawDataMemory.Span)) continue;
                IntPtr chainCertificate = NativeOpenSsl.ParseX509(intermediate.RawData);
                // SSL_CTX_add_extra_chain_cert is a macro over SSL_CTX_ctrl(SSL_CTRL_EXTRA_CHAIN_CERT = 14).
                if (NativeOpenSsl.SSL_CTX_ctrl(ctx, 14, 0, chainCertificate) != 1)
                {
                    NativeOpenSsl.X509_free(chainCertificate);
                    throw new TlsTcpAuthenticationException("tls.server_certificate_invalid", "OpenSSL rejected an intermediate certificate: " + NativeOpenSsl.LastError());
                }
            }
        }
        if (NativeOpenSsl.SSL_CTX_check_private_key(ctx) != 1)
            throw new TlsTcpAuthenticationException("tls.server_certificate_invalid", "The TLS-TCP server certificate and private key do not match: " + NativeOpenSsl.LastError());
        NativeOpenSsl.Debug("server certificate setup complete");
    }

    private static string VerifyAlpn(IntPtr ssl, bool server, TlsTcpServerAuthenticationOptions? serverOptions)
    {
        NativeOpenSsl.SSL_get0_alpn_selected(ssl, out IntPtr data, out uint length);
        if (length == 0 || data == IntPtr.Zero)
        {
            if (server && serverOptions is not null && serverOptions.AllowNoApplicationProtocol) return string.Empty;
            throw new TlsTcpAuthenticationException("tls.alpn_mismatch", "The TLS-TCP peer did not negotiate an ALPN protocol.");
        }
        if (length != (uint)NativeOpenSsl.AlpnExpected.Length || data == IntPtr.Zero)
        {
            // A server negotiating a longer browser ALPN (for example http/1.1) is valid; continue with the list check.
            if (!server) throw new TlsTcpAuthenticationException("tls.alpn_mismatch", $"The TLS-TCP peer did not negotiate ALPN {TlsTcpProtocol.Alpn}.");
        }
        byte[] selected = new byte[length];
        Marshal.Copy(data, selected, 0, (int)length);
        if (server)
        {
            foreach (string protocol in serverOptions!.ApplicationProtocols)
            {
                if (selected.AsSpan().SequenceEqual(Encoding.ASCII.GetBytes(protocol))) return protocol;
            }
            throw new TlsTcpAuthenticationException("tls.alpn_mismatch", "The TLS-TCP peer negotiated an ALPN protocol that was not offered by the server.");
        }
        if (!selected.AsSpan().SequenceEqual(NativeOpenSsl.AlpnExpected))
            throw new TlsTcpAuthenticationException("tls.alpn_mismatch", $"The TLS-TCP peer did not negotiate ALPN {TlsTcpProtocol.Alpn}.");
        return TlsTcpProtocol.Alpn;
    }

    private static void VerifyPeerCertificate(IntPtr ssl, TlsTcpClientAuthenticationOptions options)
    {
        IntPtr peerCertificate = NativeOpenSsl.SSL_get1_peer_certificate(ssl);
        if (peerCertificate == IntPtr.Zero)
            throw new TlsTcpAuthenticationException("tls.certificate_missing", "The TLS-TCP server did not present a certificate.");
        X509Certificate2 leaf;
        try { leaf = X509CertificateLoader.LoadCertificate(NativeOpenSsl.ExportX509(peerCertificate)); }
        finally { NativeOpenSsl.X509_free(peerCertificate); }
        var intermediates = new List<X509Certificate2>();
        try
        {
            IntPtr chain = NativeOpenSsl.SSL_get_peer_cert_chain(ssl);
            if (chain != IntPtr.Zero)
            {
                int count = NativeOpenSsl.OPENSSL_sk_num(chain);
                for (int i = 0; i < count; i++)
                {
                    IntPtr item = NativeOpenSsl.OPENSSL_sk_value(chain, i);
                    if (item == IntPtr.Zero) continue;
                    X509Certificate2 candidate = X509CertificateLoader.LoadCertificate(NativeOpenSsl.ExportX509(item));
                    if (candidate.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span)) { candidate.Dispose(); continue; }
                    intermediates.Add(candidate);
                }
            }
            var validator = new TlsTcpCertificateValidator(options.TrustRoots, options.TargetHost, options.TimeProvider);
            if (!validator.Validate(leaf, intermediates))
                throw new TlsTcpAuthenticationException("tls.certificate_rejected", "The TLS-TCP server certificate was rejected by the explicit-root validator.");
        }
        finally
        {
            leaf.Dispose();
            foreach (X509Certificate2 intermediate in intermediates) intermediate.Dispose();
        }
    }

    private void ThrowIfClosed()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_ssl == IntPtr.Zero) throw new ObjectDisposedException(nameof(NativeOpenSslTlsStream));
    }

    private bool TryBeginOperation()
    {
        Interlocked.Increment(ref _activeOperations);
        if (Volatile.Read(ref _disposed) == 0 && _ssl != IntPtr.Zero) return true;
        Interlocked.Decrement(ref _activeOperations);
        return false;
    }

    private void EndOperation() => Interlocked.Decrement(ref _activeOperations);

    private static int SafeCount(int count) => Math.Clamp(count, 1, 1024 * 1024);

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentException("The buffer range is invalid.");
        if (count == 0) return 0;
        if (!TryBeginOperation()) throw new ObjectDisposedException(nameof(NativeOpenSslTlsStream));
        try
        {
            return ReadCore(buffer, offset, SafeCount(count), CancellationToken.None);
        }
        finally { EndOperation(); }
    }

    private int ReadCore(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        while (true)
        {
            // Pass a reference directly into the caller's array at the requested offset so OpenSSL reads into
            // the destination without an intermediate scratch array or Buffer.BlockCopy per record.
            int result = NativeOpenSsl.SSL_read(_ssl, ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(buffer), offset), count);
            if (result > 0)
            {
                if (_ktls && Interlocked.Exchange(ref _ktlsRxLogged, 1) == 0)
                {
                    Console.Error.WriteLine("tls-tcp-native-tls: ktls_after_read " + NativeOpenSsl.DescribeKtlsState(_socket.Handle));
                }
                return result;
            }
            int error = NativeOpenSsl.SSL_get_error(_ssl, result);
            if (error is 2 or 3) continue;
            if (error == 6) return 0;
            NativeOpenSsl.Debug("read error server=" + _isServer + " result=" + result + " ssl_error=" + error + " queue=" + NativeOpenSsl.LastError());
            if (Volatile.Read(ref _disposed) != 0 || cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
            throw new IOException("TLS read failed: " + NativeOpenSsl.LastError());
        }
    }

    private static void ValidateBuffer(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentException("The buffer range is invalid.");
    }

    // OpenSSL's socket BIO is blocking. Instead of scheduling a Task.Run and a fresh CancellationTokenRegistration
    // for every TLS record (tens of thousands of thread-pool dispatches per GiB), the long-lived mux/carrier pump
    // loops call these methods directly and block on OpenSSL's readiness; one persistent cancellation registration
    // per stream wakes a blocked read/write by shutting the socket down. This is the dedicated-pump model: the mux
    // reader and writer tasks (or striped carrier pump tasks) stay on their own loops and never hop through a new
    // thread-pool work item per I/O. Read/write still execute concurrently on OpenSSL's one-reader/one-writer contract.
    private void EnsureCancellation(CancellationToken cancellationToken)
    {
        if (!cancellationToken.CanBeCanceled) return;
        lock (_cancelGate)
        {
            if (_cancelToken == cancellationToken) return;
            _cancelRegistration.Dispose();
            _cancelRegistration = default;
            _cancelToken = cancellationToken;
            _cancelRegistration = cancellationToken.Register(static state =>
            {
                try { ((NativeOpenSslTlsStream)state!).ShutdownSocket(); } catch (Exception) { }
            }, this);
        }
    }

    private void ShutdownSocket()
    {
        try { _socket.Shutdown(SocketShutdown.Both); } catch (Exception) { }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested) return Task.FromCanceled<int>(cancellationToken);
        ValidateBuffer(buffer, offset, count);
        if (count == 0) return Task.FromResult(0);
        try
        {
            EnsureCancellation(cancellationToken);
            if (!TryBeginOperation()) throw new ObjectDisposedException(nameof(NativeOpenSslTlsStream));
            try { return Task.FromResult(ReadCore(buffer, offset, SafeCount(count), cancellationToken)); }
            finally { EndOperation(); }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return Task.FromCanceled<int>(cancellationToken); }
        catch (Exception exception) { return Task.FromException<int>(exception); }
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested) return ValueTask.FromCanceled<int>(cancellationToken);
        if (!MemoryMarshal.TryGetArray(buffer, out ArraySegment<byte> segment) || segment.Array is null)
            return ReadManagedAsync(buffer, cancellationToken);
        if (segment.Count == 0) return ValueTask.FromResult(0);
        try
        {
            EnsureCancellation(cancellationToken);
            if (!TryBeginOperation()) throw new ObjectDisposedException(nameof(NativeOpenSslTlsStream));
            try { return new ValueTask<int>(ReadCore(segment.Array, segment.Offset, SafeCount(segment.Count), cancellationToken)); }
            finally { EndOperation(); }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return ValueTask.FromCanceled<int>(cancellationToken); }
        catch (Exception exception) { return ValueTask.FromException<int>(exception); }
    }

    private async ValueTask<int> ReadManagedAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        byte[] copy = new byte[buffer.Length];
        int read = await ReadAsync(copy, 0, copy.Length, cancellationToken).ConfigureAwait(false);
        copy.AsSpan(0, read).CopyTo(buffer.Span);
        return read;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (offset + count > buffer.Length) throw new ArgumentException("The buffer range is invalid.");
        if (count == 0) return;
        _writeLock.Wait();
        try
        {
            if (!TryBeginOperation()) throw new ObjectDisposedException(nameof(NativeOpenSslTlsStream));
            try { WriteCore(buffer, offset, count, CancellationToken.None); }
            finally { EndOperation(); }
        }
        finally { _writeLock.Release(); }
    }

    private void WriteCore(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        int written = 0;
        while (written < count)
        {
            int chunk = Math.Min(count - written, 1024 * 1024);
            // Direct reference into the caller's buffer: the reusable mux frame buffer is passed without the
            // former per-frame new byte[chunk] + copy for every sliced write.
            int result = NativeOpenSsl.SSL_write(_ssl, ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(buffer), offset + written), chunk);
            if (result > 0)
            {
                written += result;
                if (_ktls && Interlocked.Exchange(ref _ktlsTxLogged, 1) == 0)
                {
                    Console.Error.WriteLine("tls-tcp-native-tls: ktls_after_write " + NativeOpenSsl.DescribeKtlsState(_socket.Handle));
                }
                continue;
            }
            int error = NativeOpenSsl.SSL_get_error(_ssl, result);
            if (error is 2 or 3) continue;
            NativeOpenSsl.Debug("write error server=" + _isServer + " result=" + result + " ssl_error=" + error + " queue=" + NativeOpenSsl.LastError());
            if (Volatile.Read(ref _disposed) != 0 || cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
            throw new IOException("TLS write failed: " + NativeOpenSsl.LastError());
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested) return Task.FromCanceled(cancellationToken);
        ValidateBuffer(buffer, offset, count);
        if (count == 0) return Task.CompletedTask;
        try
        {
            EnsureCancellation(cancellationToken);
            _writeLock.Wait(cancellationToken);
            try
            {
                if (!TryBeginOperation()) throw new ObjectDisposedException(nameof(NativeOpenSslTlsStream));
                try { WriteCore(buffer, offset, SafeCount(count), cancellationToken); }
                finally { EndOperation(); }
            }
            finally { _writeLock.Release(); }
            return Task.CompletedTask;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return Task.FromCanceled(cancellationToken); }
        catch (Exception exception) { return Task.FromException(exception); }
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!MemoryMarshal.TryGetArray(buffer, out ArraySegment<byte> segment) || segment.Array is null)
        {
            byte[] copy = buffer.ToArray();
            return new ValueTask(WriteAsync(copy, 0, copy.Length, cancellationToken));
        }
        return new ValueTask(WriteAsync(segment.Array, segment.Offset, segment.Count, cancellationToken));
    }

    protected override void Dispose(bool disposing)
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (disposing)
        {
            lock (_cancelGate)
            {
                _cancelRegistration.Dispose();
                _cancelRegistration = default;
                _cancelToken = default;
            }
            try { _socket.Shutdown(SocketShutdown.Both); } catch (Exception) { }
            try { _transport.Dispose(); } catch (Exception) { }
            long deadline = Environment.TickCount64 + 2000;
            while (Interlocked.CompareExchange(ref _activeOperations, 0, 0) != 0 && Environment.TickCount64 < deadline)
                Thread.Sleep(1);
            try { _socket.Dispose(); } catch (Exception) { }
        }
        IntPtr ssl = Interlocked.Exchange(ref _ssl, IntPtr.Zero);
        IntPtr ctx = Interlocked.Exchange(ref _ctx, IntPtr.Zero);
        if (ssl != IntPtr.Zero) NativeOpenSsl.SSL_free(ssl);
        if (ctx != IntPtr.Zero) NativeOpenSsl.SSL_CTX_free(ctx);
        _writeLock.Dispose();
        base.Dispose(disposing);
    }

    public override ValueTask DisposeAsync()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
        return ValueTask.CompletedTask;
    }
}

/// <summary>Opt-in factory over <see cref="NativeOpenSslTlsStream"/>; requires a connected NetworkStream/Socket transport.</summary>
public sealed class NativeOpenSslTcpStreamFactory : ITlsTcpStreamFactory
{
    public static NativeOpenSslTcpStreamFactory Instance { get; } = new();

    /// <summary>True when the OpenSSL 3 shared libraries can be loaded in this process.</summary>
    public static bool IsAvailable(out string? error) => NativeOpenSsl.IsAvailable(out error);

    public async ValueTask<Stream> AuthenticateAsClientAsync(Stream transport, TlsTcpClientAuthenticationOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        Socket socket = RequireSocket(transport);
        bool ktls = NativeOpenSsl.KtlsRequested();
        return await Task.Run(() => NativeOpenSslTlsStream.Handshake(transport, socket, server: false, options, null, ktls, cancellationToken), CancellationToken.None).ConfigureAwait(false);
    }

    public async ValueTask<Stream> AuthenticateAsServerAsync(Stream transport, TlsTcpServerAuthenticationOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        Socket socket = RequireSocket(transport);
        bool ktls = NativeOpenSsl.KtlsRequested();
        Stream stream = await Task.Run(() => NativeOpenSslTlsStream.Handshake(transport, socket, server: true, null, options, ktls, cancellationToken), CancellationToken.None).ConfigureAwait(false);
        string negotiated = stream is NativeOpenSslTlsStream native ? native.NegotiatedApplicationProtocol : string.Empty;
        return new TlsTcpNegotiatedStream(stream, negotiated);
    }

    private static Socket RequireSocket(Stream transport)
    {
        if (transport is NetworkStream network && network.Socket is not null) return network.Socket;
        throw new NotSupportedException("The native OpenSSL TLS-TCP backend requires a NetworkStream over a connected TCP socket.");
    }
}
