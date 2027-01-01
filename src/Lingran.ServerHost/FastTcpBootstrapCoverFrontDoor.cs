using Lingran.Auth;
using Lingran.Cover;
using Lingran.FastTcp.Appearance;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Lingran.ServerHost;

/// <summary>
/// Composes the FastTCP bootstrap-token endpoint onto a real Cover HTTPS front door. The returned options install
/// the opaque Bearer authentication scheme in Cover's private container and run the endpoint before the cover
/// site. Requests for any other path leave Cover's normal response pipeline untouched. The endpoint keeps the
/// front-door policy: TLS 1.3 only, no Early-Data, an opaque Bearer credential, and short-lived tokens bound to
/// the client address and FastTCP destination port.
/// </summary>
public static class FastTcpBootstrapCoverFrontDoor
{
    /// <summary>Returns a copy of <paramref name="options"/> with the authenticated bootstrap route attached.</summary>
    public static CoverServerOptions AddFastTcpBootstrap(CoverServerOptions options,
        FakeTcpBootstrapTokenAuthority authority, int targetPort, TimeProvider? timeProvider = null,
        string path = FastTcpBootstrapEndpoint.DefaultPath, IBearerTokenStore? bearerTokenStore = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(authority);
        if (targetPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(targetPort));
        if (string.IsNullOrWhiteSpace(path) || !path.StartsWith('/')) throw new ArgumentException("The bootstrap path must be absolute.", nameof(path));
        CoverRequestPreprocessor? priorPreprocessor = options.Preprocessor;
        Action<IServiceCollection>? priorConfigure = options.ConfigureServices;
        object gate = new();
        FastTcpBootstrapEndpoint? endpoint = null;
        return new CoverServerOptions
        {
            Mode = options.Mode,
            Welcome = options.Welcome,
            Static = options.Static,
            Mirror = options.Mirror,
            Certificates = options.Certificates,
            Listeners = options.Listeners,
            ListenAddress = options.ListenAddress,
            ListenPort = options.ListenPort,
            EnableHttp1 = options.EnableHttp1,
            EnableHttp2 = options.EnableHttp2,
            EnableHttp3 = options.EnableHttp3,
            TlsProtocols = options.TlsProtocols,
            ManagementPort = options.ManagementPort,
            Http3TunnelHandler = options.Http3TunnelHandler,
            ConfigureServices = services =>
            {
                priorConfigure?.Invoke(services);
                services.TryAddSingleton(timeProvider ?? TimeProvider.System);
                if (bearerTokenStore is not null) services.TryAddSingleton<IBearerTokenStore>(bearerTokenStore);
                services.AddOpaqueBearerToken();
            },
            Preprocessor = async (context, cancellationToken) =>
            {
                if (priorPreprocessor is not null && await priorPreprocessor(context, cancellationToken).ConfigureAwait(false))
                    return true;
                FastTcpBootstrapEndpoint local;
                lock (gate)
                {
                    endpoint ??= FastTcpBootstrapEndpoint.Create(context.RequestServices, authority, targetPort, path);
                    local = endpoint;
                }
                return await local.HandleAsync(context, cancellationToken).ConfigureAwait(false);
            },
        };
    }
}
