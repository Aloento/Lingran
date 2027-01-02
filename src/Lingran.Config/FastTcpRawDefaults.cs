namespace Lingran.Config;

/// <summary>Shared defaults used when raw FastTCP settings are omitted.</summary>
public static class FastTcpRawDefaults
{
    /// <summary>Environment variable name used when no explicit admission key environment name is configured.</summary>
    public const string AdmissionKeyEnvironment = ConfigDefaults.FastTcpRawAdmissionKeyEnvironment;

    /// <summary>Derives the default dedicated raw listener port as the service port plus one (for example 8443 to 8444).</summary>
    public static bool TryGetPort(int servicePort, out int rawPort)
    {
        if (servicePort is >= 1 and <= 65535 - ConfigDefaults.FastTcpRawDefaultPortOffset)
        {
            rawPort = servicePort + ConfigDefaults.FastTcpRawDefaultPortOffset;
            return true;
        }
        rawPort = 0;
        return false;
    }

    /// <summary>Derives the cover front-door base URI from the HTTPS node endpoint, preserving its host and port.</summary>
    public static Uri? TryCreateCoverBaseUri(Uri? endpoint)
    {
        if (endpoint is null || !endpoint.IsAbsoluteUri || endpoint.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(endpoint.Host))
            return null;
        string authority = endpoint.GetLeftPart(UriPartial.Authority);
        return string.IsNullOrWhiteSpace(authority)
            ? null
            : Uri.TryCreate(authority + "/", UriKind.Absolute, out Uri? cover) ? cover : null;
    }
}