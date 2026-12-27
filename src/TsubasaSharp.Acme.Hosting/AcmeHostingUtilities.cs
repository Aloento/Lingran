using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

namespace TsubasaSharp.Acme.Hosting;

internal static class AcmeHostingUtilities
{
    public static IPEndPoint[] ReadEndpoints(WebApplication app)
    {
        IServer server = app.Services.GetRequiredService<IServer>();
        IServerAddressesFeature? feature = server.Features.Get<IServerAddressesFeature>();
        if (feature is null || feature.Addresses.Count == 0)
        {
            throw new InvalidOperationException("The host did not report any listening address after starting.");
        }

        List<IPEndPoint> endpoints = [];
        foreach (string address in feature.Addresses)
        {
            if (!Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) || uri.Port is < 1 or > 65535)
            {
                throw new InvalidOperationException("The host reported an unsupported listening address.");
            }

            string host = uri.Host.Trim('[', ']');
            IPAddress? ip = IPAddress.TryParse(host, out IPAddress? parsed)
                ? parsed
                : string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ? IPAddress.Loopback : null;
            if (ip is null)
            {
                throw new InvalidOperationException("The host reported a listening address that is not an IP literal.");
            }

            endpoints.Add(new IPEndPoint(ip, uri.Port));
        }

        return endpoints.ToArray();
    }
}