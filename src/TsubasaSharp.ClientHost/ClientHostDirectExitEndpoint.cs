using System.Net;

namespace TsubasaSharp.ClientHost;

/// <summary>
/// Optional capability of a direct TCP exit: reveal the actual remote endpoint it is connected to.
/// Callers use this to protect the live tunnel path from OS capture; exits that do not implement it
/// remain usable by the entry listener, while TUN startup fails closed when no live endpoint is available.
/// </summary>
public interface IClientHostDirectExitEndpoint
{
    /// <summary>The connected remote IP endpoint, or null before connection and after close.</summary>
    IPEndPoint? ConnectedRemoteEndPoint { get; }
}
