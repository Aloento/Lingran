using System.Net;
using System.Text;

namespace Lingran.FastTcp.Linux;

/// <summary>
/// Pure, host-independent validation of the Linux TUN prototype addressing. The operator creates a dedicated
/// TUN interface and connected subnet inside an isolated network namespace; these checks reject ambiguous names
/// and non-unicast/loopback addresses before any P/Invoke touches /dev/net/tun.
/// </summary>
public static class LinuxTunPreflight
{
    public const int MaxInterfaceNameBytes = 15;

    public static void ValidateConfiguration(string interfaceName, IPAddress localAddress, IPAddress targetAddress)
    {
        ArgumentNullException.ThrowIfNull(interfaceName);
        ArgumentNullException.ThrowIfNull(localAddress);
        ArgumentNullException.ThrowIfNull(targetAddress);
        if (interfaceName is "." or "..")
        {
            throw new ArgumentException("The interface name must not be '.' or '..'.", nameof(interfaceName));
        }

        int byteLength = Encoding.UTF8.GetByteCount(interfaceName);
        if (byteLength is < 1 or > MaxInterfaceNameBytes)
        {
            throw new ArgumentException($"A Linux interface name must be 1..{MaxInterfaceNameBytes} UTF-8 bytes.", nameof(interfaceName));
        }

        foreach (char character in interfaceName)
        {
            if (!(char.IsAsciiLetterOrDigit(character) || character is '_' or '-' or '.'))
            {
                throw new ArgumentException("The interface name may contain only ASCII letters, digits, '_', '-' and '.' so printed runbook commands stay unambiguous.", nameof(interfaceName));
            }
        }

        EnsureUsableUnicast(localAddress, nameof(localAddress), "local");
        EnsureUsableUnicast(targetAddress, nameof(targetAddress), "target");
        if (localAddress.Equals(targetAddress))
        {
            throw new ArgumentException("The local address and target address must differ; the target is the intercepted virtual peer.", nameof(targetAddress));
        }
    }

    private static void EnsureUsableUnicast(IPAddress address, string parameterName, string role)
    {
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            throw new ArgumentException($"The {role} address must be IPv4; the prepared TUN prototype configures an IPv4 /30 only.", parameterName);
        }

        byte[] bytes = address.GetAddressBytes();
        if (IPAddress.IsLoopback(address) || bytes[0] == 0 || bytes[0] >= 224)
        {
            throw new ArgumentException($"The {role} address must be a non-loopback, non-multicast, non-unspecified IPv4 address.", parameterName);
        }
    }
}
