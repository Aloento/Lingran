using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.KernelGateway;

/// <summary>A validated IPv4 or IPv6 CIDR prefix. Host bits are masked to the network address.</summary>
public sealed class KernelGatewayCidr
{
    private readonly byte[] _network;

    private KernelGatewayCidr(byte[] network, int prefixLength, AddressFamily family)
    {
        _network = network;
        PrefixLength = prefixLength;
        AddressFamily = family;
    }

    public AddressFamily AddressFamily { get; }
    public int PrefixLength { get; }

    public static KernelGatewayCidr Parse(string text)
        => TryParse(text, out KernelGatewayCidr? cidr) ? cidr!
            : throw new FormatException("Invalid CIDR prefix: " + text);

    public static bool TryParse(string? text, out KernelGatewayCidr? cidr)
    {
        cidr = null;
        if (string.IsNullOrEmpty(text) || string.IsNullOrWhiteSpace(text) || text != text.Trim()) return false;
        int slash = text.IndexOf('/');
        if (slash <= 0 || slash != text.LastIndexOf('/') || slash == text.Length - 1) return false;
        string addressText = text[..slash];
        if (!IPAddress.TryParse(addressText, out IPAddress? address)) return false;
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) return false;
        if (!int.TryParse(text.AsSpan(slash + 1), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out int prefix)) return false;
        int bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix < 0 || prefix > bits) return false;
        byte[] bytes = address.GetAddressBytes();
        if (bytes.Length * 8 != bits) return false;
        byte[] network = new byte[bytes.Length];
        int whole = prefix / 8;
        int remainder = prefix % 8;
        for (int i = 0; i < whole; i++) network[i] = bytes[i];
        if (remainder != 0) network[whole] = (byte)(bytes[whole] & (0xFF << (8 - remainder)));
        cidr = new KernelGatewayCidr(network, prefix, address.AddressFamily);
        return true;
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily) return false;
        byte[] candidate = address.GetAddressBytes();
        if (candidate.Length != _network.Length) return false;
        int whole = PrefixLength / 8;
        for (int i = 0; i < whole; i++) if (candidate[i] != _network[i]) return false;
        int remainder = PrefixLength % 8;
        if (remainder != 0)
        {
            int mask = 0xFF << (8 - remainder);
            if ((candidate[whole] & mask) != _network[whole]) return false;
        }
        return true;
    }

    public override string ToString()
        => new IPAddress(_network).ToString() + "/" + PrefixLength.ToString(System.Globalization.CultureInfo.InvariantCulture);
}
