namespace TsubasaSharp.V1.Tun.Linux;

[Flags]
public enum LinuxTunFeatureFlags
{
    None = 0,
    MultiQueue = 0x0100,
    VirtioNetHeader = 0x4000,
}

/// <summary>Options for opening the Linux /dev/net/tun character device with IFF_TUN | IFF_NO_PI.</summary>
public sealed record LinuxTunOpenOptions
{
    public string InterfaceName { get; init; } = "ts-tun0";
    public int Mtu { get; init; } = 1500;
    /// <summary>Only None is supported this round; setting MultiQueue or VirtioNetHeader is rejected explicitly.</summary>
    public LinuxTunFeatureFlags Features { get; init; } = LinuxTunFeatureFlags.None;

    internal void Validate()
    {
        LinuxInterfaceName.Validate(InterfaceName, nameof(InterfaceName));
        if (Mtu is < 576 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(Mtu), Mtu, "MTU must be between 576 and 65535.");
        }
        const LinuxTunFeatureFlags known = LinuxTunFeatureFlags.MultiQueue | LinuxTunFeatureFlags.VirtioNetHeader;
        if ((Features & ~known) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(Features), Features, "Unknown Linux TUN feature bits.");
        }
        if ((Features & known) != 0)
        {
            throw new NotSupportedException("Linux TUN multi-queue and virtio-net-header modes are not supported by this packet boundary; configure Features = None.");
        }
    }
}

internal static class LinuxInterfaceName
{
    public static void Validate(string? name, string parameterName)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 15)
        {
            throw new ArgumentException("A Linux interface name must contain 1 to 15 characters.", parameterName);
        }
        if (name is "." or "..")
        {
            throw new ArgumentException("A Linux interface name cannot be dot or dot-dot.", parameterName);
        }
        for (int index = 0; index < name.Length; index++)
        {
            char value = name[index];
            bool valid = value is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-' or '_' or '.';
            if (!valid || (index == 0 && value == '-'))
            {
                throw new ArgumentException("A Linux interface name may use ASCII letters, digits, dot, underscore and hyphen, and cannot start with a hyphen.", parameterName);
            }
        }
    }
}
