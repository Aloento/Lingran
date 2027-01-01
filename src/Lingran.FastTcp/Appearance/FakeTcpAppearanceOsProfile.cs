namespace Lingran.FastTcp.Appearance;

/// <summary>Operating-system shaped SYN/SYN-ACK templates. Values follow a black-box Tsubasa v314.72 capture:
/// client MSS 1460 / window scale 8 / SACKOK / window 64240 and server MSS 1440 / window scale 9 / window 43200,
/// with no unknown TCP options. TCP timestamps are opt-in because adding 12 option bytes on data segments lowers
/// the record-look datagram budget from 1435 to 1423 bytes.</summary>
public enum FakeTcpAppearanceOsTemplate
{
    Linux,
    Windows,
}

/// <summary>Immutable per-OS SYN window, MSS and window-scale values used by both appearance endpoints.</summary>
public readonly record struct FakeTcpAppearanceOsProfile(
    int ClientMss, byte ClientWindowScale, ushort ClientWindow,
    int ServerMss, byte ServerWindowScale, ushort ServerWindow)
{
    public static FakeTcpAppearanceOsProfile For(FakeTcpAppearanceOsTemplate template)
        => template switch
        {
            FakeTcpAppearanceOsTemplate.Windows => new(1460, 8, 64240, 1460, 8, 65535),
            _ => new(1460, 8, 64240, 1440, 9, 43200),
        };
}
