using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Lingran.FastTcp.WinDivert;

/// <summary>
/// C# view of the current Windows process token used by the privileged preflight: effective Administrator group
/// membership, token elevation, elevation type and mandatory integrity level. Read-only P/Invoke over advapi32/kernel32;
/// it never tries to elevate or change the token.
/// </summary>
public sealed record WindowsTokenInfo
{
    public bool IsWindows { get; init; }
    public bool Is64BitProcess { get; init; }
    public string UserName { get; init; } = "";
    public bool IsAdministrator { get; init; }
    public bool IsElevated { get; init; }
    public string ElevationType { get; init; } = "";
    public string IntegrityLevel { get; init; } = "";
    public uint IntegrityRid { get; init; }

    public string Summary => IsWindows
        ? $"user={UserName} x64={Is64BitProcess} admin_member={IsAdministrator} elevated={IsElevated} elevation_type={ElevationType} integrity={IntegrityLevel}(0x{IntegrityRid:X4})"
        : "not running on Windows";

    private const uint TokenQuery = 0x0008;
    private const uint TokenDuplicate = 0x0002;
    private const int TokenGroupsClass = 2;
    private const int TokenElevationTypeClass = 18;
    private const int TokenElevationClass = 20;
    private const int TokenIntegrityLevelClass = 25;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(nint tokenHandle, int tokenInformationClass, nint tokenInformation, uint tokenInformationLength, out uint returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool EqualSid(nint sid1, nint sid2);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertStringSidToSid(string stringSid, out nint sid);

    [DllImport("advapi32.dll")]
    private static extern nint GetSidSubAuthority(nint sid, uint subAuthority);

    [DllImport("advapi32.dll")]
    private static extern nint GetSidSubAuthorityCount(nint sid);

    [DllImport("kernel32.dll")]
    private static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint memory);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(nint handle);

    /// <summary>Returns the effective token facts without requesting elevation; throws Win32Exception on query failure.</summary>
    public static WindowsTokenInfo Probe()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WindowsTokenInfo { IsWindows = false, Is64BitProcess = Environment.Is64BitProcess };
        }

        if (!OpenProcessToken(GetCurrentProcess(), TokenQuery | TokenDuplicate, out nint token))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken(TokenQuery) failed.");
        }

        try
        {
            bool isElevated = false;
            nint elevationBuffer = Marshal.AllocHGlobal(sizeof(uint));
            try
            {
                if (!GetTokenInformation(token, TokenElevationClass, elevationBuffer, sizeof(uint), out _))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenElevation) failed.");
                }

                isElevated = Marshal.ReadInt32(elevationBuffer) != 0;
            }
            finally
            {
                Marshal.FreeHGlobal(elevationBuffer);
            }

            uint elevationTypeValue = 0;
            nint typeBuffer = Marshal.AllocHGlobal(sizeof(uint));
            try
            {
                if (!GetTokenInformation(token, TokenElevationTypeClass, typeBuffer, sizeof(uint), out _))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenElevationType) failed.");
                }

                elevationTypeValue = unchecked((uint)Marshal.ReadInt32(typeBuffer));
            }
            finally
            {
                Marshal.FreeHGlobal(typeBuffer);
            }

            string elevationType = elevationTypeValue switch
            {
                1 => "Default",
                2 => "Full",
                3 => "Limited",
                _ => "Unknown(" + elevationTypeValue.ToString(System.Globalization.CultureInfo.InvariantCulture) + ")",
            };

            uint integrityRid = 0;
            nint integrityBuffer = 0;
            try
            {
                _ = GetTokenInformation(token, TokenIntegrityLevelClass, 0, 0, out uint needed);
                if (needed == 0)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenIntegrityLevel) size query failed.");
                }

                integrityBuffer = Marshal.AllocHGlobal((int)needed);
                if (!GetTokenInformation(token, TokenIntegrityLevelClass, integrityBuffer, needed, out _))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenIntegrityLevel) failed.");
                }

                nint sid = Marshal.ReadIntPtr(integrityBuffer);
                nint countPtr = GetSidSubAuthorityCount(sid);
                byte count = Marshal.ReadByte(countPtr);
                if (count == 0)
                {
                    throw new Win32Exception("Token integrity SID has no sub-authorities.");
                }

                nint ridPtr = GetSidSubAuthority(sid, (uint)(count - 1));
                integrityRid = unchecked((uint)Marshal.ReadInt32(ridPtr));
            }
            finally
            {
                if (integrityBuffer != 0)
                {
                    Marshal.FreeHGlobal(integrityBuffer);
                }
            }

            string integrity = integrityRid switch
            {
                0x0000 => "Untrusted",
                0x1000 => "Low",
                0x2000 => "Medium",
                0x2100 => "MediumPlus",
                0x3000 => "High",
                0x4000 => "System",
                0x5000 => "ProtectedProcess",
                _ => "Unknown",
            };

            if (!ConvertStringSidToSid("S-1-5-32-544", out nint administratorsSid))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ConvertStringSidToSid(Administrators) failed.");
            }

            bool isAdministrator = false;
            try
            {
                // TokenGroups carries SE_GROUP_ENABLED (0x4) and SE_GROUP_USE_FOR_DENY_ONLY (0x10). A filtered UAC
                // token keeps Administrators as deny-only, which must not count as effective membership.
                _ = GetTokenInformation(token, TokenGroupsClass, 0, 0, out uint groupsNeeded);
                if (groupsNeeded == 0)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenGroups) size query failed.");
                }

                nint groupsBuffer = Marshal.AllocHGlobal((int)groupsNeeded);
                try
                {
                    if (!GetTokenInformation(token, TokenGroupsClass, groupsBuffer, groupsNeeded, out _))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenGroups) failed.");
                    }

                    int groupCount = Marshal.ReadInt32(groupsBuffer);
                    int firstEntry = IntPtr.Size == 8 ? 8 : 4;
                    int entrySize = IntPtr.Size == 8 ? 16 : 8;
                    for (int index = 0; index < groupCount; index++)
                    {
                        nint entry = groupsBuffer + firstEntry + (index * entrySize);
                        nint sid = Marshal.ReadIntPtr(entry);
                        uint attributes = unchecked((uint)Marshal.ReadInt32(entry, IntPtr.Size));
                        const uint SeGroupEnabled = 0x00000004;
                        const uint SeGroupUseForDenyOnly = 0x00000010;
                        if ((attributes & SeGroupEnabled) != 0 && (attributes & SeGroupUseForDenyOnly) == 0 && EqualSid(sid, administratorsSid))
                        {
                            isAdministrator = true;
                            break;
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(groupsBuffer);
                }
            }
            finally
            {
                _ = LocalFree(administratorsSid);
            }

            string userName = string.IsNullOrEmpty(Environment.UserDomainName)
                ? Environment.UserName
                : Environment.UserDomainName + "\\" + Environment.UserName;
            return new WindowsTokenInfo
            {
                IsWindows = true,
                Is64BitProcess = Environment.Is64BitProcess,
                UserName = userName,
                IsAdministrator = isAdministrator,
                IsElevated = isElevated,
                ElevationType = elevationType,
                IntegrityLevel = integrity,
                IntegrityRid = integrityRid,
            };
        }
        finally
        {
            _ = CloseHandle(token);
        }
    }
}
