using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Lingran.FastTcp.WinDivert;

public sealed class WinDivertSupplyException : Exception
{
    public WinDivertSupplyException(string message) : base(message) { }
    public WinDivertSupplyException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>
/// Pinned supply data for the official WinDivert 2.2.2 release (basil00/WinDivert, WinDivert-2.2.2-A.zip). Windows
/// x64 archives distribute the unmodified official DLL and driver beside each application; an explicit directory still
/// overrides the bundled location. The loader re-verifies both SHA-256 digests and the driver's Authenticode signature
/// before loading the DLL.
/// </summary>
public static class WinDivertSupply
{
    public const string Version = "2.2.2";
    public const string ArchiveName = "WinDivert-2.2.2-A.zip";
    public const string ArchiveSha256 = "63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15";
    public const string DllSha256 = "C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2";
    public const string SysSha256 = "8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2";

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, nint pWinTrustData);

    /// <summary>Verifies presence, pinned SHA-256 hashes and (for the driver) Authenticode on the supplied x64 directory.</summary>
    public static void ValidateDirectory(string directory)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("WinDivert supply validation is supported only on Windows.");
        }

        if (!Environment.Is64BitProcess)
        {
            throw new PlatformNotSupportedException("The FastTCP WinDivert prototype currently supports x64 processes only (WINDIVERT_ADDRESS layout).");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (!Directory.Exists(directory))
        {
            throw new WinDivertSupplyException($"WinDivert directory was not found at '{directory}'.");
        }

        string dllPath = Path.Combine(directory, "WinDivert.dll");
        string sysPath = Path.Combine(directory, "WinDivert64.sys");
        VerifyFileHash(dllPath, DllSha256, "WinDivert.dll");
        VerifyFileHash(sysPath, SysSha256, "WinDivert64.sys");
        VerifyAuthenticode(sysPath);
    }

    private static void VerifyFileHash(string path, string expectedSha256, string name)
    {
        if (!File.Exists(path))
        {
            throw new WinDivertSupplyException($"{name} was not found at '{path}'. Reinstall the Windows x64 archive or supply the official WinDivert {Version} x64 directory.");
        }

        byte[] hash = SHA256.HashData(File.ReadAllBytes(path));
        string actual = Convert.ToHexString(hash);
        if (!string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new WinDivertSupplyException($"{name} SHA-256 mismatch: got {actual}, expected pinned {expectedSha256} (official WinDivert {Version} x64).");
        }
    }

    private static void VerifyAuthenticode(string path)
    {
        nint pathPtr = Marshal.StringToCoTaskMemUni(path);
        nint filePtr = 0;
        nint dataPtr = 0;
        try
        {
            WinTrustFileInfo file = new()
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = pathPtr,
                hFile = 0,
                pgKnownSubject = 0,
            };
            filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(file, filePtr, false);
            WinTrustData data = new()
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE (offline hash-pinned gate; revocation is not checked)
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = filePtr,
                dwStateAction = 1, // WTD_STATEACTION_VERIFY
            };
            dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
            Marshal.StructureToPtr(data, dataPtr, false);
            Guid action = GenericVerifyV2;
            int status = WinVerifyTrust(0, ref action, dataPtr);
            WinTrustData close = Marshal.PtrToStructure<WinTrustData>(dataPtr);
            close.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            Marshal.StructureToPtr(close, dataPtr, false);
            _ = WinVerifyTrust(0, ref action, dataPtr);
            if (status != 0)
            {
                throw new WinDivertSupplyException($"WinDivert64.sys Authenticode verification failed (WinVerifyTrust status 0x{status:X8}).");
            }
        }
        finally
        {
            if (dataPtr != 0) Marshal.FreeHGlobal(dataPtr);
            if (filePtr != 0) Marshal.FreeHGlobal(filePtr);
            Marshal.FreeCoTaskMem(pathPtr);
        }
    }
}
