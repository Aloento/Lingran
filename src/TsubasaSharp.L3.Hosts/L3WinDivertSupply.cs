using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Pinned supply facts for the phase-2 WinDivert data plane. Binaries are never vendored in this repository: the
/// elevated CI workflow downloads the official v2.2.2 release, and the backend re-verifies the same hashes and the
/// driver Authenticode signature (WinVerifyTrust) from the operator-supplied directory at preflight. Shipping remains
/// subject to releaseApproved=false in WinDivertNativeSupply.json (LGPLv3 obligations and third-party driver trust
/// decision).
/// </summary>
internal static class L3WinDivertSupply
{
    public const string Version = "2.2.2";
    public const string ArchiveSha256 = "63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15";
    public const string DllSha256 = "C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2";
    public const string SysSha256 = "8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2";

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWinTrustData);

    public static ValueTask ValidateAsync(string directory, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (!Directory.Exists(directory)) throw new L3GatewayException($"WinDivert directory was not found at '{directory}'.");
        string dllPath = Path.Combine(directory, "WinDivert.dll");
        string sysPath = Path.Combine(directory, "WinDivert64.sys");
        VerifyFile(dllPath, DllSha256, "WinDivert.dll");
        VerifyFile(sysPath, SysSha256, "WinDivert64.sys");
        VerifyAuthenticode(sysPath);
        return ValueTask.CompletedTask;
    }

    private static void VerifyFile(string path, string expectedSha256, string name)
    {
        if (!File.Exists(path)) throw new L3GatewayException($"{name} was not found at '{path}'; supply the official WinDivert {Version} x64 directory (no vendoring in-repo).");
        byte[] hash = SHA256.HashData(File.ReadAllBytes(path));
        string actual = Convert.ToHexString(hash);
        if (!string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
            throw new L3GatewayException($"{name} SHA-256 mismatch: got {actual}, expected pinned {expectedSha256} (official WinDivert {Version} x64).");
    }

    // Uses the OS trust policy directly (WinVerifyTrust with WINTRUST_ACTION_GENERIC_VERIFY_V2) instead of spawning
    // PowerShell, so verification does not depend on PSModulePath or an interactive profile.
    private static void VerifyAuthenticode(string path)
    {
        IntPtr pathPtr = Marshal.StringToCoTaskMemUni(path);
        IntPtr filePtr = IntPtr.Zero;
        IntPtr dataPtr = IntPtr.Zero;
        try
        {
            var file = new WinTrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = pathPtr,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero,
            };
            filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(file, filePtr, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE (offline gate; hash pinning is checked above)
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = filePtr,
                dwStateAction = 1, // WTD_STATEACTION_VERIFY
            };
            dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
            Marshal.StructureToPtr(data, dataPtr, false);
            Guid action = GenericVerifyV2;
            int status = WinVerifyTrust(IntPtr.Zero, ref action, dataPtr);
            WinTrustData close = Marshal.PtrToStructure<WinTrustData>(dataPtr);
            close.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            Marshal.StructureToPtr(close, dataPtr, false);
            _ = WinVerifyTrust(IntPtr.Zero, ref action, dataPtr);
            if (status != 0)
                throw new L3GatewayException($"WinDivert64.sys Authenticode verification failed (WinVerifyTrust status 0x{status:X8}).");
        }
        finally
        {
            if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
            if (filePtr != IntPtr.Zero) Marshal.FreeHGlobal(filePtr);
            Marshal.FreeCoTaskMem(pathPtr);
        }
    }
}
