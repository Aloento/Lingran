using System.Security.Cryptography;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Pinned supply facts for the phase-2 WinDivert data plane. Binaries are never vendored in this repository: the
/// elevated CI workflow downloads the official v2.2.2 release, and the backend re-verifies the same hashes and the
/// driver Authenticode signature from the operator-supplied directory at preflight. Shipping remains subject to
/// releaseApproved=false in WinDivertNativeSupply.json (LGPLv3 obligations and third-party driver trust decision).
/// </summary>
internal static class L3WinDivertSupply
{
    public const string Version = "2.2.2";
    public const string ArchiveSha256 = "63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15";
    public const string DllSha256 = "C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2";
    public const string SysSha256 = "8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2";

    public static async ValueTask ValidateAsync(string powershellPath, string directory, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (!Directory.Exists(directory)) throw new L3GatewayException($"WinDivert directory was not found at '{directory}'.");
        string dllPath = Path.Combine(directory, "WinDivert.dll");
        string sysPath = Path.Combine(directory, "WinDivert64.sys");
        VerifyFile(dllPath, DllSha256, "WinDivert.dll", signed: false);
        VerifyFile(sysPath, SysSha256, "WinDivert64.sys", signed: true);
        string script = "$sig = Get-AuthenticodeSignature -LiteralPath " + Quote(sysPath) + "; "
            + "if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) { Write-Output ('INVALID:' + $sig.Status); exit 3 }; "
            + "Write-Output ('VALID:' + $sig.SignerCertificate.Subject)";
        IL3CommandRunner runner = new L3ProcessCommandRunner();
        L3CommandResult result = await runner.RunAsync(powershellPath, new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script }, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0 || !result.StandardOutput.TrimStart().StartsWith("VALID:", StringComparison.Ordinal))
            throw new L3GatewayException($"WinDivert64.sys Authenticode verification failed (exit {result.ExitCode}): {result.StandardOutput.Trim()} {result.StandardError.Trim()}");
    }

    private static void VerifyFile(string path, string expectedSha256, string name, bool signed)
    {
        if (!File.Exists(path)) throw new L3GatewayException($"{name} was not found at '{path}'; supply the official WinDivert {Version} x64 directory (no vendoring in-repo).");
        byte[] hash = SHA256.HashData(File.ReadAllBytes(path));
        string actual = Convert.ToHexString(hash);
        if (!string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
            throw new L3GatewayException($"{name} SHA-256 mismatch: got {actual}, expected pinned {expectedSha256} (official WinDivert {Version} x64).");
    }

    private static string Quote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
}
