using System.Diagnostics;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Guarded real-macOS gate for the production LaunchDaemon installer. It uses a unique test label and /bin/sleep to
/// prove that the rendered plist is accepted by launchctl, that status/liveness/ownership checks are real, that a
/// modified plist is refused without unloading, and that uninstall bootouts and removes only its owned files. It does
/// not start ServerHost or exercise the L3 data plane, and /bin/sleep is not a production service payload.
/// </summary>
public sealed class MacOsLaunchDaemonIntegrationTests
{
    private const string GateVariable = "TSUBASA_MACOS_L3_SERVICE_GATE";
    private const string EvidenceVariable = "TSUBASA_MACOS_L3_SERVICE_GATE_EVIDENCE";

    private static bool GateEnabled()
    {
        if (Environment.GetEnvironmentVariable(GateVariable) != "1")
        {
            Console.WriteLine("[macos-service-gate] skipped: " + GateVariable + " is not 1.");
            return false;
        }
        Assert.True(OperatingSystem.IsMacOS(), GateVariable + "=1 is only supported on macOS.");
        Assert.True(Environment.IsPrivilegedProcess, GateVariable + "=1 requires root privileges for the system launchd domain.");
        return true;
    }

    private static void RecordGateSuccess(string marker)
    {
        string line = "[macos-service-gate] " + marker + " completed";
        string? evidence = Environment.GetEnvironmentVariable(EvidenceVariable);
        if (!string.IsNullOrEmpty(evidence)) File.AppendAllText(evidence, line + "\n");
        Console.WriteLine(line);
    }

    private static async Task<(int ExitCode, string Output, string Error)> RunToolAsync(string file, params string[] arguments)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = file,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        using Process process = new() { StartInfo = startInfo };
        Assert.True(process.Start(), "Could not start " + file + ".");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, await stdout, await stderr);
    }

    private static async Task ForceCleanupAsync(L3MacOsLaunchDaemonInstaller installer, L3MacOsLaunchDaemonLayout layout)
    {
        try { await installer.UninstallAsync(layout); }
        catch (Exception exception) { Console.WriteLine("[macos-service-gate] normal cleanup warning: " + exception.Message); }
        try { await RunToolAsync("/bin/launchctl", "bootout", "system/" + layout.Label); }
        catch (Exception exception) { Console.WriteLine("[macos-service-gate] forced bootout warning: " + exception.Message); }
        foreach (string path in new[] { layout.PlistPath, layout.OwnershipPath })
        {
            try { if (File.Exists(path)) File.Delete(path); }
            catch (Exception exception) { Console.WriteLine("[macos-service-gate] forced file cleanup warning: " + exception.Message); }
        }
    }

    [Fact]
    public async Task Real_launchctl_install_accepts_rendered_plist_refuses_modified_ownership_and_cleans_up()
    {
        if (!GateEnabled()) return;
        if (!OperatingSystem.IsMacOS()) return;
        string suffix = Guid.NewGuid().ToString("N")[..12];
        var layout = new L3MacOsLaunchDaemonLayout { Label = "com.tsubasasharp.l3gate." + suffix };
        var definition = new L3MacOsLaunchDaemonDefinition
        {
            ProgramArguments = ["/bin/sleep", "30"],
            WorkingDirectory = "/",
            Layout = layout,
        };
        var installer = new L3MacOsLaunchDaemonInstaller();
        byte[]? originalPlist = null;
        try
        {
            Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, await installer.InstallAsync(definition));
            originalPlist = File.ReadAllBytes(layout.PlistPath);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead,
                File.GetUnixFileMode(layout.PlistPath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(layout.OwnershipPath));
            var lint = await RunToolAsync("/usr/bin/plutil", "-lint", layout.PlistPath);
            Assert.True(lint.ExitCode == 0, "plutil -lint failed: " + lint.Error + lint.Output);

            L3MacOsLaunchDaemonStatus status = await installer.GetStatusAsync(layout);
            Assert.Equal(L3MacOsLaunchDaemonOwnership.Owned, status.Ownership);
            Assert.True(status.Loaded);
            Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.AlreadyInstalled, await installer.InstallAsync(definition));

            await File.AppendAllTextAsync(layout.PlistPath, "\n");
            L3MacOsLaunchDaemonStatus modified = await installer.GetStatusAsync(layout);
            Assert.Equal(L3MacOsLaunchDaemonOwnership.Modified, modified.Ownership);
            L3MacOsLaunchDaemonException refusal = await Assert.ThrowsAsync<L3MacOsLaunchDaemonException>(() => installer.UninstallAsync(layout));
            Assert.Equal(L3MacOsLaunchDaemonErrorCodes.Modified, refusal.Code);
            Assert.True(File.Exists(layout.PlistPath));
            Assert.True((await installer.GetStatusAsync(layout)).Loaded);

            File.WriteAllBytes(layout.PlistPath, originalPlist);
            Assert.Equal(L3MacOsLaunchDaemonUninstallOutcome.Uninstalled, await installer.UninstallAsync(layout));
            Assert.False(File.Exists(layout.PlistPath));
            Assert.False(File.Exists(layout.OwnershipPath));
            L3MacOsLaunchDaemonStatus absent = await installer.GetStatusAsync(layout);
            Assert.Equal(L3MacOsLaunchDaemonOwnership.Absent, absent.Ownership);
            Assert.False(absent.Loaded);
            originalPlist = null;
            RecordGateSuccess("launchctl-install-status-ownership-uninstall");
        }
        finally
        {
            if (originalPlist is not null && File.Exists(layout.PlistPath))
            {
                try { File.WriteAllBytes(layout.PlistPath, originalPlist); }
                catch (Exception exception) { Console.WriteLine("[macos-service-gate] restore warning: " + exception.Message); }
            }
            await ForceCleanupAsync(installer, layout);
        }
    }
}
