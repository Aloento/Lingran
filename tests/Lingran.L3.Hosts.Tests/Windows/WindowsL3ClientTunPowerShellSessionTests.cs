using System.Diagnostics;
using System.Text.Json;
using Lingran.L3.Hosts.Windows;
using Lingran.Tun.Host.Platforms.Windows;
using Lingran.Tun.Windows;
using Xunit.Abstractions;

namespace Lingran.L3.Hosts.Tests.Windows;

/// <summary>
/// Real Windows PowerShell worker protocol tests (read-only snapshot operations; no administrator rights needed).
/// They verify that one pre-warmed powershell.exe serves repeated framed requests instead of starting a new process per
/// snapshot, that worker errors are surfaced without killing the session, and that dispose terminates the process tree.
/// Full apply/rollback and the fixed ten-second reservation gate are exercised by the elevated E2E workflow.
/// </summary>
public sealed class WindowsL3ClientTunPowerShellSessionTests
{
    private readonly ITestOutputHelper _output;

    public WindowsL3ClientTunPowerShellSessionTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task WarmupAndRepeatedSnapshotsUseSingleWarmPowerShellProcess()
    {
        if (!OperatingSystem.IsWindows()) return;
        var warmup = Stopwatch.StartNew();
        await using var session = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, WindowsL3ClientTunBackend.PowerShellWorkerScript);
        await session.WarmupAsync();
        warmup.Stop();
        int? processId = session.LastProcessId;
        Assert.Equal(1, session.ProcessStartCount);
        Assert.True(session.HasLiveProcess);

        var snapshots = Stopwatch.StartNew();
        const int count = 6;
        for (int index = 0; index < count; index++)
        {
            string response = await session.SendAsync("{\"op\":\"snapshot\"}");
            using JsonDocument document = JsonDocument.Parse(response);
            Assert.True(document.RootElement.GetProperty("ok").GetBoolean());
            JsonElement snapshot = document.RootElement.GetProperty("snapshot");
            Assert.Equal(JsonValueKind.Array, snapshot.GetProperty("adapters").ValueKind);
            Assert.Equal(JsonValueKind.Array, snapshot.GetProperty("ipInterfaces").ValueKind);
            Assert.Equal(JsonValueKind.Array, snapshot.GetProperty("addresses").ValueKind);
            Assert.True(snapshot.GetProperty("routes").GetArrayLength() > 0);
            Assert.Equal(JsonValueKind.String, snapshot.GetProperty("routes")[0].GetProperty("DestinationPrefix").ValueKind);
        }
        snapshots.Stop();
        _output.WriteLine($"WINDOWS_POWERSHELL_SESSION_VERIFIED processes={session.ProcessStartCount} warmup_ms={warmup.ElapsedMilliseconds} snapshots={count} snapshots_ms={snapshots.ElapsedMilliseconds} pid={processId}");
        Assert.Equal(1, session.ProcessStartCount);
        Assert.Equal(processId, session.LastProcessId);
        Assert.True(session.HasLiveProcess);
    }

    [Fact]
    public async Task WorkerRejectsUnsupportedOperationAndRemainsUsableWithoutRestart()
    {
        if (!OperatingSystem.IsWindows()) return;
        await using var session = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, WindowsL3ClientTunBackend.PowerShellWorkerScript);
        WindowsPlatformBackendException failure = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await session.SendAsync("{\"op\":\"unsupported-operation\"}"));
        Assert.Equal("powershell.worker", failure.Operation);
        Assert.Contains("Unsupported", failure.Message);
        Assert.Equal(1, session.ProcessStartCount);

        WindowsPlatformBackendException mutationFailure = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await session.SendAsync("{\"op\":\"mutate\",\"operations\":[{\"kind\":\"unsupported-mutation\"}]}"));
        Assert.Equal("powershell.worker", mutationFailure.Operation);
        Assert.Contains("Unsupported Windows L3 client TUN mutation", mutationFailure.Message);
        Assert.Equal(1, session.ProcessStartCount);

        string response = await session.SendAsync("{\"op\":\"snapshot\"}");
        using JsonDocument document = JsonDocument.Parse(response);
        Assert.True(document.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal(JsonValueKind.Object, document.RootElement.GetProperty("snapshot").ValueKind);
        Assert.Equal(1, session.ProcessStartCount);
        Assert.True(session.HasLiveProcess);
    }

    [Fact]
    public async Task DisposeTerminatesOwnedWorkerAndRejectsFurtherRequests()
    {
        if (!OperatingSystem.IsWindows()) return;
        var session = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, WindowsL3ClientTunBackend.PowerShellWorkerScript);
        await session.WarmupAsync();
        int processId = session.LastProcessId ?? throw new InvalidOperationException("The PowerShell worker did not report a process id.");
        Assert.True(session.HasLiveProcess);

        await session.DisposeAsync();
        Assert.False(session.HasLiveProcess);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await session.SendAsync("{\"op\":\"snapshot\"}"));
        bool alive;
        try
        {
            using Process process = Process.GetProcessById(processId);
            alive = !process.HasExited;
        }
        catch (ArgumentException)
        {
            alive = false;
        }
        Assert.False(alive, "The owned PowerShell worker process survived session disposal.");
    }

    [Fact]
    public async Task CancellationOfInFlightRequestKillsWorkerAndNextRequestRestartsIt()
    {
        if (!OperatingSystem.IsWindows()) return;
        await using var session = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, BuildTestWorkerScript());
        await session.WarmupAsync();
        int firstProcessId = session.LastProcessId ?? throw new InvalidOperationException("The PowerShell worker did not report a process id.");
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await session.SendAsync("{\"op\":\"slow\"}", cancellation.Token));
        Assert.Equal(1, session.ProcessStartCount);
        Assert.False(session.HasLiveProcess);
        Assert.True(await WaitForProcessExitAsync(firstProcessId, TimeSpan.FromSeconds(5)), "The canceled PowerShell worker process survived.");

        string response = await session.SendAsync("{\"op\":\"fast\"}");
        Assert.Contains("\"fast\":true", response);
        Assert.Equal(2, session.ProcessStartCount);
        Assert.True(session.HasLiveProcess);
    }

    [Fact]
    public async Task MalformedWorkerFrameKillsWorkerAndNextRequestRestartsIt()
    {
        if (!OperatingSystem.IsWindows()) return;
        await using var session = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, BuildTestWorkerScript());
        await session.WarmupAsync();
        int firstProcessId = session.LastProcessId ?? throw new InvalidOperationException("The PowerShell worker did not report a process id.");

        WindowsPlatformBackendException failure = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await session.SendAsync("{\"op\":\"garbage\"}"));
        Assert.Equal("powershell.session", failure.Operation);
        Assert.Equal(1, session.ProcessStartCount);
        Assert.False(session.HasLiveProcess);
        Assert.True(await WaitForProcessExitAsync(firstProcessId, TimeSpan.FromSeconds(5)), "The protocol-faulted PowerShell worker process survived.");

        string response = await session.SendAsync("{\"op\":\"fast\"}");
        Assert.Contains("\"fast\":true", response);
        Assert.Equal(2, session.ProcessStartCount);
        Assert.True(session.HasLiveProcess);
    }

    [Fact]
    public async Task CanceledGateWaiterLeavesActiveRequestAndItsWorkerAlive()
    {
        if (!OperatingSystem.IsWindows()) return;
        await using var session = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, BuildTestWorkerScript());
        await session.WarmupAsync();
        int firstProcessId = session.LastProcessId ?? throw new InvalidOperationException("The PowerShell worker did not report a process id.");

        Task<string> active = session.SendAsync("{\"op\":\"slow\"}").AsTask();
        await Task.Delay(300);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await session.SendAsync("{\"op\":\"fast\"}", cancellation.Token));
        Assert.True(session.HasLiveProcess);
        Assert.Equal(firstProcessId, session.LastProcessId);
        Assert.Equal(1, session.ProcessStartCount);

        string activeResponse = await active;
        Assert.Contains("\"slow\":true", activeResponse);
        string nextResponse = await session.SendAsync("{\"op\":\"fast\"}");
        Assert.Contains("\"fast\":true", nextResponse);
        Assert.Equal(1, session.ProcessStartCount);
        Assert.True(session.HasLiveProcess);
    }

    private static string BuildTestWorkerScript() => """
        $prefix = '__TSL3_RESPONSE__'
        while ($true) {
            $line = [Console]::In.ReadLine()
            if ($null -eq $line) { break }
            $requestText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($line))
            $op = [string](ConvertFrom-Json -InputObject $requestText).op
            if ($op -eq 'warmup') {
                $json = '{"ok":true}'
            }
            elseif ($op -eq 'slow') {
                Start-Sleep -Milliseconds 2000
                $json = '{"ok":true,"slow":true}'
            }
            elseif ($op -eq 'garbage') {
                [Console]::Out.WriteLine($prefix + '!!!not-base64!!!')
                [Console]::Out.Flush()
                continue
            }
            else {
                $json = '{"ok":true,"fast":true}'
            }
            $encoded = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
            [Console]::Out.WriteLine($prefix + $encoded)
            [Console]::Out.Flush()
        }
        """.Replace("__TSL3_RESPONSE__", WindowsL3ClientTunBackend.ResponsePrefix, StringComparison.Ordinal);

    private static async Task<bool> WaitForProcessExitAsync(int processId, TimeSpan timeout)
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < timeout)
        {
            try
            {
                using Process process = Process.GetProcessById(processId);
                if (process.HasExited) return true;
            }
            catch (ArgumentException)
            {
                return true;
            }
            await Task.Delay(100);
        }
        return false;
    }
}
