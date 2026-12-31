namespace TsubasaSharp.ServerHost.Tests;

public sealed class WindowsServiceHostTests
{
    private sealed class RecordingSink : IWindowsServiceStatusSink
    {
        public List<(WindowsServiceState State, int ExitCode, int WaitHint)> States { get; } = [];

        public bool SetState(WindowsServiceState state, int exitCode, int waitHintMilliseconds)
        {
            States.Add((state, exitCode, waitHintMilliseconds));
            return true;
        }
    }

    [Fact]
    public void Options_ExtractLauncherFlagsAndKeepHostArguments()
    {
        string logPath = Path.Combine(Path.GetTempPath(), "tsubasa-service.log");
        bool parsed = WindowsServiceOptions.TryParse(
            ["--windows-service", "tsubasa-sharp-server", "serve", "--config", "config.json", "--windows-service-log", logPath],
            out string[] hostArgs, out string? serviceName, out string? parsedLog, out string? error);
        Assert.True(parsed);
        Assert.Null(error);
        Assert.Equal("tsubasa-sharp-server", serviceName);
        Assert.Equal(logPath, parsedLog);
        Assert.Equal(["serve", "--config", "config.json"], hostArgs);
    }

    [Fact]
    public void Options_WithoutServiceFlagsPassThrough()
    {
        bool parsed = WindowsServiceOptions.TryParse(
            ["serve", "--config", "config.json"], out string[] hostArgs, out string? serviceName, out string? logPath, out string? error);
        Assert.True(parsed);
        Assert.Null(error);
        Assert.Null(serviceName);
        Assert.Null(logPath);
        Assert.Equal(["serve", "--config", "config.json"], hostArgs);
    }

    [Fact]
    public void Options_RejectInvalidServiceLauncherCombinations()
    {
        string[][] cases =
        [
            ["--windows-service"],
            ["--windows-service", "bad name", "serve"],
            ["--windows-service", "good", "check-config", "--config", "x"],
            ["--windows-service", "good", "serve", "--windows-service-log", "relative.log"],
            ["--windows-service", "good", "--windows-service", "other", "serve"],
        ];
        foreach (string[] args in cases)
        {
            bool parsed = WindowsServiceOptions.TryParse(args, out string[] hostArgs, out _, out _, out string? error);
            Assert.False(parsed);
            Assert.False(string.IsNullOrWhiteSpace(error));
            Assert.Empty(hostArgs);
        }
    }

    [Fact]
    public void Options_LogFlagWithoutServiceIsRejected()
    {
        string logPath = Path.Combine(Path.GetTempPath(), "tsubasa-service.log");
        bool parsed = WindowsServiceOptions.TryParse(
            ["--windows-service-log", logPath, "serve", "--config", "x"], out _, out _, out _, out string? error);
        Assert.False(parsed);
        Assert.Contains("--windows-service", error, StringComparison.Ordinal);
    }

    [Fact]
    public void Lifecycle_ReportsStartRunningStopAndStopped()
    {
        var sink = new RecordingSink();
        int exitCode = WindowsServiceLifecycle.Run(sink, _ => Task.FromResult(0), _ => { });
        Assert.Equal(0, exitCode);
        Assert.Equal(
            [WindowsServiceState.StartPending, WindowsServiceState.Running, WindowsServiceState.StopPending, WindowsServiceState.Stopped],
            sink.States.Select(state => state.State).ToArray());
        Assert.Equal(0, sink.States[^1].ExitCode);
    }

    [Fact]
    public async Task Lifecycle_StopControlCancelsServeAndStopsCleanly()
    {
        var sink = new RecordingSink();
        Action? stop = null;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<int> Serve(CancellationToken cancellationToken)
        {
            started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return 0;
        }
        Task<int> running = Task.Run(() => WindowsServiceLifecycle.Run(sink, Serve, action => stop = action));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.NotNull(stop);
        stop!();
        int exitCode = await running.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(0, exitCode);
        Assert.Equal(WindowsServiceState.StartPending, sink.States[0].State);
        Assert.Equal(WindowsServiceState.Running, sink.States[1].State);
        Assert.Contains(sink.States, state => state.State == WindowsServiceState.StopPending);
        Assert.Equal(WindowsServiceState.Stopped, sink.States[^1].State);
        Assert.Equal(0, sink.States[^1].ExitCode);
    }

    [Fact]
    public void Lifecycle_FailureReturnsOneAndReportsStoppedExitCode()
    {
        var sink = new RecordingSink();
        int exitCode = WindowsServiceLifecycle.Run(sink, _ => throw new InvalidOperationException("synthetic"), _ => { });
        Assert.Equal(1, exitCode);
        Assert.Equal(WindowsServiceState.Stopped, sink.States[^1].State);
        Assert.Equal(1, sink.States[^1].ExitCode);
    }

    [Fact]
    public void Lifecycle_PreservesNonZeroServeExitCode()
    {
        var sink = new RecordingSink();
        int exitCode = WindowsServiceLifecycle.Run(sink, _ => Task.FromResult(2), _ => { });
        Assert.Equal(2, exitCode);
        Assert.Equal(2, sink.States[^1].ExitCode);
    }
}
