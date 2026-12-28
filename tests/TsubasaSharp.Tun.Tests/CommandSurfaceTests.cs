using System.Collections.Immutable;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.Tun.Tests;

public sealed class CommandSurfaceTests
{
    [Fact]
    public void CommandRequest_ValidatesExecutableAndArgumentsWithoutExecutingAnything()
    {
        Assert.Throws<ArgumentException>(() => new CommandRequest("ip", ["show"]));
        Assert.Throws<ArgumentException>(() => new CommandRequest("", ["show"]));
        Assert.Throws<ArgumentException>(() => new CommandRequest("/usr/sbin/ip\n", ["show"]));
        Assert.Throws<ArgumentException>(() => new CommandRequest("/usr/sbin/ip", default(ImmutableArray<string>)));
        Assert.Throws<ArgumentException>(() => new CommandRequest("/usr/sbin/ip", ImmutableArray.Create<string>("show", null!)));
        Assert.Throws<ArgumentException>(() => new CommandRequest("/usr/sbin/ip", ["show", "bad\0argument"]));
    }

    [Fact]
    public void CommandRequest_Display_IsDiagnosticPosixQuotingNotShellSyntax()
    {
        CommandRequest plain = new("/usr/sbin/ip", ["-4", "route", "show", "table", "51820"]);
        Assert.Equal("/usr/sbin/ip -4 route show table 51820", plain.Display);
        Assert.Equal("/usr/sbin/ip 'two words'", new CommandRequest("/usr/sbin/ip", ["two words"]).Display);
        Assert.Equal("/usr/sbin/ip ''", new CommandRequest("/usr/sbin/ip", [""]).Display);
        Assert.Equal("/usr/sbin/ip 'a'\\''b'", new CommandRequest("/usr/sbin/ip", ["a'b"]).Display);
        Assert.Equal(new[] { "-4", "route", "show", "table", "51820" }, plain.Arguments.ToArray());
    }

    [Fact]
    public async Task SystemCommandRunner_RejectsNullAndPreCanceledRequestWithoutStartingAProcess()
    {
        SystemCommandRunner runner = new();
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await runner.RunAsync(null!));
        using CancellationTokenSource canceled = new();
        canceled.Cancel();
        CommandRequest request = new("/nonexistent/ts-tun-command-must-not-run", ["--version"]);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await runner.RunAsync(request, canceled.Token));
    }

    [Fact]
    public async Task SystemCommandRunner_TranslatesMissingExecutableToNeutralTypedError()
    {
        string missing = Path.Combine(Path.GetTempPath(), "ts-tun-missing-" + Guid.NewGuid().ToString("N"), "tool");
        CommandRequest request = new(missing, ["--version"]);

        CommandRunnerException exception = await Assert.ThrowsAsync<CommandRunnerException>(
            async () => await new SystemCommandRunner().RunAsync(request));

        Assert.Equal("process.start", exception.Operation);
        Assert.IsNotType<LinuxPlatformBackendException>(exception);
        Assert.NotNull(exception.InnerException);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(253)]
    [InlineData(254)]
    [InlineData(255)]
    public void Options_RejectReservedOrNonPositiveCaptureTables(int table)
    {
        ArgumentOutOfRangeException exception = Assert.Throws<ArgumentOutOfRangeException>(() => new LinuxPlatformOptions { CaptureTable = table }.Validate());
        Assert.Equal("CaptureTable", exception.ParamName);
    }

    [Fact]
    public void Options_RejectInvalidPriorities_WithExactParameterNames()
    {
        foreach (int priority in new[] { -1, 0, 32766 })
        {
            ArgumentOutOfRangeException bypass = Assert.Throws<ArgumentOutOfRangeException>(() => new LinuxPlatformOptions { BypassRuleBasePriority = priority }.Validate());
            Assert.Equal("BypassRuleBasePriority", bypass.ParamName);
            ArgumentOutOfRangeException dispatch = Assert.Throws<ArgumentOutOfRangeException>(() => new LinuxPlatformOptions { DispatchRulePriority = priority }.Validate());
            Assert.Equal("DispatchRulePriority", dispatch.ParamName);
        }
        ArgumentOutOfRangeException order = Assert.Throws<ArgumentOutOfRangeException>(() => new LinuxPlatformOptions { BypassRuleBasePriority = 17000, DispatchRulePriority = 17000 }.Validate());
        Assert.Equal("DispatchRulePriority", order.ParamName);
    }

    [Fact]
    public void Options_AcceptBoundaryPrioritiesAndDedicatedTable()
    {
        new LinuxPlatformOptions().Validate();
        new LinuxPlatformOptions { CaptureTable = 1, BypassRuleBasePriority = 1, DispatchRulePriority = 2 }.Validate();
        new LinuxPlatformOptions { CaptureTable = 252, BypassRuleBasePriority = 1, DispatchRulePriority = 32765 }.Validate();
        new LinuxPlatformOptions { CaptureTable = 256, BypassRuleBasePriority = 32764, DispatchRulePriority = 32765 }.Validate();
    }
}
