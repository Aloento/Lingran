using System.Net;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class MacOsGatewayCleanerTests
{
    private sealed class ScriptedRunner : IL3CommandRunner
    {
        public readonly Queue<L3CommandResult> StateReads = new();
        public readonly List<string> KillArguments = [];
        public bool FailKill;
        public List<string> Invocations = [];
        private L3CommandResult _lastStates = new(0, "", "");

        public ValueTask<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
        {
            Invocations.Add(executable + " " + string.Join(' ', arguments));
            if (arguments.Count == 1 && arguments[0] == "-ss")
            {
                _lastStates = StateReads.Count > 0 ? StateReads.Dequeue() : new L3CommandResult(0, "", "");
                return ValueTask.FromResult(_lastStates);
            }
            if (arguments.Count == 2 && arguments[0] == "-k")
            {
                KillArguments.Add(arguments[1]);
                return ValueTask.FromResult(FailKill ? new L3CommandResult(1, "", "injected kill failure") : new L3CommandResult(0, "", ""));
            }
            throw new InvalidOperationException("Unexpected pfctl invocation: " + string.Join(' ', arguments));
        }
    }

    [Fact]
    public void State_parser_handles_ipv4_ipv6_bracketed_and_port_suffix_forms()
    {
        const string output =
            "all tcp 100.64.10.2:12345 -> 8.8.8.8:80       ESTABLISHED:ESTABLISHED\n" +
            "   [100.64.10.2:12345 -> 8.8.8.8:80] wscale 7\n" +
            "all tcp [fd00:10::2]:51000 -> [2606:4700:4700::1111]:443 ESTABLISHED:ESTABLISHED\n" +
            "all udp fd00:10::3.5353 -> 2001:4860:4860::8888.53 MULTIPLE:SINGLE\n" +
            "all icmp 100.64.10.4:1234 -> 1.1.1.1:1234 0:0\n" +
            "all tcp 192.168.64.2:40000 -> 100.64.10.5:80\n";
        var addresses = L3MacOsPfStateCleaner.ExtractAddresses(output).Select(a => a.ToString()).ToList();
        Assert.Contains("100.64.10.2", addresses);
        Assert.Contains("8.8.8.8", addresses);
        Assert.Contains("fd00:10::2", addresses);
        Assert.Contains("2606:4700:4700::1111", addresses);
        Assert.Contains("fd00:10::3", addresses);
        Assert.Contains("2001:4860:4860::8888", addresses);
        Assert.Contains("100.64.10.4", addresses);
        Assert.Contains("1.1.1.1", addresses);
        Assert.Contains("192.168.64.2", addresses);
        Assert.Contains("100.64.10.5", addresses);
        Assert.DoesNotContain("12345", addresses);
        Assert.DoesNotContain("51000", addresses);
        Assert.Empty(L3MacOsPfStateCleaner.ExtractAddresses(""));
    }

    [Fact]
    public async Task Clear_address_kills_only_matching_residual_and_requires_absent_readback()
    {
        var runner = new ScriptedRunner();
        runner.StateReads.Enqueue(new L3CommandResult(0,
            "all tcp 100.64.10.2:12345 -> 8.8.8.8:80 ESTABLISHED:ESTABLISHED\n" +
            "   [100.64.10.2:12345 -> 8.8.8.8:80] wscale 7\n" +
            "all tcp 100.64.10.3:1111 -> 1.1.1.1:443 ESTABLISHED:ESTABLISHED\n", ""));
        runner.StateReads.Enqueue(new L3CommandResult(0, "all tcp 100.64.10.3:1111 -> 1.1.1.1:443\n", ""));
        var cleaner = new L3MacOsPfStateCleaner(runner, "/sbin/pfctl");
        Assert.True(await cleaner.ClearAddressAsync(IPAddress.Parse("100.64.10.2")));
        Assert.Equal(["100.64.10.2"], runner.KillArguments);
        Assert.Equal(3, runner.Invocations.Count);
        Assert.Equal("/sbin/pfctl -ss", runner.Invocations[0]);
        Assert.Equal("/sbin/pfctl -k 100.64.10.2", runner.Invocations[1]);
        Assert.Equal("/sbin/pfctl -ss", runner.Invocations[2]);
    }

    [Fact]
    public async Task Clear_pool_kills_each_residual_address_and_fails_on_persistent_residual_or_command_error()
    {
        var runner = new ScriptedRunner();
        runner.StateReads.Enqueue(new L3CommandResult(0,
            "all tcp 100.64.10.2:12345 -> 8.8.8.8:80\n" +
            "all tcp 100.64.10.3:12346 -> 1.1.1.1:80\n" +
            "all tcp 192.168.64.2:4000 -> 1.1.1.1:443\n", ""));
        runner.StateReads.Enqueue(new L3CommandResult(0, "", ""));
        var cleaner = new L3MacOsPfStateCleaner(runner, "/sbin/pfctl");
        Assert.True(await cleaner.ClearPoolAsync(new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24)));
        Assert.Equal(["100.64.10.2", "100.64.10.3"], runner.KillArguments);

        var stuck = new ScriptedRunner();
        for (int i = 0; i < 5; i++) stuck.StateReads.Enqueue(new L3CommandResult(0, "all tcp 100.64.10.9:1 -> 1.1.1.1:80\n", ""));
        var stuckCleaner = new L3MacOsPfStateCleaner(stuck, "/sbin/pfctl");
        Assert.False(await stuckCleaner.ClearAddressAsync(IPAddress.Parse("100.64.10.9")));
        Assert.All(stuck.KillArguments, a => Assert.Equal("100.64.10.9", a));

        var failingRead = new ScriptedRunner();
        failingRead.StateReads.Enqueue(new L3CommandResult(1, "", "pfctl: permission denied"));
        Assert.False(await new L3MacOsPfStateCleaner(failingRead, "/sbin/pfctl").ClearAddressAsync(IPAddress.Parse("100.64.10.2")));

        var failingKill = new ScriptedRunner { FailKill = true };
        failingKill.StateReads.Enqueue(new L3CommandResult(0, "all tcp 100.64.10.2:1 -> 1.1.1.1:80\n", ""));
        Assert.False(await new L3MacOsPfStateCleaner(failingKill, "/sbin/pfctl").ClearAddressAsync(IPAddress.Parse("100.64.10.2")));

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.False(await new L3MacOsPfStateCleaner(new ScriptedRunner(), "/sbin/pfctl").ClearAddressAsync(IPAddress.Parse("100.64.10.2"), cts.Token));
        Assert.True(await new L3MacOsPfStateCleaner(new ScriptedRunner(), "/sbin/pfctl").ClearAddressAsync(IPAddress.Parse("fd00:10::2")));
    }
}
