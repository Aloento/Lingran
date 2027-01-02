using System.Collections.Immutable;
using System.Text;
using System.Text.Json;
using Lingran.L3.Hosts.Windows;
using Lingran.Tun.Host.Platforms.Windows;
using Lingran.Tun.Platform;
using Lingran.Tun.Windows;

namespace Lingran.L3.Hosts.Tests.Windows;

/// <summary>
/// Fake of the persistent PowerShell worker contract for platform tests. It reuses the stateful fake NetTCPIP runner
/// and returns the same framed worker responses (including the post-mutation snapshot), without spawning processes.
/// </summary>
internal sealed class FakeWindowsL3PowerShellSession : IWindowsL3ClientTunPowerShellSession
{
    private readonly FakeWindowsL3PowerShellRunner _runner;

    public FakeWindowsL3PowerShellSession(FakeWindowsL3PowerShellRunner runner)
    {
        _runner = runner;
    }

    public int WarmupCount { get; private set; }
    public int SendCount { get; private set; }
    public int DisposeCount { get; private set; }
    public bool Disposed { get; private set; }
    public List<string> Ops { get; } = new();
    public bool ReturnPostMutationSnapshot { get; set; } = true;
    public Queue<string> MutationResponseOverrides { get; } = new();

    public ValueTask WarmupAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        WarmupCount++;
        return ValueTask.CompletedTask;
    }

    public async ValueTask<string> SendAsync(string requestJson, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Disposed) throw new ObjectDisposedException(nameof(FakeWindowsL3PowerShellSession));
        SendCount++;
        using JsonDocument document = JsonDocument.Parse(requestJson);
        string op = document.RootElement.GetProperty("op").GetString() ?? "";
        Ops.Add(op);
        if (op == "snapshot")
        {
            string snapshot = await ExecuteAsync(requestJson, cancellationToken).ConfigureAwait(false);
            return "{\"ok\":true,\"snapshot\":" + snapshot + "}";
        }
        if (op == "mutate")
        {
            string output = await ExecuteAsync(requestJson, cancellationToken).ConfigureAwait(false);
            if (MutationResponseOverrides.Count != 0) return MutationResponseOverrides.Dequeue();
            if (!ReturnPostMutationSnapshot) return output;
            using JsonDocument outputDocument = JsonDocument.Parse(output);
            if (outputDocument.RootElement.TryGetProperty("snapshot", out _)) return output;
            string snapshot = await ExecuteAsync("{\"op\":\"snapshot\"}", cancellationToken).ConfigureAwait(false);
            return "{\"ok\":true,\"snapshot\":" + snapshot + "}";
        }
        throw new WindowsPlatformBackendException("powershell.worker", "Unsupported fake worker operation " + op);
    }

    public ValueTask DisposeAsync()
    {
        DisposeCount++;
        Disposed = true;
        return ValueTask.CompletedTask;
    }

    private async ValueTask<string> ExecuteAsync(string requestJson, CancellationToken cancellationToken)
    {
        // Wrap the request in the same encoded envelope the stateful fake PowerShell runner decodes.
        string requestBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(requestJson));
        string script = "FromBase64String('" + requestBase64 + "')";
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var request = new CommandRequest(
            FakeWindowsL3PowerShellRunner.PowerShellPath,
            ImmutableArray.Create("-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded));
        CommandResult result = await _runner.RunAsync(request, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            throw new WindowsPlatformBackendException("powershell.worker", "Fake worker failed: " + result.StandardError.Trim(), result.ExitCode);
        }
        return result.StandardOutput.Trim();
    }
}
