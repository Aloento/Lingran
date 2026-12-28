using TsubasaSharp.V1.Entry.SystemProxy;
using TsubasaSharp.V1.SystemProxy.Host;

namespace TsubasaSharp.V1.SystemProxy.Host.Tests;

internal sealed class TempRoot : IDisposable
{
    public TempRoot()
    {
        Root = Path.Combine(Path.GetTempPath(), "TsubasaSharp.SystemProxy.Host.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
    }

    public string Root { get; }

    public void Dispose()
    {
        try
        {
            foreach (string file in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories))
                File.SetAttributes(file, FileAttributes.Normal);
            Directory.Delete(Root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}

internal sealed class FakeRxStore : IRxSnapshotStore
{
    private readonly object _gate = new();

    public Dictionary<RxValueKey, RxValue> Values { get; } = [];

    public List<RxValueKey> Reads { get; } = [];

    public List<(RxValueKey Key, RxValue? Value)> Writes { get; } = [];

    public Func<RxValueKey, RxValue?, bool>? FailWrite { get; set; }

    public Action<RxValueKey, RxValue?>? AfterWrite { get; set; }

    public ValueTask<RxValue?> ReadAsync(RxValueKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            Reads.Add(key);
            return ValueTask.FromResult(Values.TryGetValue(key, out RxValue? value) ? value : null);
        }
    }

    public ValueTask WriteAsync(RxValueKey key, RxValue? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            Writes.Add((key, value));
            if (FailWrite?.Invoke(key, value) == true)
                throw new IOException("Injected registry store failure.");
            if (value is null) Values.Remove(key);
            else Values[key] = value;
            AfterWrite?.Invoke(key, value);
        }
        return ValueTask.CompletedTask;
    }

    public void Set(RxValueKey key, RxValue? value)
    {
        lock (_gate)
        {
            if (value is null) Values.Remove(key);
            else Values[key] = value;
        }
    }
}

internal sealed class DelegateProcessExecutor : ISystemProxyProcessExecutor
{
    public Func<SystemProxyCommand, SystemProxyProcessResult>? Handler { get; set; }

    public List<SystemProxyCommand> Commands { get; } = [];

    public ValueTask<SystemProxyProcessResult> ExecuteAsync(SystemProxyCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Commands.Add(command);
        SystemProxyProcessResult result = Handler is null
            ? new SystemProxyProcessResult(1, "", "no fake handler")
            : Handler(command);
        return ValueTask.FromResult(result);
    }
}

internal sealed class FakeGsettingsExecutor : ISystemProxyProcessExecutor
{
    public Dictionary<(string Schema, string Key), string> Values { get; } = [];

    public List<SystemProxyCommand> Commands { get; } = [];

    public Func<SystemProxyCommand, int?>? FailWithExitCode { get; set; }

    public static Dictionary<(string Schema, string Key), string> OriginalValues() => new()
    {
        [("org.gnome.system.proxy", "use-same-proxy")] = "true",
        [("org.gnome.system.proxy.http", "host")] = "old.invalid",
        [("org.gnome.system.proxy.http", "port")] = "1",
        [("org.gnome.system.proxy.https", "host")] = "old.invalid",
        [("org.gnome.system.proxy.https", "port")] = "1",
        [("org.gnome.system.proxy.socks", "host")] = "old.invalid",
        [("org.gnome.system.proxy.socks", "port")] = "1",
        [("org.gnome.system.proxy", "ignore-hosts")] = "['old.invalid']",
        [("org.gnome.system.proxy", "mode")] = "none",
    };

    public ValueTask<SystemProxyProcessResult> ExecuteAsync(SystemProxyCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Commands.Add(command);
        int? injected = FailWithExitCode?.Invoke(command);
        if (injected is not null) return ValueTask.FromResult(new SystemProxyProcessResult(injected.Value, "", "injected"));
        if (command.FileName != "gsettings") return ValueTask.FromResult(new SystemProxyProcessResult(127, "", "unexpected executable"));
        if (command.Arguments.Count == 3 && command.Arguments[0] == "get")
        {
            var key = (command.Arguments[1], command.Arguments[2]);
            if (!Values.TryGetValue(key, out string? value)) return ValueTask.FromResult(new SystemProxyProcessResult(1, "", "missing"));
            string text = key.Item2 is "host" or "mode" ? "'" + value + "'" : value;
            return ValueTask.FromResult(new SystemProxyProcessResult(0, text + Environment.NewLine, ""));
        }
        if (command.Arguments.Count == 4 && command.Arguments[0] == "set")
        {
            Values[(command.Arguments[1], command.Arguments[2])] = command.Arguments[3];
            return ValueTask.FromResult(new SystemProxyProcessResult(0, "", ""));
        }
        return ValueTask.FromResult(new SystemProxyProcessResult(2, "", "bad fake gsettings command"));
    }
}
