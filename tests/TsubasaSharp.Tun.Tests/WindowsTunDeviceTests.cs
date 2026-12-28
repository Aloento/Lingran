using TsubasaSharp.Tun.Packets;
using TsubasaSharp.Tun.Windows;
using LegacyTunDeviceException = TsubasaSharp.Tun.Primitives.TunDeviceException;
using LegacyTunDeviceOptions = TsubasaSharp.Tun.Primitives.TunDeviceOptions;
using LegacyWintunAdapterMode = TsubasaSharp.Tun.Primitives.WintunAdapterMode;

namespace TsubasaSharp.Tun.Tests;

public sealed class WindowsTunDeviceTests
{
    private static WindowsTunOpenOptions Options(int mtu = 1500) => new() { InterfaceName = "ts-tun0", Mtu = mtu };

    private static WindowsTunDevice Open(ScriptedWindowsTunBackend backend, int mtu = 1500)
    {
        return WindowsTunDevice.OpenCore(Options(mtu), _ => backend);
    }

    private static void SetRead(ScriptedWindowsTunBackend backend, byte[] packet)
    {
        backend.OnRead = (buffer, _) =>
        {
            packet.AsSpan().CopyTo(buffer.Span);
            return ValueTask.FromResult(packet.Length);
        };
    }

    [Fact]
    public async Task OpenCore_MapsEveryOptionAndReportsInterfaceBounds()
    {
        string dllPath = Path.Combine(Path.GetTempPath(), "ts-wintun-unused.dll");
        Guid requestedGuid = Guid.Parse("1f5c1e56-6e8a-4f8e-ae6b-31dd5018285d");
        WindowsTunOpenOptions options = new()
        {
            InterfaceName = "ts-tun7",
            Mtu = 1400,
            Mode = WindowsTunAdapterMode.Create,
            TunnelType = "TsubasaSharp-Test",
            RequestedGuid = requestedGuid,
            RingCapacity = 0x40000,
            WintunDllPath = dllPath,
            WriteBackpressureTimeout = TimeSpan.FromMilliseconds(125),
        };
        LegacyTunDeviceOptions? forwarded = null;
        ScriptedWindowsTunBackend backend = new();

        await using WindowsTunDevice device = WindowsTunDevice.OpenCore(options, legacy => { forwarded = legacy; return backend; });

        Assert.NotNull(forwarded);
        Assert.Equal("ts-tun7", forwarded.InterfaceName);
        Assert.Equal(LegacyWintunAdapterMode.Create, forwarded.WintunMode);
        Assert.Equal("TsubasaSharp-Test", forwarded.WintunTunnelType);
        Assert.Equal(requestedGuid, forwarded.WintunRequestedGuid);
        Assert.Equal(0x40000, forwarded.WintunRingCapacity);
        Assert.Equal(dllPath, forwarded.WintunDllPath);
        Assert.Equal(TimeSpan.FromMilliseconds(125), forwarded.WriteBackpressureTimeout);
        Assert.Equal("ts-tun7", device.Name);
        Assert.Equal(1400, device.Mtu);
        Assert.Equal(1440, device.MaxPacketBytes);
        Assert.Equal(0, backend.ReadCalls);
        Assert.Equal(0, backend.WriteCalls);
        await device.DisposeAsync();
        Assert.Equal(1, backend.DisposeCalls);
    }

    [Fact]
    public void OpenCore_InvalidOptions_AreRejectedBeforeTheBackendFactory()
    {
        WindowsTunOpenOptions[] invalid =
        [
            new() { InterfaceName = null },
            new() { InterfaceName = "" },
            new() { InterfaceName = "   " },
            new() { InterfaceName = new string('a', 128) },
            new() { InterfaceName = "bad\0name" },
            new() { InterfaceName = "ts-tun0", TunnelType = " " },
            new() { InterfaceName = "ts-tun0", Mtu = 575 },
            new() { InterfaceName = "ts-tun0", Mtu = 65496 },
            new() { InterfaceName = "ts-tun0", Mode = (WindowsTunAdapterMode)99 },
            new() { InterfaceName = "ts-tun0", RingCapacity = 0x10000 },
            new() { InterfaceName = "ts-tun0", RingCapacity = 0x8000000 },
            new() { InterfaceName = "ts-tun0", RingCapacity = 0x20001 },
            new() { InterfaceName = "ts-tun0", WriteBackpressureTimeout = TimeSpan.FromTicks(-1) },
            new() { InterfaceName = "ts-tun0", WintunDllPath = "relative.dll" },
            new() { InterfaceName = "ts-tun0", WintunDllPath = " " },
            new() { InterfaceName = "ts-tun0", WintunDllPath = "bad\0path.dll" },
        ];
        int factoryCalls = 0;
        foreach (WindowsTunOpenOptions option in invalid)
        {
            Assert.ThrowsAny<ArgumentException>(() => WindowsTunDevice.OpenCore(option, _ =>
            {
                factoryCalls++;
                return new ScriptedWindowsTunBackend();
            }));
        }
        Assert.Equal(0, factoryCalls);
    }

    [Fact]
    public void OpenCore_LegacyOpenFailure_IsTranslatedWithCodeAndInnerException()
    {
        LegacyTunDeviceException legacy = new("The Wintun adapter does not exist.", 2);
        TunDeviceException translated = Assert.Throws<TunDeviceException>(() => WindowsTunDevice.OpenCore(Options(), _ => throw legacy));
        Assert.Equal("open", translated.Operation);
        Assert.Equal(2, translated.Errno);
        Assert.Same(legacy, translated.InnerException);
        Assert.Equal(legacy.Message, translated.Message);
    }

    [Fact]
    public void OpenCore_NullBackend_IsRejected()
    {
        Assert.Throws<InvalidOperationException>(() => WindowsTunDevice.OpenCore(Options(), _ => null!));
    }

    [Fact]
    public void PublicOpen_OnNonWindows_IsExplicitlyUnsupported()
    {
        if (OperatingSystem.IsWindows()) return;
        Assert.Throws<PlatformNotSupportedException>(() => WindowsTunDevice.Open());
    }

    [Fact]
    public async Task ReadPacket_ReturnsOneParsedOwnedPacketAndObservesTheBoundary()
    {
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        ScriptedWindowsTunBackend backend = new();
        SetRead(backend, packet);
        await using WindowsTunDevice device = Open(backend, 1400);

        ParsedIpPacket parsed = await device.ReadPacketAsync();

        Assert.Equal(packet, parsed.Bytes.ToArray());
        Assert.Equal(IpVersion.IPv4, parsed.Version);
        Assert.Equal(17, parsed.Protocol);
        Assert.Equal(1440, device.MaxPacketBytes);
        Assert.Equal(1, backend.ReadCalls);
        Assert.Equal(0, backend.WriteCalls);
    }

    [Fact]
    public async Task ReadPacket_InvalidPacketBoundary_FailsInsteadOfReturningBytes()
    {
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        byte[] withTrailing = [.. packet, 0];
        ScriptedWindowsTunBackend backend = new();
        SetRead(backend, withTrailing);
        await using WindowsTunDevice device = Open(backend);

        await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.ReadPacketAsync());
        Assert.Equal(1, backend.ReadCalls);

        SetRead(backend, packet);
        Assert.Equal(packet, (await device.ReadPacketAsync()).Bytes.ToArray());
    }

    [Fact]
    public async Task ReadPacket_ZeroMinusOneAndInvalidLengths_AreFailuresNotSuccessfulDrops()
    {
        ScriptedWindowsTunBackend backend = new();
        await using WindowsTunDevice device = Open(backend);

        backend.OnRead = (_, _) => ValueTask.FromResult(0);
        TunDeviceException ended = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
        Assert.Equal("read", ended.Operation);
        Assert.Null(ended.Errno);
        Assert.Contains("ended", ended.Message, StringComparison.OrdinalIgnoreCase);

        backend.OnRead = (_, _) => ValueTask.FromResult(-1);
        TunDeviceException oversized = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
        Assert.Equal("read", oversized.Operation);
        Assert.Null(oversized.Errno);
        Assert.True(oversized.Message.Contains("boundary", StringComparison.OrdinalIgnoreCase));

        backend.OnRead = (_, _) => ValueTask.FromResult(-2);
        TunDeviceException negative = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
        Assert.Equal("read", negative.Operation);
        Assert.True(negative.Message.Contains("invalid", StringComparison.OrdinalIgnoreCase));

        backend.OnRead = (buffer, _) => ValueTask.FromResult(buffer.Length + 1);
        TunDeviceException beyond = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
        Assert.Equal("read", beyond.Operation);
        Assert.True(beyond.Message.Contains("invalid", StringComparison.OrdinalIgnoreCase));

        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        SetRead(backend, valid);
        Assert.Equal(valid, (await device.ReadPacketAsync()).Bytes.ToArray());
    }

    [Fact]
    public async Task ReadPacket_LegacyFailure_IsTranslatedWithoutLosingTheErrorCode()
    {
        ScriptedWindowsTunBackend backend = new();
        LegacyTunDeviceException legacy = new("Wintun receive failed.", 6);
        backend.OnRead = (_, _) => throw legacy;
        await using WindowsTunDevice device = Open(backend);

        TunDeviceException translated = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.ReadPacketAsync());
        Assert.Equal("read", translated.Operation);
        Assert.Equal(6, translated.Errno);
        Assert.Same(legacy, translated.InnerException);

        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        SetRead(backend, valid);
        Assert.Equal(valid, (await device.ReadPacketAsync()).Bytes.ToArray());
    }

    [Fact]
    public async Task WritePacket_RejectsMalformedEmptyTrailingAndOversizedPacketsBeforeTheBackend()
    {
        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        byte[] trailing = [.. valid, 0];
        byte[] oversized = PacketBuilder.Ipv4(17, new byte[1521]);
        Assert.Equal(1541, oversized.Length);
        ScriptedWindowsTunBackend backend = new();
        await using WindowsTunDevice device = Open(backend);

        await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.WritePacketAsync(ReadOnlyMemory<byte>.Empty));
        await Assert.ThrowsAsync<TunPacketFormatException>(async () => await device.WritePacketAsync(trailing));
        ArgumentException argument = await Assert.ThrowsAsync<ArgumentException>(async () => await device.WritePacketAsync(oversized));
        Assert.Equal("packet", argument.ParamName);
        Assert.Equal(0, backend.WriteCalls);

        await device.WritePacketAsync(valid);
        Assert.Equal(1, backend.WriteCalls);
        Assert.Single(backend.Writes);
        Assert.Equal(valid, backend.Writes[0]);
    }

    [Fact]
    public async Task WritePacket_CallerCancellation_DoesNotCallTheBackend()
    {
        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        ScriptedWindowsTunBackend backend = new();
        await using WindowsTunDevice device = Open(backend);
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await device.WritePacketAsync(valid, cancellation.Token));
        Assert.Equal(0, backend.WriteCalls);
    }

    [Fact]
    public async Task WritePacket_LegacyFailure_IsTranslatedWithoutLosingTheErrorCode()
    {
        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        ScriptedWindowsTunBackend backend = new();
        LegacyTunDeviceException legacy = new("Wintun send failed.", 111);
        backend.OnWrite = (_, _) => throw legacy;
        await using WindowsTunDevice device = Open(backend);

        TunDeviceException translated = await Assert.ThrowsAsync<TunDeviceException>(async () => await device.WritePacketAsync(valid));
        Assert.Equal("write", translated.Operation);
        Assert.Equal(111, translated.Errno);
        Assert.Same(legacy, translated.InnerException);
    }

    [Fact]
    public async Task WritePacket_WaitsForTheGateAndCancellationWhileQueuedNeverCallsTheBackendTwice()
    {
        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        ScriptedWindowsTunBackend backend = new()
        {
            OnWrite = async (_, cancellationToken) =>
            {
                started.TrySetResult();
                await release.Task.WaitAsync(cancellationToken);
            },
        };
        await using WindowsTunDevice device = Open(backend);

        Task first = device.WritePacketAsync(valid).AsTask();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        using CancellationTokenSource queuedCancellation = new();
        Task second = device.WritePacketAsync(valid, queuedCancellation.Token).AsTask();
        await Task.Delay(25);
        Assert.Equal(1, backend.WriteCalls);
        Assert.False(second.IsCompleted);
        queuedCancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);
        release.TrySetResult();
        await first;
        Assert.Equal(1, backend.WriteCalls);
    }

    [Fact]
    public async Task ReadPacket_WaitsForTheGateAndCallerCancellationReleasesIt()
    {
        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        ScriptedWindowsTunBackend backend = new()
        {
            OnRead = async (buffer, cancellationToken) =>
            {
                started.TrySetResult();
                await release.Task.WaitAsync(cancellationToken);
                valid.AsSpan().CopyTo(buffer.Span);
                return valid.Length;
            },
        };
        await using WindowsTunDevice device = Open(backend);

        Task<ParsedIpPacket> first = device.ReadPacketAsync().AsTask();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task<ParsedIpPacket> second = device.ReadPacketAsync().AsTask();
        await Task.Delay(25);
        Assert.Equal(1, backend.ReadCalls);
        Assert.False(second.IsCompleted);
        release.TrySetResult();

        Assert.Equal(valid, (await first).Bytes.ToArray());
        Assert.Equal(valid, (await second).Bytes.ToArray());
        Assert.Equal(2, backend.ReadCalls);
    }

    [Fact]
    public async Task ReadPacket_CallerCancellationPropagatesAndLeavesTheDeviceUsable()
    {
        ScriptedWindowsTunBackend backend = new()
        {
            OnRead = async (_, cancellationToken) =>
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return 0;
            },
        };
        await using WindowsTunDevice device = Open(backend);
        using CancellationTokenSource cancellation = new();
        Task<ParsedIpPacket> read = device.ReadPacketAsync(cancellation.Token).AsTask();
        await Task.Delay(25);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);

        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        SetRead(backend, valid);
        Assert.Equal(valid, (await device.ReadPacketAsync()).Bytes.ToArray());
    }

    [Fact]
    public async Task Dispose_CancelsBlockedReadThenDisposesExactlyOnceAndRejectsLaterCalls()
    {
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        ScriptedWindowsTunBackend backend = new()
        {
            OnRead = async (_, cancellationToken) =>
            {
                started.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return 0;
            },
        };
        WindowsTunDevice device = Open(backend);
        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());

        Task<ParsedIpPacket> read = device.ReadPacketAsync().AsTask();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await device.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => read);
        Assert.Equal(1, backend.DisposeCalls);

        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await device.ReadPacketAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await device.WritePacketAsync(valid));
        await device.DisposeAsync();
        device.Dispose();
        Assert.Equal(1, backend.DisposeCalls);
        Assert.Equal(1, backend.ReadCalls);
        Assert.Equal(0, backend.WriteCalls);
    }

    [Fact]
    public async Task Dispose_CancelsAnInFlightWriteViaItsCancellationAndThenDisposesTheBackend()
    {
        byte[] valid = PacketBuilder.Ipv4(17, PacketBuilder.Udp());
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        ScriptedWindowsTunBackend backend = new()
        {
            OnWrite = async (_, cancellationToken) =>
            {
                started.TrySetResult();
                await release.Task.WaitAsync(cancellationToken);
            },
        };
        WindowsTunDevice device = Open(backend);
        Task write = device.WritePacketAsync(valid).AsTask();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Task dispose = device.DisposeAsync().AsTask();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => write);
        await dispose.WaitAsync(TimeSpan.FromSeconds(5));
        release.TrySetResult();
        Assert.Equal(1, backend.WriteCalls);
        Assert.Equal(1, backend.DisposeCalls);
    }
}
