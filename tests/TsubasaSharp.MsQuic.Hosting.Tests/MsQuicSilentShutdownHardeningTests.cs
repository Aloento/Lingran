using System.Reflection;
using System.Runtime.InteropServices;
using Meziantou.Framework.MsQuic;

namespace TsubasaSharp.MsQuic.Hosting.Tests;

[Collection(MsQuicHostCollection.Name)]
public sealed class MsQuicSilentShutdownHardeningTests
{
    private const int CallerCount = 8;

    [Fact]
    public async Task Shared_initialization_makes_concurrent_first_callers_wait_for_one_result()
    {
        using var gate = new ManualResetEventSlim(false);
        using var start = new Barrier(CallerCount);
        using var release = new ManualResetEventSlim(false);
        int factoryCalls = 0;
        var initialization = new MsQuicSharedInitialization<object, string>(_ =>
        {
            Interlocked.Increment(ref factoryCalls);
            gate.Set();
            if (!release.Wait(TimeSpan.FromSeconds(10)))
                throw new TimeoutException("Synthetic initialization gate was not released.");
            return "shared-result";
        });

        Task<string?>[] calls = Enumerable.Range(0, CallerCount)
            .Select(_ => Task.Factory.StartNew(
                () =>
                {
                    if (!start.SignalAndWait(TimeSpan.FromSeconds(10)))
                        throw new TimeoutException("Synthetic caller barrier timed out.");
                    return initialization.GetValue(new object());
                },
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default))
            .ToArray();
        try
        {
            Assert.True(gate.Wait(TimeSpan.FromSeconds(10)), "The single initializer never started.");
            await Task.Delay(100);
            Assert.Equal(1, Volatile.Read(ref factoryCalls));
            Assert.All(calls, call => Assert.False(
                call.IsCompleted,
                "A concurrent first caller returned before the shared initialization resolved."));

            release.Set();
            string?[] results = await Task.WhenAll(calls).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.All(results, result => Assert.Equal("shared-result", result));
            Assert.Equal(1, Volatile.Read(ref factoryCalls));
            Assert.Equal("shared-result", initialization.GetValue(new object()));
            Assert.Equal(1, Volatile.Read(ref factoryCalls));
        }
        finally
        {
            release.Set();
        }
    }

    [Fact]
    public async Task Shared_initialization_publishes_the_same_failure_to_concurrent_first_callers()
    {
        using var gate = new ManualResetEventSlim(false);
        using var start = new Barrier(CallerCount);
        using var release = new ManualResetEventSlim(false);
        int factoryCalls = 0;
        var initialization = new MsQuicSharedInitialization<object, string>(_ =>
        {
            Interlocked.Increment(ref factoryCalls);
            gate.Set();
            if (!release.Wait(TimeSpan.FromSeconds(10)))
                throw new TimeoutException("Synthetic initialization gate was not released.");
            throw new InvalidOperationException("synthetic shared initialization failure");
        });

        Task<string?>[] calls = Enumerable.Range(0, CallerCount)
            .Select(_ => Task.Factory.StartNew(
                () =>
                {
                    if (!start.SignalAndWait(TimeSpan.FromSeconds(10)))
                        throw new TimeoutException("Synthetic caller barrier timed out.");
                    return initialization.GetValue(new object());
                },
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default))
            .ToArray();
        try
        {
            Assert.True(gate.Wait(TimeSpan.FromSeconds(10)), "The single initializer never started.");
            await Task.Delay(100);
            Assert.Equal(1, Volatile.Read(ref factoryCalls));
            Assert.All(calls, call => Assert.False(
                call.IsCompleted,
                "A concurrent first caller returned before the shared initialization failed."));

            release.Set();
            Exception?[] failures = await Task.WhenAll(calls.Select(
                call => Record.ExceptionAsync(() => call))).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.All(failures, failure =>
            {
                Assert.NotNull(failure);
                Assert.IsType<InvalidOperationException>(failure);
                Assert.Equal("synthetic shared initialization failure", failure.Message);
            });
            Assert.All(failures.Skip(1), failure => Assert.Same(failures[0], failure));
            Assert.Same(failures[0], Record.Exception(() => initialization.GetValue(new object())));
            Assert.Equal(1, Volatile.Read(ref factoryCalls));
        }
        finally
        {
            release.Set();
        }
    }

    [Fact]
    public void Pinned_wrapper_shape_exposes_a_safe_handle_and_a_pointer_api_table()
    {
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
        FieldInfo? handle = typeof(MsQuicConnection).GetField("_handle", flags);
        Assert.NotNull(handle);
        Assert.True(typeof(SafeHandle).IsAssignableFrom(handle!.FieldType));
        FieldInfo? api = typeof(MsQuicConnection).GetField("_api", flags);
        Assert.NotNull(api);
        Assert.Equal(typeof(MsQuicConnection).Assembly, api!.FieldType.Assembly);
        PropertyInfo? table = api.FieldType.GetProperty("Table", BindingFlags.Instance | BindingFlags.Public);
        Assert.NotNull(table);
        Assert.True(table!.PropertyType.IsPointer);
        MethodInfo? getter = table.GetGetMethod(nonPublic: false);
        Assert.NotNull(getter);
        Assert.False(getter!.IsStatic);
        Assert.Empty(getter.GetParameters());
    }

    [Fact]
    public void Api_table_pointer_resolution_accepts_only_a_readable_pointer_property()
    {
        var expected = new IntPtr(0x12345678);
        Assert.True(MsQuicSilentShutdown.TryReadApiTablePointer(new IntPtrTableApi(expected), out nint actual));
        Assert.Equal(expected, actual);
        Assert.False(MsQuicSilentShutdown.TryReadApiTablePointer(new ZeroTableApi(), out nint zero));
        Assert.Equal(0, zero);
        Assert.False(MsQuicSilentShutdown.TryReadApiTablePointer(new MissingTableApi(), out _));
        Assert.False(MsQuicSilentShutdown.TryReadApiTablePointer(new WrongReturnTypeApi(), out _));
        Assert.False(MsQuicSilentShutdown.TryReadApiTablePointer(new ThrowingGetterApi(), out _));
        Assert.False(MsQuicSilentShutdown.TryReadApiTablePointer(new object(), out _));
        Assert.False(MsQuicSilentShutdown.TryReadApiTablePointer(null, out _));
    }

    private sealed class IntPtrTableApi(IntPtr table)
    {
        public IntPtr Table { get; } = table;
    }

    private sealed class ZeroTableApi
    {
        public IntPtr Table => IntPtr.Zero;
    }

    private sealed class MissingTableApi
    {
        public IntPtr OtherProperty => new(1);
    }

    private sealed class WrongReturnTypeApi
    {
        public string Table => "not-a-pointer";
    }

    private sealed class ThrowingGetterApi
    {
        public IntPtr Table => throw new InvalidOperationException("synthetic API table getter failure");
    }
}
