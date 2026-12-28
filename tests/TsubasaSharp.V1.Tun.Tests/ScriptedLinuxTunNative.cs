using System.Collections.Concurrent;
using TsubasaSharp.V1.Tun.Linux;

namespace TsubasaSharp.V1.Tun.Tests;

/// <summary>Deterministic in-memory native boundary double. It never opens a file or performs an ioctl.</summary>
internal sealed class ScriptedLinuxTunNative : ILinuxTunNative
{
    private readonly ConcurrentQueue<ReadStep> _reads = new();
    private readonly ConcurrentQueue<int> _writes = new();
    private readonly ConcurrentQueue<PollStep> _polls = new();
    private readonly object _writeLock = new();
    private readonly List<byte[]> _written = [];
    private int _lastError;
    private int _openCalls;
    private int _configureCalls;
    private int _readCalls;
    private int _writeCalls;
    private int _pollCalls;
    private int _closeCalls;

    public int LastError => Volatile.Read(ref _lastError);
    public int OpenResult { get; set; } = 17;
    public int OpenErrno { get; set; } = 13;
    public int ConfigureResult { get; set; } = 0;
    public int ConfigureErrno { get; set; } = 19;
    public string ConfiguredActualName { get; set; } = "ts-tun0";
    public int OpenCalls => Volatile.Read(ref _openCalls);
    public int ConfigureCalls => Volatile.Read(ref _configureCalls);
    public int ReadCalls => Volatile.Read(ref _readCalls);
    public int WriteCalls => Volatile.Read(ref _writeCalls);
    public int PollCalls => Volatile.Read(ref _pollCalls);
    public int CloseCalls => Volatile.Read(ref _closeCalls);
    public string? OpenedPath { get; private set; }
    public int OpenedFlags { get; private set; }
    public string? RequestedName { get; private set; }
    public short RequestedFlags { get; private set; }
    public int ConfiguredFd { get; private set; }
    public List<int> ClosedFds { get; } = [];
    public List<int> PollEventRequests { get; } = [];
    public List<int> PollTimeouts { get; } = [];
    public Action? AfterPoll { get; set; }
    public int EmptyPollDelayMilliseconds { get; set; } = 1;

    public byte[][] WrittenPackets
    {
        get { lock (_writeLock) return _written.Select(bytes => bytes.ToArray()).ToArray(); }
    }

    public void EnqueueReadPacket(byte[] packet) => _reads.Enqueue(new ReadStep(packet.Length, 0, packet.ToArray()));
    public void EnqueueReadError(int errno) => _reads.Enqueue(new ReadStep(-1, errno, null));
    public void EnqueueReadEndOfFile() => _reads.Enqueue(new ReadStep(0, 0, null));
    public void EnqueueWriteCount(int count) => _writes.Enqueue(count);
    public void EnqueueWriteError(int errno) => _writes.Enqueue(-errno);
    public void EnqueuePollReturn(int revents) => _polls.Enqueue(new PollStep(revents, 0));
    public void EnqueuePollError(int errno) => _polls.Enqueue(new PollStep(-1, errno));

    public int Open(string path, int flags)
    {
        Interlocked.Increment(ref _openCalls);
        OpenedPath = path;
        OpenedFlags = flags;
        if (OpenResult < 0) Volatile.Write(ref _lastError, OpenErrno);
        return OpenResult;
    }

    public int ConfigureInterface(int fd, string name, short flags, out string actualName)
    {
        Interlocked.Increment(ref _configureCalls);
        ConfiguredFd = fd;
        RequestedName = name;
        RequestedFlags = flags;
        actualName = ConfiguredActualName;
        if (ConfigureResult < 0) Volatile.Write(ref _lastError, ConfigureErrno);
        return ConfigureResult;
    }

    public int Poll(int fd, short events, int timeoutMilliseconds)
    {
        Interlocked.Increment(ref _pollCalls);
        lock (_writeLock)
        {
            PollEventRequests.Add(events);
            PollTimeouts.Add(timeoutMilliseconds);
        }
        PollStep step;
        if (_polls.TryDequeue(out step))
        {
            AfterPoll?.Invoke();
            if (step.ReturnValue < 0) Volatile.Write(ref _lastError, step.Errno);
            return step.ReturnValue;
        }
        Thread.Sleep(EmptyPollDelayMilliseconds);
        AfterPoll?.Invoke();
        return 0;
    }

    public int Read(int fd, Span<byte> buffer)
    {
        Interlocked.Increment(ref _readCalls);
        if (!_reads.TryDequeue(out ReadStep step)) throw new InvalidOperationException("The test supplied no read step.");
        if (step.ReturnCount <= 0)
        {
            Volatile.Write(ref _lastError, step.Errno);
            return step.ReturnCount;
        }
        if (step.Data is null || step.Data.Length != step.ReturnCount || step.ReturnCount > buffer.Length)
        {
            throw new InvalidOperationException("The scripted read does not fit the device buffer.");
        }
        step.Data.CopyTo(buffer);
        return step.ReturnCount;
    }

    public int Write(int fd, ReadOnlySpan<byte> buffer)
    {
        Interlocked.Increment(ref _writeCalls);
        if (!_writes.TryDequeue(out int scripted)) throw new InvalidOperationException("The test supplied no write step.");
        if (scripted <= 0)
        {
            Volatile.Write(ref _lastError, -scripted);
            return scripted;
        }
        if (scripted > buffer.Length) throw new InvalidOperationException("The test scripted more written bytes than were offered.");
        lock (_writeLock)
        {
            _written.Add(buffer[..scripted].ToArray());
        }
        return scripted;
    }

    public void Close(int fd)
    {
        Interlocked.Increment(ref _closeCalls);
        lock (_writeLock) ClosedFds.Add(fd);
    }

    private readonly record struct ReadStep(int ReturnCount, int Errno, byte[]? Data);
    private readonly record struct PollStep(int ReturnValue, int Errno);
}
