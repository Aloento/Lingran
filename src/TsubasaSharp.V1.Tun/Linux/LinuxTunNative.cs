using System.Runtime.InteropServices;
using System.Text;

namespace TsubasaSharp.V1.Tun.Linux;

/// <summary>Low-level Linux syscall boundary. Tests replace this interface; production uses LinuxTunNative.</summary>
internal interface ILinuxTunNative
{
    int LastError { get; }
    int Open(string path, int flags);
    int ConfigureInterface(int fd, string name, short flags, out string actualName);
    int Poll(int fd, short events, int timeoutMilliseconds);
    int Read(int fd, Span<byte> buffer);
    int Write(int fd, ReadOnlySpan<byte> buffer);
    void Close(int fd);
}

internal sealed unsafe class LinuxTunNative : ILinuxTunNative
{
    internal static LinuxTunNative Instance { get; } = new();

    private const nuint TunSetIf = 0x400454CA;
    private const int IfNameSize = 16;

    public int LastError { get; private set; }

    public int Open(string path, int flags)
    {
        int result = OpenNative(path, flags);
        LastError = result < 0 ? Marshal.GetLastPInvokeError() : 0;
        return result;
    }

    public int ConfigureInterface(int fd, string name, short flags, out string actualName)
    {
        IfReq request = default;
        Span<byte> nameBytes = new Span<byte>(request.Name, IfNameSize);
        nameBytes.Clear();
        int count = Encoding.ASCII.GetBytes(name, nameBytes);
        if (count != name.Length)
        {
            throw new ArgumentException("The Linux interface name must be ASCII.", nameof(name));
        }
        request.Flags = flags;
        int result = IoctlNative(fd, TunSetIf, ref request);
        if (result < 0)
        {
            LastError = Marshal.GetLastPInvokeError();
            actualName = string.Empty;
            return -1;
        }
        LastError = 0;
        int length = 0;
        while (length < IfNameSize && request.Name[length] != 0)
        {
            length++;
        }
        actualName = Encoding.ASCII.GetString(new ReadOnlySpan<byte>(request.Name, length));
        return 0;
    }

    public int Poll(int fd, short events, int timeoutMilliseconds)
    {
        PollFd descriptor = new() { Fd = fd, Events = events, Revents = 0 };
        int result = PollNative(ref descriptor, 1, timeoutMilliseconds);
        LastError = result < 0 ? Marshal.GetLastPInvokeError() : 0;
        return result < 0 ? -1 : descriptor.Revents;
    }

    public int Read(int fd, Span<byte> buffer)
    {
        fixed (byte* pointer = buffer)
        {
            nint result = ReadNative(fd, pointer, (nuint)buffer.Length);
            if (result < 0)
            {
                LastError = Marshal.GetLastPInvokeError();
                return -1;
            }
            LastError = 0;
            return checked((int)result);
        }
    }

    public int Write(int fd, ReadOnlySpan<byte> buffer)
    {
        fixed (byte* pointer = buffer)
        {
            nint result = WriteNative(fd, pointer, (nuint)buffer.Length);
            if (result < 0)
            {
                LastError = Marshal.GetLastPInvokeError();
                return -1;
            }
            LastError = 0;
            return checked((int)result);
        }
    }

    public void Close(int fd)
    {
        _ = CloseNative(fd);
        LastError = 0;
    }

    [StructLayout(LayoutKind.Sequential, Size = 40)]
    private unsafe struct IfReq
    {
        public fixed byte Name[IfNameSize];
        public short Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PollFd
    {
        public int Fd;
        public short Events;
        public short Revents;
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenNative([MarshalAs(UnmanagedType.LPUTF8Str)] string pathname, int flags);

    [DllImport("libc", EntryPoint = "ioctl", SetLastError = true)]
    private static extern int IoctlNative(int fd, nuint request, ref IfReq argument);

    [DllImport("libc", EntryPoint = "poll", SetLastError = true)]
    private static extern int PollNative(ref PollFd descriptors, nuint count, int timeoutMilliseconds);

    [DllImport("libc", EntryPoint = "read", SetLastError = true)]
    private static extern nint ReadNative(int fd, byte* buffer, nuint count);

    [DllImport("libc", EntryPoint = "write", SetLastError = true)]
    private static extern nint WriteNative(int fd, byte* buffer, nuint count);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int CloseNative(int fd);
}
