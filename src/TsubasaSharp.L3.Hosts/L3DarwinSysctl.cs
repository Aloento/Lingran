using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Darwin sysctlbyname implementation for the two forwarding switches this gateway owns.</summary>
[SupportedOSPlatform("macos")]
public sealed class L3DarwinSysctl : IL3Sysctl
{
    private static readonly HashSet<string> AllowedKeys = new(StringComparer.Ordinal)
    {
        "net.inet.ip.forwarding",
        "net.inet6.ip6.forwarding",
    };

    public L3DarwinSysctl()
    {
        if (!OperatingSystem.IsMacOS()) throw new PlatformNotSupportedException("L3DarwinSysctl requires macOS.");
    }

    public ValueTask<string> ReadAsync(string key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateKey(key);
        byte[] name = Encoding.ASCII.GetBytes(key + "\0");
        if (SysctlByNameSize(name, IntPtr.Zero, out nuint length, IntPtr.Zero, 0) != 0)
            throw Error("read size", key);
        if (length is 0 or > 64) throw new IOException($"sysctlbyname({key}) returned an invalid value length {length}.");
        IntPtr buffer = Marshal.AllocHGlobal((int)length);
        try
        {
            nuint actual = length;
            if (SysctlByName(name, buffer, ref actual, IntPtr.Zero, 0) != 0)
                throw Error("read", key);
            if (actual is 0 or > 64) throw new IOException($"sysctlbyname({key}) returned an invalid actual length {actual}.");
            byte[] bytes = new byte[(int)actual];
            Marshal.Copy(buffer, bytes, 0, bytes.Length);
            return ValueTask.FromResult(ParseValue(bytes, key));
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public ValueTask WriteAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateKey(key);
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed) || parsed < 0)
            throw new ArgumentException("A forwarding sysctl value must be a non-negative integer.", nameof(value));
        byte[] name = Encoding.ASCII.GetBytes(key + "\0");
        byte[] bytes = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, parsed);
        IntPtr buffer = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, buffer, bytes.Length);
            if (SysctlByName(name, IntPtr.Zero, ref UnsafeNullLength, buffer, (nuint)bytes.Length) != 0)
                throw Error("write", key);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return ValueTask.CompletedTask;
    }

    private static string ParseValue(byte[] buffer, string key)
    {
        if (buffer.Length == 4)
        {
            int numeric = BinaryPrimitives.ReadInt32LittleEndian(buffer);
            if (numeric < 0) throw new IOException($"sysctlbyname({key}) returned a negative value.");
            return numeric.ToString(CultureInfo.InvariantCulture);
        }
        string text = Encoding.ASCII.GetString(buffer).TrimEnd('\0', ' ', '\t', '\r', '\n');
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int value) || value < 0)
            throw new IOException($"sysctlbyname({key}) returned a non-numeric value.");
        return value.ToString(CultureInfo.InvariantCulture);
    }

    private static void ValidateKey(string key)
    {
        if (key is null || !AllowedKeys.Contains(key)) throw new ArgumentException("Unsupported forwarding sysctl key.", nameof(key));
    }

    private static IOException Error(string operation, string key)
    {
        int errno = Marshal.GetLastPInvokeError();
        return new IOException($"sysctlbyname({key}) {operation} failed: errno={errno}.");
    }

    private static nuint UnsafeNullLength;

    [DllImport("libc", EntryPoint = "sysctlbyname", SetLastError = true)]
    private static extern int SysctlByName(byte[] name, IntPtr oldp, ref nuint oldlenp, IntPtr newp, nuint newlen);

    [DllImport("libc", EntryPoint = "sysctlbyname", SetLastError = true)]
    private static extern int SysctlByNameSize(byte[] name, IntPtr oldp, out nuint oldlenp, IntPtr newp, nuint newlen);
}
