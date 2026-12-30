using System.Buffers.Binary;
using System.ComponentModel;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Minimal P/Invoke bridge to the WFP management API in fwpuclnt.dll. Native structs are written into explicit
/// zeroed buffers at the byte offsets from the Windows SDK x64 layouts (fwpmtypes.h/fwpmu.h/fwptypes.h):
/// FWPM_SESSION0=72, FWPM_PROVIDER0=64, FWPM_SUBLAYER0=72, FWPM_FILTER0=200, FWPM_FILTER_CONDITION0=40.
/// No custom driver, callout, or user-mode data path is involved: only provider/sublayer/filter objects in BFE.
/// </summary>
internal sealed class L3WindowsWfpNative : IL3WindowsWfp
{
    internal const uint FwpEFilterNotFound = 0x80320003;
    internal const uint FwpEProviderNotFound = 0x80320005;
    internal const uint FwpESublayerNotFound = 0x80320007;
    internal const uint FwpENoTxnInProgress = 0x8032000D;
    internal const uint FwpEAlreadyExists = 0x80320009;

    internal const int SessionStructSize = 72;
    internal const int ProviderStructSize = 64;
    internal const int SublayerStructSize = 72;
    internal const int FilterStructSize = 200;
    internal const int ConditionStructSize = 40;

    private const uint RpcCAuthnWinnt = 10;
    private const uint FwpActionBlock = 0x00001001;
    private const uint FwpActionPermit = 0x00001002;
    private const int FwpUint8 = 1;
    private const int FwpUint16 = 2;
    private const int FwpUint32 = 3;
    private const int FwpUint64 = 4;
    private const int FwpV4AddrMask = 0x100;
    private const int FwpV6AddrMask = 0x101;

    private IntPtr _engine;

    private L3WindowsWfpNative(IntPtr engine) => _engine = engine;

    public static L3WindowsWfpNative Open()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows Filtering Platform is Windows-only.");
        IntPtr session = AllocZero(SessionStructSize);
        try
        {
            Marshal.WriteInt32(session, 32, 0);
            Marshal.WriteInt32(session, 36, 15000);
            Marshal.WriteInt32(session, 40, Environment.ProcessId);
            uint code = FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, session, out IntPtr engine);
            if (code != 0) throw new L3GatewayException("FwpmEngineOpen0 failed: " + ErrorText(code));
            return new L3WindowsWfpNative(engine);
        }
        finally
        {
            Marshal.FreeHGlobal(session);
        }
    }

    public bool ProviderExists(Guid key)
    {
        uint code = FwpmProviderGetByKey0(_engine, ref key, out IntPtr provider);
        if (code == FwpEProviderNotFound) return false;
        Check(code, "FwpmProviderGetByKey0(" + key + ")");
        FwpmFreeMemory0(ref provider);
        return true;
    }

    public bool SublayerExists(Guid key)
    {
        uint code = FwpmSubLayerGetByKey0(_engine, ref key, out IntPtr sublayer);
        if (code == FwpESublayerNotFound) return false;
        Check(code, "FwpmSubLayerGetByKey0(" + key + ")");
        FwpmFreeMemory0(ref sublayer);
        return true;
    }

    public bool FilterExists(ulong filterId) => GetFilter(filterId) is not null;

    public L3WindowsWfpFilterInfo? GetFilter(ulong filterId)
    {
        uint code = FwpmFilterGetById0(_engine, filterId, out IntPtr filter);
        if (code == FwpEFilterNotFound) return null;
        Check(code, "FwpmFilterGetById0(" + filterId + ")");
        try
        {
            Guid filterKey = ReadGuid(filter, 0);
            string? displayName = ReadStringPointer(filter, 16);
            IntPtr providerPtr = Marshal.ReadIntPtr(filter, 40);
            Guid providerKey = providerPtr == IntPtr.Zero ? Guid.Empty : ReadGuid(providerPtr, 0);
            Guid layerKey = ReadGuid(filter, 64);
            Guid subLayerKey = ReadGuid(filter, 80);
            int conditionCount = Marshal.ReadInt32(filter, 112);
            uint actionType = unchecked((uint)Marshal.ReadInt32(filter, 128));
            ulong id = unchecked((ulong)Marshal.ReadInt64(filter, 176));
            return new L3WindowsWfpFilterInfo(id, filterKey, layerKey, subLayerKey, providerKey, actionType, conditionCount, displayName);
        }
        finally
        {
            FwpmFreeMemory0(ref filter);
        }
    }

    public void BeginTransaction()
    {
        Check(FwpmTransactionBegin0(_engine, 0), "FwpmTransactionBegin0");
    }

    public void CommitTransaction()
    {
        Check(FwpmTransactionCommit0(_engine), "FwpmTransactionCommit0");
    }

    public void AbortTransaction()
    {
        uint code = FwpmTransactionAbort0(_engine);
        if (code != 0 && code != FwpENoTxnInProgress) Check(code, "FwpmTransactionAbort0");
    }

    public void AddProvider(Guid key, string name)
    {
        IntPtr provider = AllocZero(ProviderStructSize);
        IntPtr namePointer = Marshal.StringToHGlobalUni(name);
        try
        {
            WriteGuid(provider, 0, key);
            Marshal.WriteIntPtr(provider, 16, namePointer);
            Marshal.WriteIntPtr(provider, 24, namePointer);
            Check(FwpmProviderAdd0(_engine, provider, IntPtr.Zero), "FwpmProviderAdd0(" + key + ")");
        }
        finally
        {
            Marshal.FreeHGlobal(namePointer);
            Marshal.FreeHGlobal(provider);
        }
    }

    public void AddSublayer(Guid key, Guid providerKey, string name, ushort weight)
    {
        IntPtr sublayer = AllocZero(SublayerStructSize);
        IntPtr namePointer = Marshal.StringToHGlobalUni(name);
        IntPtr providerPointer = GuidPointer(providerKey);
        try
        {
            WriteGuid(sublayer, 0, key);
            Marshal.WriteIntPtr(sublayer, 16, namePointer);
            Marshal.WriteIntPtr(sublayer, 24, namePointer);
            Marshal.WriteIntPtr(sublayer, 40, providerPointer);
            Marshal.WriteInt16(sublayer, 64, unchecked((short)weight));
            Check(FwpmSubLayerAdd0(_engine, sublayer, IntPtr.Zero), "FwpmSubLayerAdd0(" + key + ")");
        }
        finally
        {
            Marshal.FreeHGlobal(providerPointer);
            Marshal.FreeHGlobal(namePointer);
            Marshal.FreeHGlobal(sublayer);
        }
    }

    public ulong AddFilter(Guid providerKey, Guid sublayerKey, Guid filterKey, L3WindowsWfpFilterSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var allocations = new List<IntPtr>();
        IntPtr filter = AllocZero(FilterStructSize);
        try
        {
            WriteGuid(filter, 0, filterKey);
            IntPtr tagPointer = Marshal.StringToHGlobalUni(spec.Tag);
            allocations.Add(tagPointer);
            Marshal.WriteIntPtr(filter, 16, tagPointer);
            Marshal.WriteIntPtr(filter, 24, tagPointer);
            Marshal.WriteInt32(filter, 32, 0);
            IntPtr providerPointer = GuidPointer(providerKey);
            allocations.Add(providerPointer);
            Marshal.WriteIntPtr(filter, 40, providerPointer);
            WriteGuid(filter, 64, L3WindowsWfpFields.Layer(spec.Layer));
            WriteGuid(filter, 80, sublayerKey);

            IntPtr weightPointer = Marshal.AllocHGlobal(8);
            allocations.Add(weightPointer);
            Marshal.WriteInt64(weightPointer, 0, unchecked((long)spec.Weight));
            Marshal.WriteInt32(filter, 96, FwpUint64);
            Marshal.WriteIntPtr(filter, 104, weightPointer);

            int count = spec.Conditions.Count;
            Marshal.WriteInt32(filter, 112, count);
            if (count > 0)
            {
                IntPtr conditions = AllocZero(ConditionStructSize * count);
                allocations.Add(conditions);
                for (int i = 0; i < count; i++)
                {
                    L3WindowsWfpCondition condition = spec.Conditions[i];
                    IntPtr target = conditions + i * ConditionStructSize;
                    WriteGuid(target, 0, condition.FieldKey);
                    Marshal.WriteInt32(target, 16, 0);
                    switch (condition.ValueType)
                    {
                        case L3WindowsWfpValueType.UInt8:
                            Marshal.WriteInt32(target, 24, FwpUint8);
                            Marshal.WriteByte(target, 32, checked((byte)condition.Integer));
                            break;
                        case L3WindowsWfpValueType.UInt16:
                            Marshal.WriteInt32(target, 24, FwpUint16);
                            Marshal.WriteInt16(target, 32, checked((short)condition.Integer));
                            break;
                        case L3WindowsWfpValueType.UInt32:
                            Marshal.WriteInt32(target, 24, FwpUint32);
                            Marshal.WriteInt32(target, 32, unchecked((int)condition.Integer));
                            break;
                        case L3WindowsWfpValueType.UInt64:
                            {
                                Marshal.WriteInt32(target, 24, FwpUint64);
                                IntPtr value = Marshal.AllocHGlobal(8);
                                allocations.Add(value);
                                Marshal.WriteInt64(value, 0, unchecked((long)condition.Integer));
                                Marshal.WriteIntPtr(target, 32, value);
                                break;
                            }
                        case L3WindowsWfpValueType.V4AddrMask:
                            {
                                Marshal.WriteInt32(target, 24, FwpV4AddrMask);
                                if (condition.Prefix is null || condition.Prefix.Network.AddressFamily != AddressFamily.InterNetwork) throw new L3GatewayException("A V4 address-mask condition requires an IPv4 prefix.");
                                IntPtr value = AllocZero(8);
                                allocations.Add(value);
                                byte[] bytes = condition.Prefix.Network.GetAddressBytes();
                                uint address = BinaryPrimitives.ReadUInt32BigEndian(bytes);
                                uint mask = condition.Prefix.PrefixLength == 0 ? 0 : 0xFFFFFFFFu << (32 - condition.Prefix.PrefixLength);
                                Marshal.WriteInt32(value, 0, unchecked((int)address));
                                Marshal.WriteInt32(value, 4, unchecked((int)mask));
                                Marshal.WriteIntPtr(target, 32, value);
                                break;
                            }
                        case L3WindowsWfpValueType.V6AddrMask:
                            {
                                Marshal.WriteInt32(target, 24, FwpV6AddrMask);
                                if (condition.Prefix is null || condition.Prefix.Network.AddressFamily != AddressFamily.InterNetworkV6) throw new L3GatewayException("A V6 address-mask condition requires an IPv6 prefix.");
                                IntPtr value = AllocZero(17);
                                allocations.Add(value);
                                byte[] bytes = condition.Prefix.Network.GetAddressBytes();
                                Marshal.Copy(bytes, 0, value, 16);
                                Marshal.WriteByte(value, 16, checked((byte)condition.Prefix.PrefixLength));
                                Marshal.WriteIntPtr(target, 32, value);
                                break;
                            }
                        default:
                            throw new L3GatewayException("Unsupported WFP condition value type " + condition.ValueType + ".");
                    }
                }
                Marshal.WriteIntPtr(filter, 120, conditions);
            }

            uint actionType = spec.Action == L3WindowsWfpFilterAction.Block ? FwpActionBlock : FwpActionPermit;
            Marshal.WriteInt32(filter, 128, unchecked((int)actionType));
            WriteGuid(filter, 132, providerKey);
            uint code = FwpmFilterAdd0(_engine, filter, IntPtr.Zero, out ulong id);
            Check(code, "FwpmFilterAdd0('" + spec.Tag + "')");
            return id;
        }
        finally
        {
            foreach (IntPtr pointer in allocations) Marshal.FreeHGlobal(pointer);
            Marshal.FreeHGlobal(filter);
        }
    }

    public void DeleteFilter(ulong filterId)
    {
        uint code = FwpmFilterDeleteById0(_engine, filterId);
        if (code != 0 && code != FwpEFilterNotFound) Check(code, "FwpmFilterDeleteById0(" + filterId + ")");
    }

    public void DeleteSublayer(Guid key)
    {
        uint code = FwpmSubLayerDeleteByKey0(_engine, ref key);
        if (code != 0 && code != FwpESublayerNotFound) Check(code, "FwpmSubLayerDeleteByKey0(" + key + ")");
    }

    public void DeleteProvider(Guid key)
    {
        uint code = FwpmProviderDeleteByKey0(_engine, ref key);
        if (code != 0 && code != FwpEProviderNotFound) Check(code, "FwpmProviderDeleteByKey0(" + key + ")");
    }

    public void Dispose()
    {
        IntPtr engine = Interlocked.Exchange(ref _engine, IntPtr.Zero);
        if (engine != IntPtr.Zero) _ = FwpmEngineClose0(engine);
    }

    internal static uint ActionBlockValue => FwpActionBlock;
    internal static uint ActionPermitValue => FwpActionPermit;

    private static void Check(uint code, string operation)
    {
        if (code != 0) throw new L3GatewayException(operation + " failed: " + ErrorText(code));
    }

    internal static string ErrorText(uint code)
    {
        string message;
        try { message = new Win32Exception(unchecked((int)code)).Message; }
        catch { message = "unknown error"; }
        return "0x" + code.ToString("X8", System.Globalization.CultureInfo.InvariantCulture) + " (" + message + ")";
    }

    private static IntPtr AllocZero(int size)
    {
        IntPtr pointer = Marshal.AllocHGlobal(size);
        Marshal.Copy(new byte[size], 0, pointer, size);
        return pointer;
    }

    private static IntPtr GuidPointer(Guid value)
    {
        IntPtr pointer = Marshal.AllocHGlobal(16);
        WriteGuid(pointer, 0, value);
        return pointer;
    }

    private static void WriteGuid(IntPtr pointer, int offset, Guid value)
    {
        Marshal.Copy(value.ToByteArray(), 0, pointer + offset, 16);
    }

    private static Guid ReadGuid(IntPtr pointer, int offset)
    {
        byte[] bytes = new byte[16];
        Marshal.Copy(pointer + offset, bytes, 0, 16);
        return new Guid(bytes);
    }

    private static string? ReadStringPointer(IntPtr pointer, int offset)
    {
        IntPtr stringPointer = Marshal.ReadIntPtr(pointer, offset);
        return stringPointer == IntPtr.Zero ? null : Marshal.PtrToStringUni(stringPointer);
    }

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmEngineOpen0([MarshalAs(UnmanagedType.LPWStr)] string? serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmProviderAdd0(IntPtr engineHandle, IntPtr provider, IntPtr sd);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmProviderGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr provider);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, IntPtr subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr subLayer);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, IntPtr filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmFilterGetById0(IntPtr engineHandle, ulong id, out IntPtr filter);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern void FwpmFreeMemory0(ref IntPtr pointer);
}
