using System.Globalization;
using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

/// <summary>The two registry value shapes this backend can snapshot and restore.</summary>
public enum RxValueKind
{
    /// <summary>REG_SZ.</summary>
    String,
    /// <summary>REG_DWORD.</summary>
    DWord,
}

/// <summary>An exact value read from, or to be written to, the proxy value set.</summary>
public sealed record RxValue
{
    private RxValue(RxValueKind kind, string? stringValue, int? dWordValue)
    {
        Kind = kind;
        StringValue = stringValue;
        DWordValue = dWordValue;
    }

    /// <summary>Creates a string value.</summary>
    public static RxValue FromString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(RxValueKind.String, value, null);
    }

    /// <summary>Creates a DWORD value.</summary>
    public static RxValue FromDWord(int value) => new(RxValueKind.DWord, null, value);

    /// <summary>The value shape.</summary>
    public RxValueKind Kind { get; }
    /// <summary>The string data, if this is a string value.</summary>
    public string? StringValue { get; }
    /// <summary>The DWORD data, if this is a DWORD value.</summary>
    public int? DWordValue { get; }
}

/// <summary>Identifies a value under a registry subkey relative to HKEY_CURRENT_USER.</summary>
public readonly record struct RxValueKey
{
    /// <summary>Creates a registry snapshot key.</summary>
    public RxValueKey(string subKey, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        SubKey = subKey;
        Name = name;
    }

    /// <summary>The subkey path below HKEY_CURRENT_USER.</summary>
    public string SubKey { get; }
    /// <summary>The value name.</summary>
    public string Name { get; }
}

/// <summary>
/// The low-level snapshot store used by the Windows backend. The live implementation is
/// <see cref="WindowsRegistryRxSnapshotStore"/>; tests and embedding hosts may supply an
/// in-memory store instead.
/// </summary>
public interface IRxSnapshotStore
{
    /// <summary>Reads the exact current value or null when the value does not exist.</summary>
    ValueTask<RxValue?> ReadAsync(RxValueKey key, CancellationToken cancellationToken = default);
    /// <summary>Writes an exact value; null deletes it. Never called by this library except by an explicit Apply/Restore/Recover.</summary>
    ValueTask WriteAsync(RxValueKey key, RxValue? value, CancellationToken cancellationToken = default);
}

/// <summary>
/// Live HKCU store. Explicitly constructing this class permits later Apply/Restore calls to
/// change the current user's Internet Settings proxy values. It never changes proxy settings on
/// construction. The store does not broadcast WinINet settings changes; existing applications
/// may need a restart or their own refresh. Do not construct this in tests.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsRegistryRxSnapshotStore : IRxSnapshotStore
{
    /// <inheritdoc />
    public ValueTask<RxValue?> ReadAsync(RxValueKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using RegistryKey? subKey = Registry.CurrentUser.OpenSubKey(key.SubKey, writable: false);
            if (subKey is null) return new ValueTask<RxValue?>((RxValue?)null);
            string? actualName = null;
            foreach (string candidate in subKey.GetValueNames())
            {
                if (string.Equals(candidate, key.Name, StringComparison.OrdinalIgnoreCase))
                {
                    actualName = candidate;
                    break;
                }
            }
            if (actualName is null) return new ValueTask<RxValue?>((RxValue?)null);
            RegistryValueKind kind = subKey.GetValueKind(actualName);
            object? raw = subKey.GetValue(actualName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (kind == RegistryValueKind.String && raw is string text)
                return new ValueTask<RxValue?>(RxValue.FromString(text));
            if (kind == RegistryValueKind.DWord && raw is int dword)
                return new ValueTask<RxValue?>(RxValue.FromDWord(dword));
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState,
                "A Windows proxy value exists with an unexpected registry type.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState,
                "The current user's Internet Settings registry values could not be read.", ex);
        }
    }

    /// <inheritdoc />
    public ValueTask WriteAsync(RxValueKey key, RxValue? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using RegistryKey? subKey = Registry.CurrentUser.OpenSubKey(key.SubKey, writable: true)
                ?? Registry.CurrentUser.CreateSubKey(key.SubKey, writable: true);
            if (subKey is null)
                throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState,
                    "The current user's Internet Settings registry key could not be opened for writing.");
            if (value is null)
            {
                subKey.DeleteValue(key.Name, throwOnMissingValue: false);
            }
            else if (value.Kind == RxValueKind.String && value.StringValue is not null)
            {
                subKey.SetValue(key.Name, value.StringValue, RegistryValueKind.String);
            }
            else if (value.Kind == RxValueKind.DWord && value.DWordValue is not null)
            {
                subKey.SetValue(key.Name, value.DWordValue.Value, RegistryValueKind.DWord);
            }
            else
            {
                throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "A malformed Windows snapshot value cannot be written.");
            }
            subKey.Flush();
            return ValueTask.CompletedTask;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState,
                "The current user's Internet Settings registry values could not be written.", ex);
        }
    }
}

/// <summary>
/// Transactional field backend for the current user's Windows Internet Settings proxy values.
/// It works only through the supplied <see cref="IRxSnapshotStore"/> and performs no I/O on
/// construction. Use <see cref="WindowsRegistryRxSnapshotStore"/> explicitly for live edits;
/// those edits change the current user's proxy configuration.
/// </summary>
public sealed class WindowsProxyBackend : ISystemProxyBackend
{
    private readonly IRxSnapshotStore _store;

    /// <summary>Creates a Windows backend over a snapshot store.</summary>
    public WindowsProxyBackend(IRxSnapshotStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
    }

    /// <inheritdoc />
    public SystemProxyPlatform Platform => SystemProxyPlatform.Windows;

    /// <inheritdoc />
    public string BackendId => "windows.hkcu.internet-settings";

    /// <inheritdoc />
    public SystemProxyChangeSet CreateChangeSet(SystemProxyPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Platform != Platform)
            throw new SystemProxyBackendException(SystemProxyBackendError.Unsupported, "The plan platform does not match this Windows backend.");
        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
        if (!validation.IsValid) throw new SystemProxyPlanRejectedException(validation);
        var mutations = new List<SystemProxyFieldMutation>(plan.Steps.Count);
        foreach (SystemProxyPlanStep step in plan.Steps)
        {
            SystemProxyRegistrySet registry = (SystemProxyRegistrySet)step;
            SystemProxySettingValue desired = registry.Kind == SystemProxyRegistryValueKind.String
                ? SystemProxySettingValue.FromString(registry.StringValue!)
                : SystemProxySettingValue.FromDWord(registry.DWordValue!.Value);
            mutations.Add(new(new SystemProxyFieldKey(SystemProxyPlanValidator.WindowsInternetSettingsSubKey, registry.Name), desired));
        }
        return new SystemProxyChangeSet(Platform, BackendId, SystemProxyPlanIntent.Enable, plan.Endpoint, validation.Notes, mutations);
    }

    /// <inheritdoc />
    public async ValueTask<SystemProxySettingValue?> ReadAsync(SystemProxyFieldKey key, CancellationToken cancellationToken = default)
    {
        string name = GetFieldName(key, out SystemProxyValueKind expectedKind);
        RxValue? value = await _store.ReadAsync(new RxValueKey(SystemProxyPlanValidator.WindowsInternetSettingsSubKey, name), cancellationToken).ConfigureAwait(false);
        if (value is null) return null;
        return value.Kind switch
        {
            RxValueKind.String when expectedKind == SystemProxyValueKind.String && value.StringValue is not null =>
                SystemProxySettingValue.FromString(value.StringValue),
            RxValueKind.DWord when expectedKind == SystemProxyValueKind.DWord && value.DWordValue is not null =>
                SystemProxySettingValue.FromDWord(value.DWordValue.Value),
            _ => throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState,
                "A Windows proxy value has a registry type that does not match its field."),
        };
    }

    /// <inheritdoc />
    public async ValueTask WriteAsync(SystemProxyFieldKey key, SystemProxySettingValue? value, CancellationToken cancellationToken = default)
    {
        string name = GetFieldName(key, out SystemProxyValueKind expectedKind);
        RxValue? rxValue = null;
        if (value is not null)
        {
            if (value.Kind != expectedKind)
                throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The value kind does not match the Windows proxy field.");
            rxValue = value.Kind == SystemProxyValueKind.String
                ? RxValue.FromString(value.StringValue!)
                : RxValue.FromDWord(value.DWordValue!.Value);
        }
        await _store.WriteAsync(new RxValueKey(SystemProxyPlanValidator.WindowsInternetSettingsSubKey, name), rxValue, cancellationToken).ConfigureAwait(false);
    }

    private static string GetFieldName(SystemProxyFieldKey key, out SystemProxyValueKind expectedKind)
    {
        if (!string.Equals(key.Area, SystemProxyPlanValidator.WindowsInternetSettingsSubKey, StringComparison.OrdinalIgnoreCase)
            || key.Name is not ("ProxyServer" or "ProxyOverride" or "ProxyEnable" or "AutoConfigURL"))
            throw new SystemProxyBackendException(SystemProxyBackendError.InvalidState, "The field is not one of the four approved Windows proxy settings.");
        expectedKind = key.Name == "ProxyEnable" ? SystemProxyValueKind.DWord : SystemProxyValueKind.String;
        return key.Name;
    }
}
