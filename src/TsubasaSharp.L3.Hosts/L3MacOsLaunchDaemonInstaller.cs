using System.Text;
using System.Text.Json;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Error codes for fail-closed macOS LaunchDaemon lifecycle operations.</summary>
public static class L3MacOsLaunchDaemonErrorCodes
{
    public const string UnsupportedHost = "l3.macos_launchd_unsupported_host";
    public const string RootRequired = "l3.macos_launchd_root_required";
    public const string MissingProgram = "l3.macos_launchd_missing_program";
    public const string MissingTool = "l3.macos_launchd_missing_tool";
    public const string Unmanaged = "l3.macos_launchd_unmanaged";
    public const string Modified = "l3.macos_launchd_modified";
    public const string DefinitionChanged = "l3.macos_launchd_definition_changed";
    public const string CommandFailed = "l3.macos_launchd_command_failed";
    public const string RollbackFailed = "l3.macos_launchd_rollback_failed";
    public const string IoFailed = "l3.macos_launchd_io_failed";
}

/// <summary>Fail-closed LaunchDaemon lifecycle error; messages never contain secret values or raw command output.</summary>
public sealed class L3MacOsLaunchDaemonException : Exception
{
    public L3MacOsLaunchDaemonException(string code, string message) : base(message) => Code = code;
    public L3MacOsLaunchDaemonException(string code, string message, Exception innerException) : base(message, innerException) => Code = code;
    public string Code { get; }
}

/// <summary>Ownership classification derived from the installed plist and its installer record.</summary>
public enum L3MacOsLaunchDaemonOwnership
{
    Absent,
    Owned,
    OwnedPlistMissing,
    Unmanaged,
    Modified,
}

public enum L3MacOsLaunchDaemonInstallOutcome
{
    Installed,
    AlreadyInstalled,
    RepairedLoad,
}

public enum L3MacOsLaunchDaemonUninstallOutcome
{
    Uninstalled,
    NotInstalled,
}

/// <summary>Observed LaunchDaemon state. Loaded is queried from the system launchd domain unless otherwise noted.</summary>
public sealed record L3MacOsLaunchDaemonStatus(
    string Label,
    bool PlistExists,
    bool OwnershipRecordExists,
    L3MacOsLaunchDaemonOwnership Ownership,
    bool Loaded,
    string? ObservedPlistSha256,
    string? RecordedPlistSha256);

/// <summary>Minimal filesystem seam for deterministic LaunchDaemon tests. Paths are macOS-style POSIX paths.</summary>
public interface IL3MacOsLaunchDaemonFileSystem
{
    bool FileExists(string path);
    bool DirectoryExists(string path);
    bool IsExecutableFile(string path);
    byte[] ReadAllBytes(string path);
    void WriteAtomic(string path, ReadOnlyMemory<byte> content, UnixFileMode mode);
    void DeleteFile(string path);
    void EnsureDirectory(string path, UnixFileMode mode);
}

/// <summary>Real filesystem implementation used on macOS. Writes use a same-directory temp file then atomic rename.</summary>
public sealed class L3MacOsLaunchDaemonFileSystem : IL3MacOsLaunchDaemonFileSystem
{
    public bool FileExists(string path) => File.Exists(path);
    public bool DirectoryExists(string path) => Directory.Exists(path);

    public bool IsExecutableFile(string path)
    {
        if (!File.Exists(path)) return false;
        if (OperatingSystem.IsWindows()) return true;
        UnixFileMode mode = File.GetUnixFileMode(path);
        return (mode & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) != 0;
    }

    public byte[] ReadAllBytes(string path) => File.ReadAllBytes(path);

    public void WriteAtomic(string path, ReadOnlyMemory<byte> content, UnixFileMode mode)
    {
        string directory = Path.GetDirectoryName(path) ?? throw new IOException("The target path has no parent directory.");
        string temp = Path.Combine(directory, "." + Path.GetFileName(path) + ".tmp-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 4096,
            };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = mode;
            using (var stream = new FileStream(temp, options))
            {
                stream.Write(content.Span);
                stream.Flush(flushToDisk: true);
            }
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, mode);
            File.Move(temp, path, overwrite: false);
        }
        catch
        {
            try { if (File.Exists(temp)) File.Delete(temp); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            throw;
        }
    }

    public void DeleteFile(string path)
    {
        if (File.Exists(path)) File.Delete(path);
    }

    public void EnsureDirectory(string path, UnixFileMode mode)
    {
        if (File.Exists(path)) throw new IOException("A file exists where a directory is required.");
        Directory.CreateDirectory(path);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, mode);
    }
}

/// <summary>
/// Installs, inspects and removes one L3 LaunchDaemon. An ownership record (label + plist SHA-256) is written before
/// the plist. Existing foreign, corrupt or modified files are never overwritten or removed. A failed fresh install
/// bootouts only a job whose bootstrap succeeded in this attempt and removes only the newly written owned pair; if
/// cleanup cannot be verified it retains the ownership record and fails closed with
/// <see cref="L3MacOsLaunchDaemonErrorCodes.RollbackFailed"/>.
/// </summary>
public sealed class L3MacOsLaunchDaemonInstaller
{
    private const UnixFileMode DirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private const UnixFileMode PrivateDirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode RecordMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PlistMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const string OwnershipSchemaVersion = "1";

    private readonly IL3CommandRunner _runner;
    private readonly IL3MacOsLaunchDaemonFileSystem _files;
    private readonly bool _enforceHost;

    public L3MacOsLaunchDaemonInstaller()
        : this(new L3ProcessCommandRunner(), new L3MacOsLaunchDaemonFileSystem(), enforceHost: true) { }

    internal L3MacOsLaunchDaemonInstaller(
        IL3CommandRunner runner, IL3MacOsLaunchDaemonFileSystem files, bool enforceHost)
    {
        ArgumentNullException.ThrowIfNull(runner);
        ArgumentNullException.ThrowIfNull(files);
        _runner = runner;
        _files = files;
        _enforceHost = enforceHost;
    }

    public async Task<L3MacOsLaunchDaemonInstallOutcome> InstallAsync(
        L3MacOsLaunchDaemonDefinition definition, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        definition.Validate();
        L3MacOsLaunchDaemonLayout layout = definition.Layout;
        await EnsureHostAsync(layout, requireRoot: true, validateTools: true, cancellationToken).ConfigureAwait(false);
        if (!_files.IsExecutableFile(definition.ProgramArguments[0]))
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.MissingProgram,
                "The configured server executable is missing or not executable; no LaunchDaemon was installed.");

        byte[] plist = definition.RenderPlistBytes();
        string sha256 = L3MacOsLaunchDaemonDefinition.Sha256Hex(plist);
        ObservedState state = ReadState(layout, out OwnershipRecord? record);
        if (state.Ownership == L3MacOsLaunchDaemonOwnership.Unmanaged)
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.Unmanaged,
                "A plist without a valid matching installer record exists; refusing to overwrite or remove it.");
        if (state.Ownership == L3MacOsLaunchDaemonOwnership.Modified)
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.Modified,
                "The installed plist was modified after installation; refusing to overwrite, unload or remove it.");
        if (state.Ownership == L3MacOsLaunchDaemonOwnership.Owned)
        {
            if (!string.Equals(record!.PlistSha256, sha256, StringComparison.Ordinal))
                throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.DefinitionChanged,
                    "An owned LaunchDaemon with a different definition is already installed; uninstall it explicitly before installing a changed definition.");
            if (await IsLoadedAsync(layout, cancellationToken).ConfigureAwait(false))
                return L3MacOsLaunchDaemonInstallOutcome.AlreadyInstalled;
            await BootstrapAndVerifyAsync(layout, cancellationToken).ConfigureAwait(false);
            return L3MacOsLaunchDaemonInstallOutcome.RepairedLoad;
        }
        if (state.Ownership is L3MacOsLaunchDaemonOwnership.Absent or L3MacOsLaunchDaemonOwnership.OwnedPlistMissing)
        {
            if (await IsLoadedAsync(layout, cancellationToken).ConfigureAwait(false))
                throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.Unmanaged,
                    state.Ownership == L3MacOsLaunchDaemonOwnership.OwnedPlistMissing
                        ? "The owned plist is missing but launchd still reports the label loaded; refusing automatic repair."
                        : "launchd already reports the label loaded while no installer plist exists; refusing to overwrite or unload the existing job.");
            if (state.Ownership == L3MacOsLaunchDaemonOwnership.OwnedPlistMissing)
                _files.DeleteFile(layout.OwnershipPath);
        }

        EnsureInstallDirectories(layout);
        byte[] recordBytes = SerializeRecord(layout.Label, sha256);
        bool attemptedLoad = false;
        try
        {
            _files.WriteAtomic(layout.OwnershipPath, recordBytes, RecordMode);
            await RunRequiredAsync(layout.ChownPath, ["root:wheel", layout.OwnershipPath], "ownership record ownership", cancellationToken).ConfigureAwait(false);
            _files.WriteAtomic(layout.PlistPath, plist, PlistMode);
            await RunRequiredAsync(layout.ChownPath, ["root:wheel", layout.PlistPath], "plist ownership", cancellationToken).ConfigureAwait(false);
            await RunRequiredAsync(layout.PlutilPath, ["-lint", layout.PlistPath], "plist validation", cancellationToken).ConfigureAwait(false);
            await BootstrapOnlyAsync(layout, cancellationToken).ConfigureAwait(false);
            attemptedLoad = true;
            await VerifyLoadedAfterBootstrapAsync(layout, cancellationToken).ConfigureAwait(false);
            return L3MacOsLaunchDaemonInstallOutcome.Installed;
        }
        catch (Exception installFailure)
        {
            await CleanupFailedFreshInstallAsync(layout, attemptedLoad, installFailure).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<L3MacOsLaunchDaemonUninstallOutcome> UninstallAsync(
        L3MacOsLaunchDaemonLayout layout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(layout);
        layout.Validate();
        await EnsureHostAsync(layout, requireRoot: true, validateTools: true, cancellationToken).ConfigureAwait(false);
        ObservedState state = ReadState(layout, out _);
        if (state.Ownership == L3MacOsLaunchDaemonOwnership.Absent)
            return L3MacOsLaunchDaemonUninstallOutcome.NotInstalled;
        if (state.Ownership == L3MacOsLaunchDaemonOwnership.Unmanaged)
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.Unmanaged,
                "The plist or installer record is not owned by this installer; refusing to unload or delete it.");
        if (state.Ownership == L3MacOsLaunchDaemonOwnership.Modified)
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.Modified,
                "The installed plist was modified after installation; refusing to unload or delete it.");

        if (await IsLoadedAsync(layout, cancellationToken).ConfigureAwait(false))
        {
            L3CommandResult bootout = await RunAsync(layout.LaunchctlPath, ["bootout", "system/" + layout.Label], cancellationToken).ConfigureAwait(false);
            if (!bootout.Succeeded && !IsNotLoaded(bootout))
                throw CommandFailed("launchctl bootout", bootout.ExitCode);
            if (await IsLoadedAsync(layout, cancellationToken).ConfigureAwait(false))
                throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.CommandFailed,
                    "launchctl still reports the service loaded after bootout; no owned files were deleted.");
        }

        if (_files.FileExists(layout.PlistPath)) _files.DeleteFile(layout.PlistPath);
        if (_files.FileExists(layout.OwnershipPath)) _files.DeleteFile(layout.OwnershipPath);
        return L3MacOsLaunchDaemonUninstallOutcome.Uninstalled;
    }

    public async Task<L3MacOsLaunchDaemonStatus> GetStatusAsync(
        L3MacOsLaunchDaemonLayout layout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(layout);
        layout.Validate();
        await EnsureHostAsync(layout, requireRoot: true, validateTools: false, cancellationToken).ConfigureAwait(false);
        if (!_files.FileExists(layout.LaunchctlPath))
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.MissingTool, "The configured launchctl tool does not exist.");
        ObservedState state = ReadState(layout, out OwnershipRecord? record);
        bool loaded = await IsLoadedAsync(layout, cancellationToken).ConfigureAwait(false);
        return new L3MacOsLaunchDaemonStatus(layout.Label, state.PlistExists, state.RecordExists, state.Ownership,
            loaded, state.ObservedPlistSha256, record?.PlistSha256);
    }

    private async Task EnsureHostAsync(
        L3MacOsLaunchDaemonLayout layout, bool requireRoot, bool validateTools, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_enforceHost)
        {
            if (!OperatingSystem.IsMacOS())
                throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.UnsupportedHost,
                    "macOS LaunchDaemon installation is supported only on macOS.");
            if (requireRoot && !Environment.IsPrivilegedProcess)
                throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.RootRequired,
                    "Managing the system LaunchDaemon requires root privileges (effective uid 0).");
        }
        if (!validateTools) return;
        foreach (string tool in new[] { layout.LaunchctlPath, layout.PlutilPath, layout.ChownPath })
        {
            if (!_files.FileExists(tool))
                throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.MissingTool,
                    "A required macOS launchd or plist tool is missing; no LaunchDaemon state was changed.");
        }
    }

    private void EnsureInstallDirectories(L3MacOsLaunchDaemonLayout layout)
    {
        EnsureDirectory(layout.LaunchDaemonDirectory, DirectoryMode);
        EnsureDirectory(layout.OwnershipDirectory, PrivateDirectoryMode);
        EnsureDirectory(layout.LogDirectory, PrivateDirectoryMode);
    }

    private void EnsureDirectory(string path, UnixFileMode mode)
    {
        try
        {
            if (_files.FileExists(path)) throw new IOException("A file exists where a directory is required.");
            _files.EnsureDirectory(path, mode);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.IoFailed,
                "A required LaunchDaemon directory could not be prepared.", exception);
        }
    }

    private async Task BootstrapAndVerifyAsync(L3MacOsLaunchDaemonLayout layout, CancellationToken cancellationToken)
    {
        await BootstrapOnlyAsync(layout, cancellationToken).ConfigureAwait(false);
        await VerifyLoadedAfterBootstrapAsync(layout, cancellationToken).ConfigureAwait(false);
    }

    private async Task BootstrapOnlyAsync(L3MacOsLaunchDaemonLayout layout, CancellationToken cancellationToken)
    {
        L3CommandResult bootstrap = await RunAsync(layout.LaunchctlPath, ["bootstrap", "system", layout.PlistPath], cancellationToken).ConfigureAwait(false);
        if (!bootstrap.Succeeded) throw CommandFailed("launchctl bootstrap", bootstrap.ExitCode);
    }

    private async Task VerifyLoadedAfterBootstrapAsync(L3MacOsLaunchDaemonLayout layout, CancellationToken cancellationToken)
    {
        if (!await IsLoadedAsync(layout, cancellationToken).ConfigureAwait(false))
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.CommandFailed,
                "launchctl did not report the service loaded after bootstrap.");
    }

    private async Task CleanupFailedFreshInstallAsync(
        L3MacOsLaunchDaemonLayout layout, bool attemptedLoad, Exception installFailure)
    {
        try
        {
            // A failed bootstrap may have collided with a pre-existing job using the same label; only unload a job
            // whose bootstrap succeeded in this attempt so cleanup never tears down someone else's loaded service.
            if (attemptedLoad && await IsLoadedAsync(layout, CancellationToken.None).ConfigureAwait(false))
            {
                L3CommandResult bootout = await RunAsync(layout.LaunchctlPath, ["bootout", "system/" + layout.Label], CancellationToken.None).ConfigureAwait(false);
                if (!bootout.Succeeded && !IsNotLoaded(bootout)) throw CommandFailed("launchctl bootout during rollback", bootout.ExitCode);
                if (await IsLoadedAsync(layout, CancellationToken.None).ConfigureAwait(false))
                    throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.RollbackFailed,
                        "The failed service remained loaded after rollback bootout.");
            }
            if (_files.FileExists(layout.PlistPath)) _files.DeleteFile(layout.PlistPath);
            if (_files.FileExists(layout.OwnershipPath)) _files.DeleteFile(layout.OwnershipPath);
        }
        catch (Exception rollbackFailure)
        {
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.RollbackFailed,
                "LaunchDaemon installation failed and owned cleanup could not be verified; ownership files were retained for retry.",
                new AggregateException(installFailure, rollbackFailure));
        }
    }

    private async Task<bool> IsLoadedAsync(L3MacOsLaunchDaemonLayout layout, CancellationToken cancellationToken)
    {
        L3CommandResult result = await RunAsync(layout.LaunchctlPath, ["print", "system/" + layout.Label], cancellationToken).ConfigureAwait(false);
        if (result.Succeeded) return true;
        if (IsNotLoaded(result)) return false;
        throw CommandFailed("launchctl print", result.ExitCode);
    }

    private async Task RunRequiredAsync(
        string executable, IReadOnlyList<string> arguments, string action, CancellationToken cancellationToken)
    {
        L3CommandResult result = await RunAsync(executable, arguments, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded) throw CommandFailed(action, result.ExitCode);
    }

    private async Task<L3CommandResult> RunAsync(
        string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        try
        {
            return await _runner.RunAsync(executable, arguments, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new L3MacOsLaunchDaemonException(L3MacOsLaunchDaemonErrorCodes.CommandFailed,
                "A required LaunchDaemon system command could not be completed.", exception);
        }
    }

    private static L3MacOsLaunchDaemonException CommandFailed(string action, int exitCode)
        => new(L3MacOsLaunchDaemonErrorCodes.CommandFailed, action + " failed (exit " + exitCode.ToString(System.Globalization.CultureInfo.InvariantCulture) + ").");

    private static bool IsNotLoaded(L3CommandResult result)
    {
        string text = (result.StandardError + "\n" + result.StandardOutput).ToLowerInvariant();
        return text.Contains("could not find service", StringComparison.Ordinal)
            || text.Contains("no such process", StringComparison.Ordinal)
            || text.Contains("not loaded", StringComparison.Ordinal)
            || text.Contains("unknown service", StringComparison.Ordinal)
            || text.Contains("does not exist", StringComparison.Ordinal);
    }

    private ObservedState ReadState(L3MacOsLaunchDaemonLayout layout, out OwnershipRecord? record)
    {
        bool plistExists = _files.FileExists(layout.PlistPath);
        bool recordExists = _files.FileExists(layout.OwnershipPath);
        record = recordExists ? TryParseRecord(layout, _files.ReadAllBytes(layout.OwnershipPath)) : null;
        byte[]? plistBytes = plistExists ? _files.ReadAllBytes(layout.PlistPath) : null;
        string? observedSha = plistBytes is null ? null : L3MacOsLaunchDaemonDefinition.Sha256Hex(plistBytes);
        L3MacOsLaunchDaemonOwnership ownership;
        if (!plistExists && !recordExists) ownership = L3MacOsLaunchDaemonOwnership.Absent;
        else if (record is null) ownership = L3MacOsLaunchDaemonOwnership.Unmanaged;
        else if (!plistExists) ownership = L3MacOsLaunchDaemonOwnership.OwnedPlistMissing;
        else if (!string.Equals(observedSha, record.PlistSha256, StringComparison.Ordinal)) ownership = L3MacOsLaunchDaemonOwnership.Modified;
        else ownership = L3MacOsLaunchDaemonOwnership.Owned;
        return new ObservedState(plistExists, recordExists, ownership, observedSha);
    }

    private static OwnershipRecord? TryParseRecord(L3MacOsLaunchDaemonLayout layout, byte[] bytes)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(bytes);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            int count = 0;
            string? schemaVersion = null, label = null, sha = null;
            foreach (JsonProperty property in root.EnumerateObject())
            {
                count++;
                if (property.NameEquals("schemaVersion")) schemaVersion = property.Value.ValueKind == JsonValueKind.Number ? property.Value.GetRawText() : null;
                else if (property.NameEquals("label")) label = property.Value.ValueKind == JsonValueKind.String ? property.Value.GetString() : null;
                else if (property.NameEquals("plistSha256")) sha = property.Value.ValueKind == JsonValueKind.String ? property.Value.GetString() : null;
            }
            if (count != 3 || schemaVersion != OwnershipSchemaVersion || label != layout.Label || sha is null
                || sha.Length != 64 || sha.Any(static c => !(c is >= '0' and <= '9' or >= 'a' and <= 'f'))) return null;
            return new OwnershipRecord(layout.Label, sha);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static byte[] SerializeRecord(string label, string sha256)
        => Encoding.UTF8.GetBytes("{\"schemaVersion\":1,\"label\":\"" + label + "\",\"plistSha256\":\"" + sha256 + "\"}\n");

    private sealed record OwnershipRecord(string Label, string PlistSha256);
    private sealed record ObservedState(bool PlistExists, bool RecordExists, L3MacOsLaunchDaemonOwnership Ownership, string? ObservedPlistSha256);
}
