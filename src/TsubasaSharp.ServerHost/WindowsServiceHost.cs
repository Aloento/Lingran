using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace TsubasaSharp.ServerHost;

/// <summary>Parses the Program.Main launcher options for running ServerHost as a Windows service.</summary>
internal static class WindowsServiceOptions
{
    internal const string ServiceOption = "--windows-service";
    internal const string LogOption = "--windows-service-log";

    internal static bool TryParse(
        string[] args, out string[] hostArgs, out string? serviceName, out string? logPath, out string? error)
    {
        ArgumentNullException.ThrowIfNull(args);
        var remaining = new List<string>(args.Length);
        serviceName = null;
        logPath = null;
        error = null;
        for (int index = 0; index < args.Length; index++)
        {
            string argument = args[index];
            if (argument == ServiceOption)
            {
                if (serviceName is not null)
                {
                    error = "--windows-service may be specified only once.";
                    hostArgs = [];
                    return false;
                }
                if (index + 1 >= args.Length)
                {
                    error = "--windows-service requires a service name.";
                    hostArgs = [];
                    return false;
                }
                serviceName = args[++index];
                if (!IsValidServiceName(serviceName))
                {
                    error = "--windows-service name must be 1-256 characters of letters, digits, '.', '_' or '-' and start with a letter or digit.";
                    hostArgs = [];
                    return false;
                }
            }
            else if (argument == LogOption)
            {
                if (logPath is not null)
                {
                    error = "--windows-service-log may be specified only once.";
                    hostArgs = [];
                    return false;
                }
                if (index + 1 >= args.Length)
                {
                    error = "--windows-service-log requires a file path.";
                    hostArgs = [];
                    return false;
                }
                logPath = args[++index];
                if (string.IsNullOrWhiteSpace(logPath) || !Path.IsPathFullyQualified(logPath))
                {
                    error = "--windows-service-log requires an absolute file path.";
                    hostArgs = [];
                    return false;
                }
            }
            else
            {
                remaining.Add(argument);
            }
        }
        hostArgs = remaining.ToArray();
        if (serviceName is null)
        {
            if (logPath is not null)
            {
                error = "--windows-service-log requires --windows-service.";
                hostArgs = [];
                return false;
            }
            return true;
        }
        if (hostArgs.Length == 0 || hostArgs[0] != "serve")
        {
            error = "--windows-service requires the serve command.";
            hostArgs = [];
            return false;
        }
        return true;
    }

    internal static bool IsValidServiceName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 256 || !char.IsAsciiLetterOrDigit(name[0]))
            return false;
        foreach (char character in name)
        {
            if (!char.IsAsciiLetterOrDigit(character) && character is not ('.' or '_' or '-'))
                return false;
        }
        return true;
    }
}

internal enum WindowsServiceState
{
    Stopped = 1,
    StartPending = 2,
    StopPending = 3,
    Running = 4,
}

internal interface IWindowsServiceStatusSink
{
    bool SetState(WindowsServiceState state, int exitCode, int waitHintMilliseconds);
}

/// <summary>SCM-agnostic service lifecycle state machine (unit tested without administrator rights).</summary>
internal static class WindowsServiceLifecycle
{
    internal static int Run(
        IWindowsServiceStatusSink sink, Func<CancellationToken, Task<int>> serve, Action<Action> registerStop)
    {
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(serve);
        ArgumentNullException.ThrowIfNull(registerStop);
        using var cancellation = new CancellationTokenSource();
        registerStop(() =>
        {
            sink.SetState(WindowsServiceState.StopPending, 0, 10_000);
            try { cancellation.Cancel(); }
            catch (ObjectDisposedException) { }
        });
        sink.SetState(WindowsServiceState.StartPending, 0, 3_000);
        sink.SetState(WindowsServiceState.Running, 0, 0);
        int exitCode;
        try
        {
            exitCode = serve(cancellation.Token).GetAwaiter().GetResult();
            if (exitCode is < 0 or > 255) exitCode = 1;
        }
        catch (OperationCanceledException)
        {
            exitCode = 0;
        }
        catch (Exception)
        {
            exitCode = 1;
        }
        sink.SetState(WindowsServiceState.StopPending, 0, 10_000);
        sink.SetState(WindowsServiceState.Stopped, exitCode, 0);
        return exitCode;
    }
}

/// <summary>Runs the ServerHost command line under the Windows Service Control Manager (SCM).</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsServiceHost
{
    private const int ServiceWin32OwnProcess = 0x00000010;
    private const int ServiceAcceptStop = 0x00000001;
    private const int ServiceAcceptShutdown = 0x00000004;
    private const int ErrorServiceSpecificError = 1066;
    private const int ControlStop = 0x00000001;
    private const int ControlInterrogate = 0x00000000;
    private const int ControlShutdown = 0x00000004;
    private const int ControlPreShutdown = 0x0000000F;

    private delegate void ServiceMainDelegate();

    private delegate int ServiceControlHandlerEx(int control, int eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceTableEntryW
    {
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? ServiceName;
        public IntPtr ServiceProc;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public int ServiceType;
        public int CurrentState;
        public int ControlsAccepted;
        public int Win32ExitCode;
        public int ServiceSpecificExitCode;
        public int CheckPoint;
        public int WaitHint;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcherW([In] ServiceTableEntryW[] serviceTable);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(
        string serviceName, ServiceControlHandlerEx handler, IntPtr context);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);

    private static string? s_serviceName;
    private static ServiceMainDelegate? s_serviceMain;
    private static ServiceControlHandlerEx? s_handler;
    private static IntPtr s_statusHandle;
    private static Action? s_requestStop;
    private static int s_state = (int)WindowsServiceState.Stopped;
    private static int s_exitCode;
    private static int s_waitHint;
    private static int s_registrationError;

    internal static async Task<int> RunAsync(
        string serviceName, string? logPath, string[] hostArgs, TextWriter? diagnostic = null)
    {
        TextWriter output = TextWriter.Null;
        TextWriter error = TextWriter.Null;
        StreamWriter? log = null;
        if (logPath is not null)
        {
            try
            {
                string fullPath = Path.GetFullPath(logPath);
                string? directory = Path.GetDirectoryName(fullPath);
                if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                var stream = new FileStream(fullPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                log = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)) { AutoFlush = true };
                output = log;
                error = log;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                (diagnostic ?? Console.Error).WriteLine(
                    "error: windows_service_log_unavailable [$]: Could not open the service log file (" + exception.GetType().Name + ").");
                return 1;
            }
        }
        try
        {
            Task<int> Serve(CancellationToken cancellationToken) =>
                ServerHostCommandLine.RunAsync(hostArgs, output, error, cancellationToken);
            return Run(serviceName, Serve, diagnostic ?? Console.Error);
        }
        finally
        {
            log?.Dispose();
        }
    }

    internal static int Run(string serviceName, Func<CancellationToken, Task<int>> serve, TextWriter error)
    {
        ArgumentException.ThrowIfNullOrEmpty(serviceName);
        ArgumentNullException.ThrowIfNull(serve);
        ArgumentNullException.ThrowIfNull(error);
        s_serviceName = serviceName;
        s_registrationError = 0;
        s_statusHandle = IntPtr.Zero;
        s_requestStop = null;
        s_state = (int)WindowsServiceState.Stopped;
        s_exitCode = 1;
        s_waitHint = 0;
        s_handler = HandleControl;
        ServiceMainDelegate serviceMain = () => ServiceMain(serve);
        s_serviceMain = serviceMain;
        var table = new ServiceTableEntryW[]
        {
            new() { ServiceName = serviceName, ServiceProc = Marshal.GetFunctionPointerForDelegate(serviceMain) },
            new() { ServiceName = null, ServiceProc = IntPtr.Zero },
        };
        bool dispatched = StartServiceCtrlDispatcherW(table);
        if (!dispatched)
        {
            int win32Error = Marshal.GetLastWin32Error();
            if (s_registrationError != 0) win32Error = s_registrationError;
            error.WriteLine(
                "error: windows_service_unavailable [$]: Could not run under the Windows Service Control Manager (Win32 error " +
                win32Error.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                "). Start this mode only through the installed Windows service.");
            return 1;
        }
        return s_exitCode;
    }

    private static void ServiceMain(Func<CancellationToken, Task<int>> serve)
    {
        s_statusHandle = RegisterServiceCtrlHandlerExW(s_serviceName!, s_handler!, IntPtr.Zero);
        if (s_statusHandle == IntPtr.Zero)
        {
            s_registrationError = Marshal.GetLastWin32Error();
            s_exitCode = 1;
            return;
        }
        s_exitCode = WindowsServiceLifecycle.Run(new NativeStatusSink(), serve, action => s_requestStop = action);
    }

    private static int HandleControl(int control, int eventType, IntPtr eventData, IntPtr context)
    {
        switch (control)
        {
            case ControlStop:
            case ControlShutdown:
            case ControlPreShutdown:
                try { s_requestStop?.Invoke(); }
                catch (Exception) { }
                return 0;
            case ControlInterrogate:
                new NativeStatusSink().SetState((WindowsServiceState)s_state, s_exitCode, s_waitHint);
                return 0;
            default:
                return 0;
        }
    }

    private sealed class NativeStatusSink : IWindowsServiceStatusSink
    {
        public bool SetState(WindowsServiceState state, int exitCode, int waitHintMilliseconds)
        {
            if (s_statusHandle == IntPtr.Zero) return false;
            s_state = (int)state;
            s_exitCode = exitCode;
            s_waitHint = waitHintMilliseconds;
            bool stopped = state == WindowsServiceState.Stopped;
            var status = new ServiceStatus
            {
                ServiceType = ServiceWin32OwnProcess,
                CurrentState = (int)state,
                ControlsAccepted = state == WindowsServiceState.Running
                    ? ServiceAcceptStop | ServiceAcceptShutdown
                    : 0,
                Win32ExitCode = stopped && exitCode != 0 ? ErrorServiceSpecificError : 0,
                ServiceSpecificExitCode = stopped && exitCode != 0 ? exitCode : 0,
                CheckPoint = state is WindowsServiceState.StartPending or WindowsServiceState.StopPending ? 1 : 0,
                WaitHint = state is WindowsServiceState.StartPending or WindowsServiceState.StopPending ? waitHintMilliseconds : 0,
            };
            bool ok = SetServiceStatus(s_statusHandle, ref status);
            if (!ok && stopped) s_registrationError = Marshal.GetLastWin32Error();
            return ok;
        }
    }
}
