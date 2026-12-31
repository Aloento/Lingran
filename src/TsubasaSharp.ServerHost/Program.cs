using System.Runtime.InteropServices;

namespace TsubasaSharp.ServerHost;

/// <summary>Executable entry point for serve/check-config composition around CoverServer.</summary>
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (!WindowsServiceOptions.TryParse(args, out var hostArgs, out var serviceName, out var logPath, out var optionError))
        {
            Console.Error.WriteLine("error: " + optionError);
            return 2;
        }
        if (serviceName is not null)
        {
            if (!OperatingSystem.IsWindows())
            {
                Console.Error.WriteLine("error: --windows-service is supported only on Windows.");
                return 2;
            }
            return await WindowsServiceHost.RunAsync(serviceName, logPath, hostArgs).ConfigureAwait(false);
        }
        using var cancellation = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            try { cancellation.Cancel(); }
            catch (ObjectDisposedException) { }
        };
        Console.CancelKeyPress += handler;
        PosixSignalRegistration? sigterm = null;
        if (!OperatingSystem.IsWindows())
        {
            // LaunchDaemon/systemd stop sends SIGTERM. Convert it into the same cooperative cancellation path as Ctrl+C so
            // hosted listeners and the L3 gateway roll back before the process exits instead of being terminated abruptly.
            sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, context =>
            {
                context.Cancel = true;
                try { cancellation.Cancel(); }
                catch (ObjectDisposedException) { }
            });
        }
        try
        {
            return await ServerHostCommandLine.RunAsync(hostArgs, Console.Out, Console.Error, cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return 130;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("error: " + HostErrorCodes.InternalError + " [$]: The host failed (" + exception.GetType().Name + ").");
            return 1;
        }
        finally
        {
            sigterm?.Dispose();
            Console.CancelKeyPress -= handler;
        }
    }
}
