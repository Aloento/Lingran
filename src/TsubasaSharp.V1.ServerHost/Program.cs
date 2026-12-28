namespace TsubasaSharp.V1.ServerHost;

/// <summary>Executable entry point for serve/check-config composition around CoverServer.</summary>
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        using var cancellation = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            try { cancellation.Cancel(); }
            catch (ObjectDisposedException) { }
        };
        Console.CancelKeyPress += handler;
        try
        {
            return await ServerHostCommandLine.RunAsync(args, Console.Out, Console.Error, cancellation.Token).ConfigureAwait(false);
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
            Console.CancelKeyPress -= handler;
        }
    }
}

