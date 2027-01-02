using Lingran.Cli;

CliBenchmarkMetrics.StartIfRequested();
using var cancellation = new CancellationTokenSource();
ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    try
    {
        cancellation.Cancel();
    }
    catch (ObjectDisposedException)
    {
        // The process is already shutting down.
    }
};

Console.CancelKeyPress += cancelHandler;
try
{
    return await CliCommandLine.RunAsync(
        args, Console.Out, Console.Error, cancellation.Token, privilegeGate: CliPrivilegeGate.Live);
}
catch (OperationCanceledException)
{
    return 130;
}
catch (Exception exception)
{
    Console.Error.WriteLine($"error: cli.internal [$]: The command failed ({exception.GetType().Name}).");
    return 1;
}
finally
{
    Console.CancelKeyPress -= cancelHandler;
}
