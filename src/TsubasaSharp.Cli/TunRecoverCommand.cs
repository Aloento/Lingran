using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Cli;

/// <summary>Standalone recovery of a pending TUN journal without opening a device or transport.</summary>
internal static class TunRecoverCommand
{
    public static void WriteHelp(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp tun recover [--journal PATH] [--linux-dns-backend resolvectl|resolvconf]");
        writer.WriteLine("Restores the OS routes, addresses and DNS recorded in a pending TUN journal using the");
        writer.WriteLine("exclusive journal lock and the idempotent platform restore. It never opens a TUN device");
        writer.WriteLine("or starts a transport. --journal defaults to the same path the tun command uses; the");
        writer.WriteLine("tun subprocess override TSUBASA_SHARP_ELEVATION_DATA_DIRECTORY is honored.");
        writer.WriteLine("Exit codes: 0 restored or nothing to recover, 1 failed (journal preserved), 2 usage error.");
    }

    public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken cancellationToken)
    {
        string? journalPath = null;
        LinuxDnsBackend linuxDnsBackend = LinuxDnsBackend.Resolvectl;
        string? linuxDnsBackendText = null;
        for (int i = 0; i < args.Length; i++)
        {
            string argument = args[i];
            int equals = argument.IndexOf('=');
            string name = equals < 0 ? argument : argument[..equals];
            string? inline = equals < 0 ? null : argument[(equals + 1)..];
            string TakeValue()
            {
                if (inline is not null) return inline;
                if (i + 1 >= args.Length) throw new CommandLineException($"{name} requires a value");
                return args[++i];
            }
            switch (name)
            {
                case "--journal":
                    journalPath = TakeValue();
                    if (journalPath.Length == 0) throw new CommandLineException("--journal requires a non-empty path");
                    break;
                case "--linux-dns-backend":
                    linuxDnsBackendText = TakeValue();
                    break;
                default:
                    throw new CommandLineException($"unknown option '{name}'");
            }
        }
        if (linuxDnsBackendText is not null)
        {
            if (!Enum.TryParse(linuxDnsBackendText, ignoreCase: true, out linuxDnsBackend) || !Enum.IsDefined(linuxDnsBackend) ||
                linuxDnsBackendText.All(char.IsDigit))
                throw new CommandLineException($"--linux-dns-backend: expected resolvectl or resolvconf, got '{linuxDnsBackendText}'");
        }
        TunnelRecoveryResult result;
        try
        {
            result = await TunnelJournalRecovery.RecoverAsync(journalPath, linuxDnsBackend: linuxDnsBackend, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            stderr.WriteLine("tsubasa-sharp: E_TUN_RECOVER_CANCELLED: recovery was cancelled; the journal was preserved for a later attempt.");
            return 1;
        }
        catch (TunnelHostException ex)
        {
            stderr.WriteLine($"tsubasa-sharp: E_TUN_RECOVER_FAILED: {ex.Code}: {ex.Message}");
            return 1;
        }
        if (result.Outcome == TunnelRecoveryOutcome.NothingToRecover)
            stdout.WriteLine($"tun: recovery=none journal={result.JournalPath}");
        else
            stdout.WriteLine($"tun: recovery=restored journal={result.JournalPath} interface={result.InterfaceName} platform={result.PlatformId}");
        return 0;
    }
}
