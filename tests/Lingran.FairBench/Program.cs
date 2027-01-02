using System.Runtime.InteropServices;

namespace Lingran.FairBench;

internal static class Program
{
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0)
            {
                PrintUsage(Console.Error);
                return 2;
            }
            if (args[0] is "--help" or "-h")
            {
                PrintUsage(Console.Out);
                return 0;
            }
            if (args[0] == "--version")
            {
                Console.WriteLine("Lingran.FairBench 1.0.0 " + RuntimeInformation.FrameworkDescription);
                return 0;
            }
            string[] rest = args[1..];
            if (rest.Length > 0 && (rest[0] is "--help" or "-h"))
            {
                PrintUsage(Console.Out);
                return 0;
            }
            return args[0] switch
            {
                "shaper" => Shaper.Run(rest),
                "udp-echo" => Probe.RunEcho(rest),
                "udp-bench" => UdpBenchCommand.Run(rest),
                "udp-peer" => UdpPeerCommand.Run(rest),
                "icmp-echo" => IcmpEchoCommand.Run(rest),
                "probe" => Probe.RunProbe(rest),
                "streamcore-server" => StreamCorePeer.RunServer(rest).GetAwaiter().GetResult(),
                "streamcore-client" => StreamCorePeer.RunClient(rest).GetAwaiter().GetResult(),
                "fasttcp-weaknet" => FastTcpWeakNetAdapter.Run(rest),
                "run" => IsUdpRelayRun(rest) ? UdpRelayCommand.Run(rest) : RunCommand.Run(rest),
                _ => Unknown(args[0]),
            };
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine("fairbench: " + ex.Message);
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("fairbench fatal: " + ex);
            return 1;
        }
    }

    private static bool IsUdpRelayRun(string[] rest)
    {
        for (int i = 0; i + 1 < rest.Length; i++)
            if (rest[i] == "--arm" && string.Equals(rest[i + 1], "udp-relay", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine("fairbench: unknown command '" + command + "'");
        PrintUsage(Console.Error);
        return 2;
    }

    public static void PrintUsage(TextWriter writer)
    {
        writer.WriteLine("Usage: Lingran.FairBench <command> [options]");
        writer.WriteLine();
        writer.WriteLine("  shaper            Deterministic UDP WAN emulator: half-RTT delay each way, forward random loss,");
        writer.WriteLine("                    byte-paced bidirectional bandwidth cap, bounded in-system buffer.");
        writer.WriteLine("  udp-echo          Loopback UDP echo endpoint used only to validate the shaper.");
        writer.WriteLine("  probe             Sequential RTT/loss ping probe and optional flood goodput probe.");
        writer.WriteLine("  udp-bench         fair-3traffic UDP echo or continuous stream/bidirectional datagram benchmark with exact payload/SHA metrics.");
        writer.WriteLine("  udp-peer          Standalone UDP echo/sink target for local socket and runner traffic tests (not a proxy).");
        writer.WriteLine("  icmp-echo         fair-3traffic ICMP echo (IPv4/IPv6) via System.Net.NetworkInformation.Ping with loss/RTT/payload verification.");
        writer.WriteLine("  streamcore-server Raw StreamCore engine receiver process (no TLS 1.3/TS1Q layer).");
        writer.WriteLine("  streamcore-client Raw StreamCore engine generator/sender process.");
        writer.WriteLine("  fasttcp-weaknet   Run/normalize the FastTCP synthetic-shim weaknet arm into explicit FairBench-shaped fields");
        writer.WriteLine("                    (not SOCKS5 proxy/WAN/raw-packet/gate evidence; see FASTTCP_WEAKNET_ADAPTER.md).");
        writer.WriteLine("  run               Orchestrate a fair shaped run (arm=streamcore|proxy|direct|udp-relay).");
        writer.WriteLine("                    udp-relay drives a relay-only UDP client/server packet path with deterministic echoed datagrams.");
        writer.WriteLine();
        writer.WriteLine("Run each subcommand with --help-equivalent options in tests/Lingran.FairBench/README.md.");
    }
}
