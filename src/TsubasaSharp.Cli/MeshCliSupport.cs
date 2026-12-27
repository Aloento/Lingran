using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Mesh;

namespace TsubasaSharp.Cli;

/// <summary>Sequential reader for `--option value`, `--option=value` and flags.</summary>
internal sealed class MeshCliOptionReader
{
    private readonly string[] _args;
    private int _index;

    public MeshCliOptionReader(string[] args) => _args = args;

    public bool Next(out string option, out string? inline)
    {
        option = string.Empty;
        inline = null;
        if (_index >= _args.Length) return false;
        string raw = _args[_index++];
        int equals = raw.IndexOf('=');
        if (equals >= 0)
        {
            option = raw[..equals];
            inline = raw[(equals + 1)..];
        }
        else
        {
            option = raw;
        }
        return true;
    }

    public string TakeValue(string option, string? inline)
    {
        if (inline is not null) return inline;
        if (_index >= _args.Length) throw new CommandLineException($"option {option} requires a value");
        return _args[_index++];
    }

    public static void RequireFlag(string option, string? inline)
    {
        if (inline is not null) throw new CommandLineException($"option {option} takes no value");
    }

    public static string Once(string option, string? existing, string? inline, string value)
    {
        if (existing is not null) throw new CommandLineException($"option {option} may be specified only once");
        return value;
    }
}

/// <summary>Shared formatting, parsing and error helpers for the offline mesh CLI commands.</summary>
internal static class MeshCli
{
    public const string ErrorSchema = "tsubasa-sharp.mesh.error";
    public const int SchemaVersion = 1;
    public const int MaxLineFileBytes = 65_536;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static CliOperationException Error(string code, string message) => new(code, message);

    public static bool HasJson(string[] args)
    {
        foreach (string arg in args)
            if (arg == "--json") return true;
        return false;
    }

    public static int WriteFailure(TextWriter stdout, TextWriter stderr, bool json, CliOperationException ex)
    {
        if (json)
        {
            stdout.WriteLine(CliJson.Write(writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", ErrorSchema);
                writer.WriteNumber("v", SchemaVersion);
                writer.WriteBoolean("ok", false);
                writer.WriteString("code", ex.Code);
                writer.WriteString("message", ex.Message);
                writer.WriteEndObject();
            }));
        }
        else
        {
            stderr.WriteLine($"tsubasa-sharp: {ex.Code}: {ex.Message}");
        }
        return 1;
    }

    public static void WriteJson(TextWriter stdout, Action<Utf8JsonWriter> body) =>
        stdout.WriteLine(CliJson.Write(body));

    public static string FormatRights(MeshRights rights)
    {
        if (rights == MeshRights.None) return "none";
        var builder = new StringBuilder();
        AppendFlag(builder, rights, MeshRights.Relay, "relay");
        AppendFlag(builder, rights, MeshRights.Exit, "exit");
        AppendFlag(builder, rights, MeshRights.Open, "open");
        AppendFlag(builder, rights, MeshRights.Leave, "leave");
        AppendFlag(builder, rights, MeshRights.Manage, "manage");
        AppendFlag(builder, rights, MeshRights.Admit, "admit");
        AppendFlag(builder, rights, MeshRights.Invitation, "invitation");
        AppendFlag(builder, rights, MeshRights.Gone, "gone");
        int known = (int)(MeshRights.Relay | MeshRights.Exit | MeshRights.Open | MeshRights.Leave | MeshRights.Manage |
            MeshRights.Admit | MeshRights.Invitation | MeshRights.Gone);
        int unknown = (int)rights & ~known;
        if (unknown != 0) builder.Append(builder.Length == 0 ? "" : "+").Append("0x").Append(unknown.ToString("x4", CultureInfo.InvariantCulture));
        return builder.Length == 0 ? "none" : builder.ToString();
    }

    private static void AppendFlag(StringBuilder builder, MeshRights rights, MeshRights flag, string name)
    {
        if (!rights.Has(flag)) return;
        if (builder.Length > 0) builder.Append('+');
        builder.Append(name);
    }

    /// <summary>Parses `own`, `server`, `all`, `none`, or comma/plus-separated ordinary right names.</summary>
    public static MeshRights ParseRights(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) throw new CommandLineException("rights must name at least one of own, server, all, none, relay, exit, open, leave, manage, admit");
        MeshRights result = MeshRights.None;
        bool any = false;
        string[] parts = text.Split(new[] { ',', '+' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0) throw new CommandLineException("rights must name at least one of own, server, all, none, relay, exit, open, leave, manage, admit");
        foreach (string raw in parts)
        {
            any = true;
            switch (raw.ToLowerInvariant())
            {
                case "own": result |= MeshRights.Own; break;
                case "server": result |= MeshRights.Server; break;
                case "all": result |= MeshRights.All; break;
                case "none": break;
                case "relay": result |= MeshRights.Relay; break;
                case "exit": result |= MeshRights.Exit; break;
                case "open": result |= MeshRights.Open; break;
                case "leave": result |= MeshRights.Leave; break;
                case "manage": result |= MeshRights.Manage; break;
                case "admit": result |= MeshRights.Admit; break;
                default: throw new CommandLineException("unknown right name; use own, server, all, none, relay, exit, open, leave, manage, admit");
            }
        }
        if (!any) throw new CommandLineException("rights must name at least one ordinary right");
        return result & MeshRightsExtensions.OrdinaryMask;
    }

    public static NodeId ParseNodeId(string text, string what)
    {
        if (text.Length != 16) throw new CommandLineException($"{what} must be exactly 16 hex characters");
        byte[] bytes;
        try { bytes = Convert.FromHexString(text); }
        catch (FormatException) { throw new CommandLineException($"{what} must be exactly 16 hex characters"); }
        return NodeId.FromBytes(bytes);
    }

    public static MeshAddress ParseAddress(string text, string what)
    {
        if (!IPAddress.TryParse(text, out IPAddress? address) || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new CommandLineException($"{what} must be an IPv4 or IPv6 address literal");
        return MeshAddress.FromIPAddress(address);
    }

    public static string FormatAddressPort(MeshAddress address, ushort port) =>
        address.Length == 16 ? $"[{address}]:{port.ToString(CultureInfo.InvariantCulture)}" : $"{address}:{port.ToString(CultureInfo.InvariantCulture)}";

    public static string FormatEndpoint(MeshRecordEndpoint endpoint)
    {
        string address = endpoint.Address.Length == 16 ? $"[{endpoint.Address}]" : endpoint.Address.ToString();
        return $"{address}:{endpoint.Port.ToString(CultureInfo.InvariantCulture)}" + (endpoint.Seen != 0 ? $"/{endpoint.Seen.ToString(CultureInfo.InvariantCulture)}" : string.Empty);
    }

    public static string FormatTarget(MeshShareTarget target) => target.Kind switch
    {
        MeshShareTargetKind.Port => (target.Transport == MeshShareTransport.Udp ? "udp:" : "tcp:") + target.Port.ToString(CultureInfo.InvariantCulture),
        MeshShareTargetKind.AddressPort => (target.Transport == MeshShareTransport.Udp ? "udp:" : "tcp:") + FormatAddressPort(target.Address, target.Port),
        MeshShareTargetKind.Exit => "*",
        _ => "invalid",
    };

    public static string TransportName(MeshShareTransport transport) => transport switch
    {
        MeshShareTransport.Tcp => "tcp",
        MeshShareTransport.Udp => "udp",
        MeshShareTransport.None => "none",
        _ => "unknown",
    };

    public static string TargetKindName(MeshShareTargetKind kind) => kind switch
    {
        MeshShareTargetKind.Port => "port",
        MeshShareTargetKind.AddressPort => "address-port",
        MeshShareTargetKind.Exit => "exit",
        _ => "unknown",
    };

    public static uint ParseUInt32(string text, string what)
    {
        if (!uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out uint value))
            throw new CommandLineException($"{what} must be a decimal integer in 0..4294967295");
        return value;
    }

    public static ushort ParseUInt16(string text, string what)
    {
        if (!ushort.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out ushort value))
            throw new CommandLineException($"{what} must be a decimal integer in 0..65535");
        return value;
    }

    public static byte ParseByte(string text, string what)
    {
        if (!byte.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out byte value))
            throw new CommandLineException($"{what} must be a decimal integer in 0..255");
        return value;
    }

    public static uint NowSeconds()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (now < 0 || now > uint.MaxValue) throw new InvalidOperationException("system clock is outside the supported seconds range");
        return (uint)now;
    }

    public static void ValidateLabel(string? name, string option)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 63)
            throw new CommandLineException($"{option} must be a lower-case DNS label of 1..63 characters (a-z, 0-9, '-')");
        if (name[0] == '-' || name[^1] == '-')
            throw new CommandLineException($"{option} must not begin or end with '-'");
        foreach (char c in name)
        {
            if (c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-') continue;
            throw new CommandLineException($"{option} must be a lower-case DNS label of 1..63 characters (a-z, 0-9, '-')");
        }
    }

    /// <summary>Reads a bounded text line file, trimming surrounding whitespace. Never echoes its content in errors.</summary>
    public static string ReadTokenFile(string path, string what)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw Error("E_MESH_IO", $"{what} file was not found");
        if (info.Length > MaxLineFileBytes) throw Error("E_MESH_FORMAT", $"{what} file exceeds the size limit");
        string text;
        try { text = File.ReadAllText(path, StrictUtf8).Trim(); }
        catch (DecoderFallbackException) { throw Error("E_MESH_FORMAT", $"{what} file is not valid UTF-8"); }
        if (text.Length == 0) throw Error("E_MESH_FORMAT", $"{what} file is empty");
        return text;
    }

    /// <summary>Writes a bearer line/token to an owner-only file (atomic where supported by MeshFileStore).</summary>
    public static void WriteSecretFile(string path, string line)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(line + "\n");
        try
        {
            MeshFileStore.WriteOwnerOnlyFile(path, bytes);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static byte[] HexToBytes(string hex, string what)
    {
        if ((hex.Length & 1) != 0) throw new CommandLineException($"{what} must be an even number of hex characters");
        try { return Convert.FromHexString(hex); }
        catch (FormatException) { throw new CommandLineException($"{what} must be hexadecimal"); }
    }

    public static string LowerHex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    public static string Fingerprint(ReadOnlySpan<byte> bytes) => bytes.Length < 4 ? LowerHex(bytes) : LowerHex(bytes[..4]) + "..";

    /// <summary>Loads the owner public key from owner.token when present, else owner.pub. No owner secret is retained.</summary>
    public static byte[] LoadOwnerPublicKey(string directory)
    {
        if (File.Exists(Path.Combine(directory, MeshFileStore.OwnerTokenFileName)))
        {
            using MeshOwnerKeyPair owner = MeshFileStore.LoadOwner(directory);
            return owner.PublicKey;
        }
        return MeshFileStore.LoadOwnerPublicKey(directory);
    }

    public static MeshNodeIdentity LoadNode(string directory)
    {
        try
        {
            return MeshFileStore.LoadNode(directory);
        }
        catch (FileNotFoundException) { throw Error("E_MESH_STATE", "mesh state directory is not initialized (missing node.seed)"); }
    }

    public static MeshMap LoadMap(string directory)
    {
        try { return MeshFileStore.LoadMap(directory); }
        catch (FileNotFoundException) { throw Error("E_MESH_STATE", "mesh state directory is missing map.bin"); }
    }
}
