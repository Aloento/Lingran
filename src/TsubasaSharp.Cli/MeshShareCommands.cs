using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using TsubasaSharp.Mesh;

namespace TsubasaSharp.Cli;

/// <summary>Offline `mesh share` grant/list/revoke commands backed by owner-only shares.bin.</summary>
internal static class MeshShareCommands
{
    public static int Run(string[] args, TextWriter stdout)
    {
        if (args.Length == 0) throw new CommandLineException("mesh share requires the 'grant', 'list' or 'revoke' subcommand");
        string subcommand = args[0];
        string[] rest = args[1..];
        return subcommand switch
        {
            "grant" => Grant(rest, stdout),
            "list" => List(rest, stdout),
            "revoke" => Revoke(rest, stdout),
            _ => throw new CommandLineException("unknown mesh share subcommand; supported: grant, list, revoke"),
        };
    }

    private static string RequiredPositional(MeshCliOptionReader reader, string what)
    {
        if (reader.Next(out string option, out _))
        {
            if (option.StartsWith('-', StringComparison.Ordinal)) throw new CommandLineException($"{what} is required");
            return option;
        }
        throw new CommandLineException($"{what} is required");
    }

    private static void WriteTargetFields(Utf8JsonWriter writer, MeshShareTarget target)
    {
        writer.WriteString("target", MeshCli.FormatTarget(target));
        writer.WriteString("targetKind", MeshCli.TargetKindName(target.Kind));
        writer.WriteString("transport", MeshCli.TransportName(target.Transport));
        writer.WriteString("address", target.Address.IsEmpty ? string.Empty : target.Address.ToString());
        writer.WriteNumber("port", target.Port);
    }

    /// <summary>Parses `*`, `PORT`, `tcp:PORT`, `udp:PORT`, `ADDR:PORT` or `udp:ADDR:PORT`, with an optional local name/ID prefix.</summary>
    private static MeshShareTarget ParseShareTarget(string spec, NodeId localNodeId, string localName)
    {
        string s = spec;
        int firstColon = s.IndexOf(':');
        if (firstColon > 0)
        {
            string prefix = s[..firstColon];
            if (prefix != "udp" && prefix != "tcp" && !prefix.StartsWith('[', StringComparison.Ordinal) && !prefix.Contains('.'))
            {
                bool isLocal = string.Equals(prefix, localName, StringComparison.Ordinal) ||
                    string.Equals(prefix, localNodeId.ToString(), StringComparison.OrdinalIgnoreCase);
                if (!isLocal)
                    throw MeshCli.Error("E_MESH_TARGET", "share v1 grants only the local node's own port, address or exit; targeting another member needs dataplane integration");
                s = s[(firstColon + 1)..];
            }
        }
        MeshShareTransport transport = MeshShareTransport.Tcp;
        if (s.StartsWith("udp:", StringComparison.OrdinalIgnoreCase))
        {
            transport = MeshShareTransport.Udp;
            s = s[4..];
        }
        else if (s.StartsWith("tcp:", StringComparison.OrdinalIgnoreCase))
        {
            s = s[4..];
        }
        if (s == "*")
        {
            if (transport != MeshShareTransport.Tcp) throw new CommandLineException("exit share target is '*' without a transport prefix");
            return MeshShareTarget.ForExit();
        }
        if (s.Length > 0 && !s.Contains(':')) s = ":" + s;
        if (!MeshCommand.TryParseAddressPort(s, allowEmptyAddress: true, out System.Net.IPAddress? ip, out ushort port))
            throw new CommandLineException("share target must be *, tcp:PORT, udp:PORT, ADDR:PORT or udp:ADDR:PORT, optionally prefixed by the local node name or node ID");
        if (port == 0) throw new CommandLineException("share target port must be in 1..65535");
        if (ip is null) return MeshShareTarget.ForPort(port, transport);
        return MeshShareTarget.ForAddress(MeshAddress.FromIPAddress(ip), port, transport);
    }

    private static int Grant(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh share grant DIR TARGET");
        string targetSpec = RequiredPositional(reader, "mesh share grant DIR TARGET");
        var relaySpecs = new List<string>();
        uint? lifetimeOption = null;
        uint? serialOption = null;
        string? lineOut = null;
        uint? nowOption = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--relay": relaySpecs.Add(reader.TakeValue(option, inline)); break;
                case "--relays": relaySpecs.AddRange(reader.TakeValue(option, inline).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)); break;
                case "--lifetime": lifetimeOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--lifetime"); break;
                case "--serial": serialOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--serial"); break;
                case "--line-out": lineOut = MeshCliOptionReader.Once(option, lineOut, inline, reader.TakeValue(option, inline)); break;
                case "--now": nowOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--now"); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        uint lifetime = lifetimeOption ?? MeshFormat.ShareGrantLifetimeSeconds;
        if (lifetime == 0 || lifetime > MeshFormat.ShareGrantLifetimeSeconds)
            throw new CommandLineException("--lifetime must be in 1..86400 seconds");
        uint now = nowOption ?? MeshCli.NowSeconds();
        uint serial = serialOption ?? now;
        if ((long)serial + lifetime > uint.MaxValue)
            throw MeshCli.Error("E_MESH_EXPIRY", "share serial and lifetime do not fit uint32 seconds");
        uint expiresAt = serial + lifetime;
        var relays = new List<NodeId>();
        foreach (string raw in relaySpecs)
        {
            NodeId relay = MeshCli.ParseNodeId(raw, "relay node");
            if (relay.IsZero) throw new CommandLineException("a relay node ID cannot be zero");
            if (!relays.Contains(relay)) relays.Add(relay);
        }
        if (relays.Count > 2) throw new CommandLineException("a share grant names at most two relays");

        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        using MeshNodeIdentity node = MeshCli.LoadNode(fullDirectory);
        MeshMap map = MeshCli.LoadMap(fullDirectory);
        MeshReducerResult reduced = MeshReducer.Reduce(ownerPublicKey, map.Certificates, map.Records, now);
        if (!reduced.TryGetMember(node.NodeId, out MeshMember? member) || member is null || member.IsInvitationDerived)
            throw MeshCli.Error("E_MESH_NOT_MEMBER", "local node must be a regular active member before it can grant a share");
        MeshShareTarget target = ParseShareTarget(targetSpec, node.NodeId, member.Name);

        byte[] secret = RandomNumberGenerator.GetBytes(MeshFormat.SecretSize);
        try
        {
            NodeId guestNodeId;
            using (MeshNodeIdentity guest = MeshShareKeys.DeriveGuestIdentity(secret)) guestNodeId = guest.NodeId;
            var unsigned = new MeshShareGrant
            {
                OwnerPublicKey = ownerPublicKey,
                GrantorEd25519PublicKey = node.Ed25519PublicKey,
                GuestNodeId = guestNodeId,
                Serial = serial,
                ExpiresAt = expiresAt,
                Target = target,
                Relays = relays,
                Extensions = [],
            };
            MeshShareGrant grant = MeshShareGrantCodec.Sign(unsigned, node, ownerPublicKey);
            MeshShareLine shareLine = MeshShareLine.Create(grant, secret);
            string line = shareLine.EncodeLine();
            string grantId = grant.Id();
            MeshShareFileContent existing = MeshShareFile.Load(fullDirectory);
            var grants = new List<MeshShareGrant>(existing.Grants) { grant };
            MeshShareFile.Save(fullDirectory, grants, existing.Revocations);
            if (lineOut is not null) MeshCli.WriteSecretFile(lineOut, line);
            string? fullLineOut = lineOut is null ? null : Path.GetFullPath(lineOut);
            if (json)
            {
                MeshCli.WriteJson(stdout, writer =>
                {
                    writer.WriteStartObject();
                    writer.WriteString("schema", "tsubasa-sharp.mesh.share.grant");
                    writer.WriteNumber("v", MeshCli.SchemaVersion);
                    writer.WriteBoolean("ok", true);
                    writer.WriteBoolean("containsSecret", false);
                    writer.WriteBoolean("shareLineEmitted", false);
                    if (fullLineOut is null) writer.WriteNull("shareLineFile"); else writer.WriteString("shareLineFile", fullLineOut);
                    writer.WriteString("grantId", grantId);
                    writer.WriteString("grantorNodeId", node.NodeId.ToString());
                    writer.WriteString("guestNodeId", guestNodeId.ToString());
                    writer.WriteNumber("serial", serial);
                    writer.WriteNumber("expiresAt", expiresAt);
                    writer.WriteNumber("lifetime", lifetime);
                    WriteTargetFields(writer, target);
                    writer.WriteStartArray("relays");
                    foreach (NodeId relay in relays) writer.WriteStringValue(relay.ToString());
                    writer.WriteEndArray();
                    writer.WriteEndObject();
                });
                return 0;
            }
            stdout.WriteLine($"share grant created: {grantId} target={MeshCli.FormatTarget(target)} guest={guestNodeId}");
            stdout.WriteLine($"valid from serial {serial.ToString(CultureInfo.InvariantCulture)} until {expiresAt.ToString(CultureInfo.InvariantCulture)} (Unix seconds), one use; relays={(relays.Count == 0 ? "none" : string.Join(",", relays))}");
            if (fullLineOut is not null)
            {
                stdout.WriteLine($"share line written to owner-only file: {fullLineOut}");
            }
            else
            {
                stdout.WriteLine("share line (SECRET; one machine, one use before expiry; give it only to the guest):");
                stdout.WriteLine(line);
            }
            return 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static int List(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh share list DIR");
        uint? nowOption = null;
        bool activeOnly = false;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--now":
                    if (nowOption is not null) throw new CommandLineException("option --now may be specified only once");
                    nowOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--now");
                    break;
                case "--active": MeshCliOptionReader.RequireFlag(option, inline); activeOnly = true; break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        uint now = nowOption ?? MeshCli.NowSeconds();
        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        MeshShareFileContent content = MeshShareFile.Load(fullDirectory);
        var ledger = new MeshShareLedger(ownerPublicKey);
        foreach (MeshShareGrant grant in content.Grants) ledger.TryAddGrant(grant);
        foreach (MeshShareRevocation revocation in content.Revocations) ledger.ApplyRevocation(revocation);
        var rows = new List<(MeshShareGrant Grant, string State)>();
        foreach (MeshShareGrant grant in content.Grants)
        {
            MeshShareGrantState state = ledger.GetState(grant.Id(), now);
            if (activeOnly && state != MeshShareGrantState.Active) continue;
            rows.Add((grant, state.ToString().ToLowerInvariant()));
        }
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.share.list");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteBoolean("containsSecret", false);
                writer.WriteNumber("now", now);
                writer.WriteBoolean("activeOnly", activeOnly);
                writer.WriteNumber("total", content.Grants.Count);
                writer.WriteNumber("count", rows.Count);
                writer.WriteStartArray("grants");
                foreach ((MeshShareGrant grant, string state) in rows)
                {
                    writer.WriteStartObject();
                    writer.WriteString("grantId", grant.Id());
                    writer.WriteString("grantorNodeId", grant.GrantorNodeId.ToString());
                    writer.WriteString("guestNodeId", grant.GuestNodeId.ToString());
                    writer.WriteNumber("serial", grant.Serial);
                    writer.WriteNumber("expiresAt", grant.ExpiresAt);
                    WriteTargetFields(writer, grant.Target);
                    writer.WriteStartArray("relays");
                    foreach (NodeId relay in grant.Relays) writer.WriteStringValue(relay.ToString());
                    writer.WriteEndArray();
                    writer.WriteString("state", state);
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"share grants: {rows.Count} shown of {content.Grants.Count} (at Unix time {now.ToString(CultureInfo.InvariantCulture)})");
        foreach ((MeshShareGrant grant, string state) in rows)
        {
            stdout.WriteLine($"{grant.Id()}  state={state}  target={MeshCli.FormatTarget(grant.Target)}  guest={grant.GuestNodeId}  valid={grant.Serial.ToString(CultureInfo.InvariantCulture)}..{grant.ExpiresAt.ToString(CultureInfo.InvariantCulture)}  relays={(grant.Relays.Count == 0 ? "none" : string.Join(",", grant.Relays))}");
        }
        return 0;
    }

    private static int Revoke(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh share revoke DIR GRANT_ID");
        string grantId = RequiredPositional(reader, "mesh share revoke DIR GRANT_ID");
        uint? serialOption = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--serial": serialOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--serial"); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        uint serial = serialOption ?? MeshCli.NowSeconds();
        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        using MeshNodeIdentity node = MeshCli.LoadNode(fullDirectory);
        MeshShareFileContent content = MeshShareFile.Load(fullDirectory);
        MeshShareGrant? grant = null;
        foreach (MeshShareGrant candidate in content.Grants)
            if (string.Equals(candidate.Id(), grantId, StringComparison.OrdinalIgnoreCase)) { grant = candidate; break; }
        if (grant is null) throw MeshCli.Error("E_MESH_GRANT", "share grant was not found in this state directory");
        if (grant.GrantorNodeId != node.NodeId)
            throw MeshCli.Error("E_MESH_FORBIDDEN", "only the grant's grantor node can revoke it");
        MeshShareRevocation revocation = MeshShareRevocationCodec.SignForGrant(grant, node, ownerPublicKey, serial);
        var revocations = new List<MeshShareRevocation>(content.Revocations) { revocation };
        MeshShareFile.Save(fullDirectory, content.Grants, revocations);
        string normalizedId = grant.Id();
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.share.revoke");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteBoolean("containsSecret", false);
                writer.WriteString("grantId", normalizedId);
                writer.WriteString("grantorNodeId", node.NodeId.ToString());
                writer.WriteNumber("serial", serial);
                writer.WriteString("state", "revoked");
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"share grant revoked: {normalizedId} (revocation serial {serial.ToString(CultureInfo.InvariantCulture)})");
        return 0;
    }

    private static CommandLineException UnexpectedOption(string option) =>
        new(option.StartsWith('-', StringComparison.Ordinal) ? $"unknown option '{option}' for mesh share" : $"unexpected argument '{option}' for mesh share");
}
