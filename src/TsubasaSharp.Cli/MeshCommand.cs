using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Mesh;

namespace TsubasaSharp.Cli;

/// <summary>Offline-first `tsubasa-sharp mesh` command group (no network dataplane yet).</summary>
internal static class MeshCommand
{
    public static int Run(ReadOnlySpan<string> args, TextWriter stdout, TextWriter stderr)
    {
        if (args.Length == 0)
        {
            return UsageError(stderr, "mesh requires a subcommand");
        }
        string subcommand = args[0];
        string[] rest = args[1..].ToArray();
        bool json = MeshCli.HasJson(rest);
        try
        {
            switch (subcommand)
            {
                case "init": return Init(rest, stdout);
                case "new": return New(rest, stdout);
                case "identity": return Identity(rest, stdout);
                case "owner": return Owner(rest, stdout);
                case "invite": return Invite(rest, stdout);
                case "join": return Join(rest, stdout);
                case "status":
                case "show": return Status(rest, stdout);
                case "members": return Members(rest, stdout);
                case "member": return MemberGroup(rest, stdout);
                case "record": return Record(rest, stdout);
                case "map": return Map(rest, stdout);
                case "share": return MeshShareCommands.Run(rest, stdout);
                default: throw new CommandLineException($"unknown mesh subcommand '{subcommand}'; run 'tsubasa-sharp mesh --help'");
            }
        }
        catch (CommandLineException ex)
        {
            stderr.WriteLine($"tsubasa-sharp: {ex.Message}");
            stderr.WriteLine("Try 'tsubasa-sharp mesh --help'.");
            return 2;
        }
        catch (CliOperationException ex)
        {
            return MeshCli.WriteFailure(stdout, stderr, json, ex);
        }
        catch (FileNotFoundException)
        {
            return MeshCli.WriteFailure(stdout, stderr, json, MeshCli.Error("E_MESH_STATE", "mesh state file was not found"));
        }
        catch (InvalidDataException)
        {
            return MeshCli.WriteFailure(stdout, stderr, json, MeshCli.Error("E_MESH_FORMAT", "a mesh state file is malformed or has an unsupported version"));
        }
        catch (FormatException)
        {
            return MeshCli.WriteFailure(stdout, stderr, json, MeshCli.Error("E_MESH_FORMAT", "a mesh token or line is malformed"));
        }
        catch (IOException ex)
        {
            if (Environment.GetEnvironmentVariable("TSUBASA_MESH_DEBUG") == "1") stderr.WriteLine(ex);
            return MeshCli.WriteFailure(stdout, stderr, json, MeshCli.Error("E_MESH_IO", "mesh state could not be read or written"));
        }
        catch (UnauthorizedAccessException ex)
        {
            if (Environment.GetEnvironmentVariable("TSUBASA_MESH_DEBUG") == "1") stderr.WriteLine(ex);
            return MeshCli.WriteFailure(stdout, stderr, json, MeshCli.Error("E_MESH_IO", "mesh state file access was denied"));
        }
        catch (ArgumentException ex)
        {
            if (Environment.GetEnvironmentVariable("TSUBASA_MESH_DEBUG") == "1") stderr.WriteLine(ex);
            return MeshCli.WriteFailure(stdout, stderr, json, MeshCli.Error("E_MESH_INVALID", "a mesh argument is outside the supported format"));
        }
        catch (InvalidOperationException ex)
        {
            if (Environment.GetEnvironmentVariable("TSUBASA_MESH_DEBUG") == "1") stderr.WriteLine(ex);
            return MeshCli.WriteFailure(stdout, stderr, json, MeshCli.Error("E_MESH_INVALID", "the mesh operation is not valid for the current state"));
        }
    }

    private static int UsageError(TextWriter stderr, string message)
    {
        stderr.WriteLine($"tsubasa-sharp: {message}");
        stderr.WriteLine("Try 'tsubasa-sharp mesh --help'.");
        return 2;
    }

    public static void WriteHelp(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp mesh <command> [options]");
        writer.WriteLine("");
        writer.WriteLine("Offline mesh identity, certificates, membership and share-grant tools. No network, hole punching,");
        writer.WriteLine("DHT, tunnel or dataplane is opened by these commands; map sync is represented by export/import.");
        writer.WriteLine("");
        writer.WriteLine("  mesh init DIR --name LABEL [--owner-token-out FILE] [--json]     (alias: mesh new DIR LABEL ...)");
        writer.WriteLine("      Creates private state: owner.token, owner.pub, node.seed, map.bin (owner-signed rank-1 membership and record 1).");
        writer.WriteLine("      SECRET OUTPUT: text mode prints the owner token once unless --owner-token-out writes it to an owner-only file.");
        writer.WriteLine("      --json never contains the owner token; use --owner-token-out or 'mesh owner export'.");
        writer.WriteLine("  mesh identity DIR [--json]");
        writer.WriteLine("      Shows network/owner fingerprint, node ID and public keys plus state-file presence/permissions (secret-free).");
        writer.WriteLine("  mesh owner export DIR [--out FILE] [--json]                       (SECRET OUTPUT)");
        writer.WriteLine("      Text mode without --out prints only the owner token line. With --out or --json, writes an owner-only file (--json requires --out).");
        writer.WriteLine("  mesh invite DIR [--can RIGHTS] [--rank N] [--serial SEC] [--name LABEL] [--owner | --owner-token TOKEN | --owner-token-file FILE]");
        writer.WriteLine("                  [--line-out FILE] [--json] [--now SEC]");
        writer.WriteLine("      RIGHTS: own (default), server, all, none, or comma/plus-separated relay,exit,open,leave,manage,admit.");
        writer.WriteLine("      Without owner options the local node (must be a regular member with Admit) signs; --owner loads DIR/owner.token;");
        writer.WriteLine("      --owner-token/--owner-token-file use a supplied key. Serial defaults to now; expiry is serial+86400.");
        writer.WriteLine("      SECRET OUTPUT: text mode prints the tsubasa-join: line unless --line-out FILE writes it owner-only; --json never contains it.");
        writer.WriteLine("      The line carries the secret, not the signed bit-14 certificate; export this directory's map and pass it to 'mesh join --map FILE'.");
        writer.WriteLine("  mesh join DIR --name LABEL (--line TEXT | --line-file FILE) [--map FILE] [--serial SEC] [--json] [--now SEC]");
        writer.WriteLine("      Creates fresh node keys and a join certificate signed by the invitation-derived key. --map is an optional map exported");
        writer.WriteLine("      by the inviter so the invitation certificate is available offline; without it the join is pending until map sync.");
        writer.WriteLine("  mesh status DIR [--now SEC] [--json]          (alias: mesh show DIR ...)");
        writer.WriteLine("      Reducer view for the local directory: local membership, counts, local record version and held digest (secret-free).");
        writer.WriteLine("  mesh members DIR [--now SEC] [--json]         (alias: mesh member list DIR ...)");
        writer.WriteLine("      Effective members sorted by rank then node ID with effective rights (secret-free).");
        writer.WriteLine("  mesh record set DIR [--version N] [--endpoint ADDR:PORT[/SEEN]]... [--neighbor NODE:RTT:LOSS:RATE:VIA]...");
        writer.WriteLine("                      [--wanted NODE]... [--runs HEX] [--clear-endpoints|--clear-neighbors|--clear-wanted] [--now SEC] [--json]");
        writer.WriteLine("      Signs and stores a new local record. Given fields replace the old list; omitted fields keep the old values;");
        writer.WriteLine("      omitted version is old version+1 (must strictly increase). The local node must be a regular, non-invitation member.");
        writer.WriteLine("  mesh record show DIR [--json]");
        writer.WriteLine("      Shows the stored local record after signature verification (secret-free).");
        writer.WriteLine("  mesh map export DIR --out FILE [--json]");
        writer.WriteLine("  mesh map import DIR --file FILE [--json]");
        writer.WriteLine("  mesh map show DIR [--json]");
        writer.WriteLine("      Serializes the version-1 map container to an owner-only file, merges a verified-format container into the local map, or lists entries.");
        writer.WriteLine("  mesh share grant DIR TARGET [--relay NODE]... [--relays NODE,NODE] [--lifetime SEC] [--serial SEC] [--line-out FILE]");
        writer.WriteLine("                  [--now SEC] [--json]");
        writer.WriteLine("      Grants one target of the local node: *, tcp:PORT, udp:PORT, ADDR:PORT, udp:ADDR:PORT, optionally prefixed by the local");
        writer.WriteLine("      node name or node ID (for example 'nas:8096', 'nas:udp:53', 'nas:192.168.1.20:80', 'nas:*'). Lifetime is 1..86400 seconds");
        writer.WriteLine("      (default 86400), up to two relays. SECRET OUTPUT: text prints the tsubasa-share: line unless --line-out writes it owner-only;");
        writer.WriteLine("      --json never contains the line. Grant metadata (no line secret) is stored in owner-only shares.bin.");
        writer.WriteLine("  mesh share list DIR [--now SEC] [--active] [--json]");
        writer.WriteLine("      Lists grant metadata and ledger states (active/pending/expired/consumed/revoked) without share lines or secrets.");
        writer.WriteLine("  mesh share revoke DIR GRANT_ID [--serial SEC] [--json]");
        writer.WriteLine("      Signs a revocation with the local node key (only the grant's grantor can revoke its grant in the ledger).");
        writer.WriteLine("");
        writer.WriteLine("Exit codes: 0 success, 1 operational/validation/format failure, 2 usage error. --json errors use schema");
        writer.WriteLine("tsubasa-sharp.mesh.error, v=1, ok=false, code, message. Mesh names are lower-case DNS labels. Timestamps are Unix seconds.");
        writer.WriteLine("Not implemented here: peer sessions, hole punching, DHT, live map exchange, dataplane, targeting another member's port, and");
        writer.WriteLine("automatic closure of existing connections on revocation.");
    }

    private static CommandLineException UnexpectedOption(string option) =>
        new(option.StartsWith('-', StringComparison.Ordinal) ? $"unknown option '{option}' for mesh command" : $"unexpected argument '{option}' for mesh command");

    private static CommandLineException MissingArgument(string usage) => new($"usage: tsubasa-sharp {usage}");

    private static string RequiredPositional(MeshCliOptionReader reader, string what)
    {
        if (reader.Next(out string option, out _))
        {
            if (option.StartsWith('-', StringComparison.Ordinal)) throw new CommandLineException($"{what} is required");
            return option;
        }
        throw new CommandLineException($"{what} is required");
    }

    private static int Init(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh init DIR");
        string? name = null;
        string? ownerOut = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--name": name = MeshCliOptionReader.Once(option, name, inline, reader.TakeValue(option, inline)); break;
                case "--owner-token-out": ownerOut = MeshCliOptionReader.Once(option, ownerOut, inline, reader.TakeValue(option, inline)); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        if (name is null) throw new CommandLineException("mesh init requires --name LABEL");
        MeshCli.ValidateLabel(name, "--name");
        return Initialize(dir, name, ownerOut, json, stdout);
    }

    private static int New(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh new DIR NAME");
        string name = RequiredPositional(reader, "mesh new DIR NAME");
        string? ownerOut = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--owner-token-out": ownerOut = MeshCliOptionReader.Once(option, ownerOut, inline, reader.TakeValue(option, inline)); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        MeshCli.ValidateLabel(name, "NAME");
        return Initialize(dir, name, ownerOut, json, stdout);
    }

    private static bool HasAnyStateFiles(string directory)
    {
        foreach (string file in new[] { MeshFileStore.OwnerTokenFileName, MeshFileStore.OwnerPublicKeyFileName, MeshFileStore.NodeSeedFileName, MeshFileStore.MapFileName, MeshShareFile.FileName })
            if (File.Exists(Path.Combine(directory, file))) return true;
        return false;
    }

    private static int Initialize(string directory, string name, string? ownerTokenOut, bool json, TextWriter stdout)
    {
        string fullDirectory = Path.GetFullPath(directory);
        if (File.Exists(fullDirectory)) throw MeshCli.Error("E_MESH_ALREADY_INITIALIZED", "mesh state path is an existing file");
        if (HasAnyStateFiles(fullDirectory))
            throw MeshCli.Error("E_MESH_ALREADY_INITIALIZED", "mesh state directory already contains mesh files; refusing to overwrite keys");

        using MeshOwnerKeyPair owner = MeshOwnerKeyPair.Generate();
        using MeshNodeIdentity node = MeshNodeIdentity.Generate();
        MeshFileStore.EnsurePrivateDirectory(fullDirectory);
        MeshFileStore.SaveOwner(fullDirectory, owner);
        MeshFileStore.SaveOwnerPublicKey(fullDirectory, owner.PublicKey);
        MeshFileStore.SaveNode(fullDirectory, node);

        var certificate = new MeshCertificate
        {
            Rank = 1,
            Serial = 1,
            Rights = MeshRights.All,
            Ed25519PublicKey = node.Ed25519PublicKey,
            X25519PublicKey = node.X25519PublicKey,
            By = NodeId.Zero,
            Name = name,
        };
        certificate = MeshCertificateCodec.SignWithOwner(certificate, owner);
        var record = new MeshRecord { Node = node.NodeId, Version = 1, Runs = [] };
        record = MeshRecordCodec.Sign(record, node, owner.PublicKey);
        var map = new MeshMap();
        map.AddCertificate(certificate);
        map.AddRecord(record);
        MeshFileStore.SaveMap(fullDirectory, map);

        bool tokenPrinted = false;
        string? ownerTokenFile = null;
        if (ownerTokenOut is not null)
        {
            string token = MeshOwnerToken.Encode(owner);
            MeshCli.WriteSecretFile(ownerTokenOut, token);
            ownerTokenFile = Path.GetFullPath(ownerTokenOut);
        }

        string ownerFingerprint = MeshCli.Fingerprint(owner.PublicKey);
        string ownerPublicKey = MeshCli.LowerHex(owner.PublicKey);
        string nodeId = node.NodeId.ToString();
        string ed25519 = MeshCli.LowerHex(node.Ed25519PublicKey);
        string x25519 = MeshCli.LowerHex(node.X25519PublicKey);

        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.init");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteString("directory", fullDirectory);
                writer.WriteString("nodeId", nodeId);
                writer.WriteString("name", name);
                writer.WriteNumber("rank", 1);
                writer.WriteString("rights", MeshCli.FormatRights(MeshRights.All));
                writer.WriteNumber("rightsBits", (int)MeshRights.All);
                writer.WriteString("networkId", NodeId.FromEd25519PublicKey(owner.PublicKey).ToString());
                writer.WriteString("ownerFingerprint", ownerFingerprint);
                writer.WriteString("ownerPublicKey", ownerPublicKey);
                writer.WriteString("ed25519PublicKey", ed25519);
                writer.WriteString("x25519PublicKey", x25519);
                writer.WriteBoolean("containsSecret", false);
                writer.WriteBoolean("ownerTokenEmitted", false);
                if (ownerTokenFile is null) writer.WriteNull("ownerTokenFile"); else writer.WriteString("ownerTokenFile", ownerTokenFile);
                writer.WriteNumber("mapEntries", map.Count);
                writer.WriteEndObject();
            });
            return 0;
        }

        stdout.WriteLine($"mesh initialized: {fullDirectory}");
        stdout.WriteLine($"node: {name} ({nodeId}) rank 1 rights {MeshCli.FormatRights(MeshRights.All)}");
        stdout.WriteLine($"network owner: {ownerFingerprint} ({ownerPublicKey})");
        stdout.WriteLine("state files: owner.token, owner.pub, node.seed, map.bin (owner-only permissions)");
        if (ownerTokenFile is not null)
        {
            stdout.WriteLine($"owner token written to owner-only file: {ownerTokenFile}");
        }
        else
        {
            stdout.WriteLine("owner token (SECRET, shown once; keep it offline):");
            stdout.WriteLine(MeshOwnerToken.Encode(owner));
            tokenPrinted = true;
        }
        _ = tokenPrinted;
        return 0;
    }

    private static int Identity(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh identity DIR");
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        using MeshNodeIdentity node = MeshCli.LoadNode(fullDirectory);
        string networkId = NodeId.FromEd25519PublicKey(ownerPublicKey).ToString();
        string fingerprint = MeshCli.Fingerprint(ownerPublicKey);
        string[] stateFiles = { MeshFileStore.OwnerTokenFileName, MeshFileStore.OwnerPublicKeyFileName, MeshFileStore.NodeSeedFileName, MeshFileStore.MapFileName, MeshShareFile.FileName };
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.identity");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteString("directory", fullDirectory);
                writer.WriteString("networkId", networkId);
                writer.WriteString("ownerFingerprint", fingerprint);
                writer.WriteString("ownerPublicKey", MeshCli.LowerHex(ownerPublicKey));
                writer.WriteString("nodeId", node.NodeId.ToString());
                writer.WriteString("ed25519PublicKey", MeshCli.LowerHex(node.Ed25519PublicKey));
                writer.WriteString("x25519PublicKey", MeshCli.LowerHex(node.X25519PublicKey));
                writer.WriteBoolean("ownerTokenPresent", File.Exists(Path.Combine(fullDirectory, MeshFileStore.OwnerTokenFileName)));
                writer.WriteBoolean("containsSecret", false);
                writer.WriteStartObject("stateFiles");
                foreach (string file in stateFiles)
                {
                    string path = Path.Combine(fullDirectory, file);
                    writer.WriteStartObject(file);
                    writer.WriteBoolean("present", File.Exists(path));
                    if (File.Exists(path)) writer.WriteBoolean("ownerOnly", MeshFileStore.IsOwnerOnlyFile(path));
                    writer.WriteEndObject();
                }
                writer.WriteEndObject();
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"state directory: {fullDirectory}");
        stdout.WriteLine($"network id: {networkId}  owner fingerprint: {fingerprint}");
        stdout.WriteLine($"owner public key: {MeshCli.LowerHex(ownerPublicKey)}");
        stdout.WriteLine($"node id: {node.NodeId}");
        stdout.WriteLine($"ed25519 public key: {MeshCli.LowerHex(node.Ed25519PublicKey)}");
        stdout.WriteLine($"x25519 public key: {MeshCli.LowerHex(node.X25519PublicKey)}");
        stdout.WriteLine($"owner token present: {File.Exists(Path.Combine(fullDirectory, MeshFileStore.OwnerTokenFileName))}");
        foreach (string file in stateFiles)
        {
            string path = Path.Combine(fullDirectory, file);
            if (File.Exists(path)) stdout.WriteLine($"  {file}: present, owner-only={MeshFileStore.IsOwnerOnlyFile(path)}");
        }
        return 0;
    }

    private static int Owner(string[] args, TextWriter stdout)
    {
        if (args.Length == 0 || args[0] != "export") throw new CommandLineException("mesh owner requires the 'export' subcommand");
        var reader = new MeshCliOptionReader(args[1..]);
        string dir = RequiredPositional(reader, "mesh owner export DIR");
        string? outPath = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--out": outPath = MeshCliOptionReader.Once(option, outPath, inline, reader.TakeValue(option, inline)); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        if (json && outPath is null) throw new CommandLineException("mesh owner export --json requires --out FILE; the owner token is never written to JSON");
        string fullDirectory = Path.GetFullPath(dir);
        if (!File.Exists(Path.Combine(fullDirectory, MeshFileStore.OwnerTokenFileName)))
            throw MeshCli.Error("E_MESH_OWNER_KEY", "owner token is not available in this state directory");
        using MeshOwnerKeyPair owner = MeshFileStore.LoadOwner(fullDirectory);
        string ownerPublicKey = MeshCli.LowerHex(owner.PublicKey);
        string fingerprint = MeshCli.Fingerprint(owner.PublicKey);
        string token = MeshOwnerToken.Encode(owner);
        if (outPath is not null) MeshCli.WriteSecretFile(outPath, token);
        string? fullOut = outPath is null ? null : Path.GetFullPath(outPath);
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.owner.export");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteBoolean("containsSecret", false);
                writer.WriteBoolean("ownerTokenEmitted", false);
                writer.WriteString("ownerTokenFile", fullOut!);
                writer.WriteString("ownerFingerprint", fingerprint);
                writer.WriteString("ownerPublicKey", ownerPublicKey);
                writer.WriteEndObject();
            });
            return 0;
        }
        if (fullOut is not null) stdout.WriteLine($"owner token written to owner-only file: {fullOut}");
        else stdout.WriteLine(token);
        return 0;
    }

    private static int Invite(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh invite DIR");
        string? can = null;
        uint? rankOption = null;
        uint? serialOption = null;
        string? certName = null;
        string? lineOut = null;
        bool useDirOwner = false;
        string? ownerToken = null;
        string? ownerTokenFile = null;
        uint? nowOption = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--can": can = MeshCliOptionReader.Once(option, can, inline, reader.TakeValue(option, inline)); break;
                case "--rank": rankOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--rank"); break;
                case "--serial": serialOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--serial"); break;
                case "--name": certName = MeshCliOptionReader.Once(option, certName, inline, reader.TakeValue(option, inline)); break;
                case "--line-out": lineOut = MeshCliOptionReader.Once(option, lineOut, inline, reader.TakeValue(option, inline)); break;
                case "--owner": MeshCliOptionReader.RequireFlag(option, inline); useDirOwner = true; break;
                case "--owner-token": ownerToken = MeshCliOptionReader.Once(option, ownerToken, inline, reader.TakeValue(option, inline)); break;
                case "--owner-token-file": ownerTokenFile = MeshCliOptionReader.Once(option, ownerTokenFile, inline, reader.TakeValue(option, inline)); break;
                case "--now": nowOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--now"); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        int ownerSources = (useDirOwner ? 1 : 0) + (ownerToken is not null ? 1 : 0) + (ownerTokenFile is not null ? 1 : 0);
        if (ownerSources > 1) throw new CommandLineException("specify only one of --owner, --owner-token or --owner-token-file");
        if (certName is not null) MeshCli.ValidateLabel(certName, "--name");
        bool ownerSigned = ownerSources > 0;
        uint now = nowOption ?? MeshCli.NowSeconds();
        uint serial = serialOption ?? now;
        if (serial > uint.MaxValue - MeshFormat.InvitationLifetimeSeconds)
            throw MeshCli.Error("E_MESH_EXPIRY", "invitation serial is too late to fit its one-day expiry in uint32 seconds");
        uint expiresAt = serial + MeshFormat.InvitationLifetimeSeconds;
        MeshRights gives = MeshCli.ParseRights(can ?? "own");
        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        using MeshNodeIdentity node = MeshCli.LoadNode(fullDirectory);
        MeshMap map = MeshCli.LoadMap(fullDirectory);
        MeshReducerResult reduced = MeshReducer.Reduce(ownerPublicKey, map.Certificates, map.Records, now);

        MeshOwnerKeyPair? suppliedOwner = null;
        try
        {
            uint signerRank;
            if (ownerSigned)
            {
                string token;
                if (useDirOwner)
                {
                    try { suppliedOwner = MeshFileStore.LoadOwner(fullDirectory); }
                    catch (FileNotFoundException) { throw MeshCli.Error("E_MESH_OWNER_KEY", "owner.token is not present in this state directory; supply --owner-token-file"); }
                }
                else
                {
                    token = ownerToken ?? MeshCli.ReadTokenFile(ownerTokenFile!, "owner token");
                    try { suppliedOwner = MeshOwnerToken.Parse(token); }
                    catch (FormatException) { throw new CommandLineException("owner token is invalid"); }
                }
                if (!CryptographicOperations.FixedTimeEquals(suppliedOwner.PublicKey, ownerPublicKey))
                    throw MeshCli.Error("E_MESH_OWNER", "owner token does not match this mesh's network owner");
                signerRank = 0;
            }
            else
            {
                if (!reduced.TryGetMember(node.NodeId, out MeshMember? member) || member is null)
                    throw MeshCli.Error("E_MESH_NOT_MEMBER", "local node is not an active regular member; sign with --owner or join/admit the node first");
                if (member.IsInvitationDerived)
                    throw MeshCli.Error("E_MESH_NOT_MEMBER", "an invitation-joined node cannot sign invitations until it holds a regular certificate");
                if (!member.Rights.Has(MeshRights.Admit))
                    throw MeshCli.Error("E_MESH_FORBIDDEN", "local node lacks the admit right");
                if (MeshRightsExtensions.Attenuate(gives, member.Rights) != gives)
                    throw MeshCli.Error("E_MESH_FORBIDDEN", "requested rights exceed the local node's rights (relay and exit are freely grantable)");
                signerRank = member.Rank;
            }

            uint invitationRank = rankOption ?? (signerRank == uint.MaxValue ? 0 : signerRank + 1);
            if (invitationRank == 0 || invitationRank == uint.MaxValue)
                throw new CommandLineException("--rank must be in 1..4294967294 so the invitee's join rank fits");
            if (invitationRank <= signerRank)
                throw new CommandLineException("--rank must be higher than the signer's rank");

            byte[] secret = RandomNumberGenerator.GetBytes(MeshFormat.SecretSize);
            try
            {
                var invitationNodes = new List<MeshInvitationNode>();
                if (!ownerSigned)
                {
                    invitationNodes.Add(new MeshInvitationNode
                    {
                        Node = node.NodeId,
                        X25519PublicKey = node.X25519PublicKey,
                        Address = MeshAddress.Empty,
                        Port = 0,
                    });
                }
                var invitation = new MeshInvitation
                {
                    OwnerPublicKey = ownerPublicKey,
                    Secret = secret,
                    Rank = invitationRank,
                    Nodes = invitationNodes,
                };
                MeshCertificate certificate = ownerSigned
                    ? invitation.CreateOwnerInvitationCertificate(suppliedOwner!, gives, serial, certName ?? string.Empty)
                    : invitation.CreateInvitationCertificate(node, gives, serial, certName ?? string.Empty);
                if (map.AddCertificate(certificate))
                    MeshFileStore.SaveMap(fullDirectory, map);
                string line = invitation.EncodeLine();
                if (lineOut is not null) MeshCli.WriteSecretFile(lineOut, line);
                string? fullLineOut = lineOut is null ? null : Path.GetFullPath(lineOut);
                string invitationId = invitation.InvitationId.ToString();
                string signer = ownerSigned ? "owner" : node.NodeId.ToString();
                if (json)
                {
                    MeshCli.WriteJson(stdout, writer =>
                    {
                        writer.WriteStartObject();
                        writer.WriteString("schema", "tsubasa-sharp.mesh.invite");
                        writer.WriteNumber("v", MeshCli.SchemaVersion);
                        writer.WriteBoolean("ok", true);
                        writer.WriteBoolean("containsSecret", false);
                        writer.WriteBoolean("invitationLineEmitted", false);
                        if (fullLineOut is null) writer.WriteNull("invitationLineFile"); else writer.WriteString("invitationLineFile", fullLineOut);
                        writer.WriteString("invitationId", invitationId);
                        writer.WriteString("signer", signer);
                        writer.WriteNumber("rank", invitationRank);
                        writer.WriteString("gives", MeshCli.FormatRights(gives));
                        writer.WriteNumber("givesBits", (int)gives);
                        writer.WriteNumber("serial", serial);
                        writer.WriteNumber("expiresAt", expiresAt);
                        writer.WriteBoolean("ownerSigned", ownerSigned);
                        writer.WriteEndObject();
                    });
                    return 0;
                }
                stdout.WriteLine($"invitation created: {invitationId} signer={signer} rank={invitationRank} gives={MeshCli.FormatRights(gives)}");
                stdout.WriteLine($"valid from serial {serial.ToString(CultureInfo.InvariantCulture)} until {expiresAt.ToString(CultureInfo.InvariantCulture)} (Unix seconds)");
                if (fullLineOut is not null)
                {
                    stdout.WriteLine($"invitation line written to owner-only file: {fullLineOut}");
                }
                else
                {
                    stdout.WriteLine("invitation line (SECRET; one machine, valid for one day; keep it private):");
                    stdout.WriteLine(line);
                }
                return 0;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }
        finally
        {
            suppliedOwner?.Dispose();
        }
    }

    private static int Join(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh join DIR");
        string? line = null;
        string? lineFile = null;
        string? name = null;
        string? mapPath = null;
        uint? serialOption = null;
        uint? nowOption = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--line": line = MeshCliOptionReader.Once(option, line, inline, reader.TakeValue(option, inline)); break;
                case "--line-file": lineFile = MeshCliOptionReader.Once(option, lineFile, inline, reader.TakeValue(option, inline)); break;
                case "--name": name = MeshCliOptionReader.Once(option, name, inline, reader.TakeValue(option, inline)); break;
                case "--map": mapPath = MeshCliOptionReader.Once(option, mapPath, inline, reader.TakeValue(option, inline)); break;
                case "--serial": serialOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--serial"); break;
                case "--now": nowOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--now"); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        if ((line is null) == (lineFile is null)) throw new CommandLineException("mesh join requires exactly one of --line TEXT or --line-file FILE");
        if (name is null) throw new CommandLineException("mesh join requires --name LABEL");
        MeshCli.ValidateLabel(name, "--name");
        string fullDirectory = Path.GetFullPath(dir);
        if (File.Exists(fullDirectory)) throw MeshCli.Error("E_MESH_ALREADY_INITIALIZED", "mesh state path is an existing file");
        if (HasAnyStateFiles(fullDirectory))
            throw MeshCli.Error("E_MESH_ALREADY_INITIALIZED", "state directory already contains mesh files; refusing to overwrite keys");
        uint now = nowOption ?? MeshCli.NowSeconds();
        uint serial = serialOption ?? now;
        string invitationText = line ?? MeshCli.ReadTokenFile(lineFile!, "invitation line");
        MeshInvitation invitation;
        try { invitation = MeshInvitation.ParseLine(invitationText); }
        catch (FormatException) { throw MeshCli.Error("E_MESH_FORMAT", "invitation line is invalid"); }
        if (invitation.Rank == uint.MaxValue) throw MeshCli.Error("E_MESH_FORMAT", "invitation rank is too high for a join certificate");
        using MeshNodeIdentity node = MeshNodeIdentity.Generate();
        MeshMap? bootstrap = null;
        bool bootstrapApplied = mapPath is not null;
        if (mapPath is not null)
        {
            var info = new FileInfo(mapPath);
            if (!info.Exists) throw MeshCli.Error("E_MESH_IO", "bootstrap map file was not found");
            if (info.Length > MeshFileStore.MaxMapFileBytes) throw MeshCli.Error("E_MESH_FORMAT", "bootstrap map file exceeds the size limit");
            try { bootstrap = MeshFileStore.DeserializeMap(File.ReadAllBytes(mapPath)); }
            catch (InvalidDataException) { throw MeshCli.Error("E_MESH_FORMAT", "bootstrap map file is invalid"); }
        }
        MeshMap map = bootstrap ?? new MeshMap();
        MeshCertificate joinCertificate = invitation.CreateJoinCertificate(node, name, serial);
        map.AddCertificate(joinCertificate);
        // Derived from the invitation secret, so capture it before the secret buffer is zeroed below.
        string invitationId = invitation.InvitationId.ToString();
        bool pending = false;
        try
        {
            if (bootstrap is not null)
            {
                MeshReducerResult reduced = MeshReducer.Reduce(invitation.OwnerPublicKey, map.Certificates, map.Records, now);
                MeshInvitationState? state = null;
                foreach (MeshInvitationState candidate in reduced.Invitations)
                    if (candidate.InvitationId == invitation.InvitationId) { state = candidate; break; }
                if (state is null || !state.IsActive || state.JoinedNodeId != node.NodeId)
                {
                    if (state is null) throw MeshCli.Error("E_MESH_INVITATION", "bootstrap map does not contain the invitation certificate for this line");
                    if (state.Revoked) throw MeshCli.Error("E_MESH_INVITATION", "invitation has been revoked");
                    if (state.Expired) throw MeshCli.Error("E_MESH_INVITATION", "invitation has expired");
                    if (state.Consumed) throw MeshCli.Error("E_MESH_INVITATION", "invitation has already been used by a machine with a record");
                    throw MeshCli.Error("E_MESH_INVITATION", "invitation did not admit this node");
                }
            }
            else
            {
                pending = true;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(invitation.Secret);
        }

        MeshFileStore.EnsurePrivateDirectory(fullDirectory);
        MeshFileStore.SaveOwnerPublicKey(fullDirectory, invitation.OwnerPublicKey);
        MeshFileStore.SaveNode(fullDirectory, node);
        MeshFileStore.SaveMap(fullDirectory, map);
        string ownerPublicKey = MeshCli.LowerHex(invitation.OwnerPublicKey);
        string ownerFingerprint = MeshCli.Fingerprint(invitation.OwnerPublicKey);
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.join");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteString("directory", fullDirectory);
                writer.WriteString("nodeId", node.NodeId.ToString());
                writer.WriteString("name", name);
                writer.WriteNumber("rank", invitation.Rank + 1);
                writer.WriteNumber("serial", serial);
                writer.WriteString("invitationId", invitationId);
                writer.WriteString("ownerFingerprint", ownerFingerprint);
                writer.WriteString("ownerPublicKey", ownerPublicKey);
                writer.WriteBoolean("bootstrapMapApplied", bootstrapApplied);
                writer.WriteBoolean("pendingInvitationCertificate", pending);
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"joined state initialized: {fullDirectory}");
        stdout.WriteLine($"node: {name} ({node.NodeId}) rank {invitation.Rank + 1} via invitation {invitationId}");
        stdout.WriteLine($"network owner: {ownerFingerprint} ({ownerPublicKey})");
        if (pending)
            stdout.WriteLine("pending: the invitation line does not carry the signed invitation certificate; obtain the inviter's exported map and import it before relying on membership");
        else
            stdout.WriteLine("bootstrap map applied: the invitation admitted this node offline");
        return 0;
    }

    private static uint ParseNowOption(MeshCliOptionReader reader, string option, string? inline, uint? current)
    {
        if (current is not null) throw new CommandLineException($"option {option} may be specified only once");
        return MeshCli.ParseUInt32(reader.TakeValue(option, inline), option);
    }

    private static int Status(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh status DIR");
        uint? nowOption = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--now": nowOption = ParseNowOption(reader, option, inline, nowOption); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        uint now = nowOption ?? MeshCli.NowSeconds();
        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        using MeshNodeIdentity node = MeshCli.LoadNode(fullDirectory);
        MeshMap map = MeshCli.LoadMap(fullDirectory);
        MeshReducerResult result = MeshReducer.Reduce(ownerPublicKey, map.Certificates, map.Records, now);
        bool localPresent = result.TryGetMember(node.NodeId, out MeshMember? local) && local is not null;
        int activeInvitations = 0;
        foreach (MeshInvitationState invitation in result.Invitations)
            if (invitation.IsActive) activeInvitations++;
        uint? localRecordVersion = map.TryGetRecord(node.NodeId, out MeshRecord? localRecord) && localRecord is not null ? localRecord.Version : null;
        string digest = MeshCli.LowerHex(result.HeldDigest);
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.status");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteString("directory", fullDirectory);
                writer.WriteString("nodeId", node.NodeId.ToString());
                writer.WriteString("networkId", NodeId.FromEd25519PublicKey(ownerPublicKey).ToString());
                writer.WriteString("ownerFingerprint", MeshCli.Fingerprint(ownerPublicKey));
                writer.WriteNumber("now", now);
                writer.WriteBoolean("localPresent", localPresent);
                if (localPresent)
                {
                    writer.WriteStartObject("local");
                    WriteMemberFields(writer, local!);
                    writer.WriteEndObject();
                }
                else
                {
                    writer.WriteNull("local");
                }
                writer.WriteNumber("memberCount", result.MemberList.Count);
                writer.WriteNumber("invitationCount", result.Invitations.Count);
                writer.WriteNumber("activeInvitationCount", activeInvitations);
                writer.WriteNumber("keptRecordCount", result.KeptRecords.Count);
                writer.WriteNumber("heldEntryCount", result.HeldEntries.Count);
                writer.WriteString("heldDigest", digest);
                writer.WriteNumber("mapCertificateCount", map.CertificateCount);
                writer.WriteNumber("mapRecordCount", map.RecordCount);
                if (localRecordVersion is null) writer.WriteNull("localRecordVersion"); else writer.WriteNumber("localRecordVersion", localRecordVersion.Value);
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"mesh state: {fullDirectory}");
        stdout.WriteLine($"network owner: {MeshCli.Fingerprint(ownerPublicKey)} ({NodeId.FromEd25519PublicKey(ownerPublicKey)})");
        if (localPresent)
            stdout.WriteLine($"local: {local!.Name} ({local.NodeId}) rank {local.Rank.ToString(CultureInfo.InvariantCulture)} rights {MeshCli.FormatRights(local.Rights)}" + (local.IsInvitationDerived ? " [invitation-joined]" : string.Empty) + (local.IsOwner ? " [owner]" : string.Empty));
        else
            stdout.WriteLine($"local: {node.NodeId} not an active member (invite certificate pending or membership revoked)");
        stdout.WriteLine($"members: {result.MemberList.Count} (including the implicit owner)");
        stdout.WriteLine($"invitations: {result.Invitations.Count} total, {activeInvitations} active");
        stdout.WriteLine($"records kept: {result.KeptRecords.Count}; local record version: {(localRecordVersion?.ToString(CultureInfo.InvariantCulture) ?? "none")}");
        stdout.WriteLine($"held entries: {result.HeldEntries.Count}; digest: {digest}");
        stdout.WriteLine($"stored map: {map.CertificateCount} certificates, {map.RecordCount} records");
        return 0;
    }

    private static void WriteMemberFields(Utf8JsonWriter writer, MeshMember member)
    {
        writer.WriteString("nodeId", member.NodeId.ToString());
        writer.WriteString("name", member.Name);
        writer.WriteString("declaredName", member.DeclaredName);
        writer.WriteNumber("rank", member.Rank);
        writer.WriteString("rights", MeshCli.FormatRights(member.Rights));
        writer.WriteNumber("rightsBits", (int)member.Rights);
        writer.WriteBoolean("isOwner", member.IsOwner);
        writer.WriteBoolean("invitationDerived", member.IsInvitationDerived);
        writer.WriteNumber("serial", member.Serial);
        writer.WriteString("heldBy", member.HeldBy.ToString());
    }

    private static int MemberGroup(string[] args, TextWriter stdout)
    {
        if (args.Length == 0 || args[0] != "list") throw new CommandLineException("mesh member requires the 'list' subcommand");
        return Members(args[1..], stdout);
    }

    private static int Members(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh members DIR");
        uint? nowOption = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--now": nowOption = ParseNowOption(reader, option, inline, nowOption); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        uint now = nowOption ?? MeshCli.NowSeconds();
        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        MeshMap map = MeshCli.LoadMap(fullDirectory);
        MeshReducerResult result = MeshReducer.Reduce(ownerPublicKey, map.Certificates, map.Records, now);
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.members");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteNumber("now", now);
                writer.WriteNumber("count", result.MemberList.Count);
                writer.WriteStartArray("members");
                foreach (MeshMember member in result.MemberList)
                {
                    writer.WriteStartObject();
                    WriteMemberFields(writer, member);
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"members: {result.MemberList.Count} (at Unix time {now.ToString(CultureInfo.InvariantCulture)})");
        foreach (MeshMember member in result.MemberList)
        {
            string flags = (member.IsOwner ? " owner" : string.Empty) + (member.IsInvitationDerived ? " invitation-joined" : string.Empty);
            stdout.WriteLine($"rank {member.Rank.ToString(CultureInfo.InvariantCulture).PadLeft(3)}  {member.Name,-16}  {member.NodeId}  rights={MeshCli.FormatRights(member.Rights)}{flags}");
        }
        return 0;
    }

    private static int Record(string[] args, TextWriter stdout)
    {
        if (args.Length == 0) throw new CommandLineException("mesh record requires the 'set' or 'show' subcommand");
        string subcommand = args[0];
        if (subcommand == "show") return RecordShow(args[1..], stdout);
        if (subcommand == "set") return RecordSet(args[1..], stdout);
        throw new CommandLineException("unknown mesh record subcommand; supported: set, show");
    }

    private static int RecordShow(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh record show DIR");
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        using MeshNodeIdentity node = MeshCli.LoadNode(fullDirectory);
        MeshMap map = MeshCli.LoadMap(fullDirectory);
        map.TryGetRecord(node.NodeId, out MeshRecord? record);
        if (record is not null && !MeshRecordCodec.VerifySignature(record, node.Ed25519PublicKey, ownerPublicKey))
            throw MeshCli.Error("E_MESH_FORMAT", "the stored local record has an invalid signature");
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.record.show");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteString("nodeId", node.NodeId.ToString());
                if (record is null) writer.WriteNull("record");
                else
                {
                    writer.WriteStartObject("record");
                    WriteRecordFields(writer, record);
                    writer.WriteEndObject();
                }
                writer.WriteEndObject();
            });
            return 0;
        }
        if (record is null)
        {
            stdout.WriteLine($"no record stored for local node {node.NodeId}");
            return 0;
        }
        WriteRecordText(stdout, record);
        return 0;
    }

    private static void WriteRecordFields(Utf8JsonWriter writer, MeshRecord record)
    {
        writer.WriteString("nodeId", record.Node.ToString());
        writer.WriteNumber("version", record.Version);
        writer.WriteStartArray("endpoints");
        foreach (MeshRecordEndpoint endpoint in record.Endpoints)
        {
            writer.WriteStartObject();
            writer.WriteString("address", endpoint.Address.ToString());
            writer.WriteNumber("port", endpoint.Port);
            writer.WriteNumber("seen", endpoint.Seen);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteStartArray("neighbors");
        foreach (MeshRecordNeighbor neighbor in record.Neighbors)
        {
            writer.WriteStartObject();
            writer.WriteString("nodeId", neighbor.Node.ToString());
            writer.WriteNumber("roundTrip", neighbor.RoundTrip);
            writer.WriteNumber("loss", neighbor.Loss);
            writer.WriteNumber("rate", neighbor.Rate);
            writer.WriteNumber("via", neighbor.Via);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteStartArray("wanted");
        foreach (NodeId wanted in record.Wanted) writer.WriteStringValue(wanted.ToString());
        writer.WriteEndArray();
        writer.WriteString("runs", MeshCli.LowerHex(record.Runs));
        writer.WriteString("extensions", MeshCli.LowerHex(record.Extensions));
    }

    private static void WriteRecordText(TextWriter stdout, MeshRecord record)
    {
        stdout.WriteLine($"record node={record.Node} version={record.Version.ToString(CultureInfo.InvariantCulture)}");
        stdout.WriteLine($"  endpoints: {string.Join(", ", record.Endpoints.Select(MeshCli.FormatEndpoint))}");
        stdout.WriteLine($"  neighbors: {string.Join(", ", record.Neighbors.Select(n => $"{n.Node}:{n.RoundTrip.ToString(CultureInfo.InvariantCulture)}:{n.Loss.ToString(CultureInfo.InvariantCulture)}:{n.Rate.ToString(CultureInfo.InvariantCulture)}:{n.Via.ToString(CultureInfo.InvariantCulture)}"))}");
        stdout.WriteLine($"  wanted: {string.Join(",", record.Wanted.Select(n => n.ToString()))}");
        stdout.WriteLine($"  runs: {MeshCli.LowerHex(record.Runs)}");
    }

    private static MeshRecordEndpoint ParseEndpoint(string spec)
    {
        string text = spec;
        byte seen = 0;
        int slash = text.LastIndexOf('/');
        if (slash >= 0)
        {
            seen = MeshCli.ParseByte(text[(slash + 1)..], "endpoint seen value");
            text = text[..slash];
        }
        if (!TryParseAddressPort(text, allowEmptyAddress: false, out System.Net.IPAddress? ip, out ushort port))
            throw new CommandLineException("endpoint must be IPV4:PORT or [IPv6]:PORT with an optional /SEEN");
        return new MeshRecordEndpoint(MeshAddress.FromIPAddress(ip!), port, seen);
    }

    internal static bool TryParseAddressPort(string text, bool allowEmptyAddress, out System.Net.IPAddress? address, out ushort port)
    {
        address = null;
        port = 0;
        string host;
        string portText;
        if (text.StartsWith('[', StringComparison.Ordinal))
        {
            int close = text.IndexOf(']');
            if (close < 0 || close + 2 > text.Length || text[close + 1] != ':') return false;
            host = text[1..close];
            portText = text[(close + 2)..];
        }
        else
        {
            int first = text.IndexOf(':');
            if (first < 0 || text.IndexOf(':', first + 1) >= 0) return false;
            host = text[..first];
            portText = text[(first + 1)..];
        }
        if (host.Length == 0)
        {
            if (!allowEmptyAddress) return false;
        }
        else if (!System.Net.IPAddress.TryParse(host, out address) || address.AddressFamily is not (System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6))
        {
            address = null;
            return false;
        }
        if (address is not null && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !text.StartsWith('[', StringComparison.Ordinal)) return false;
        return ushort.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port);
    }

    private static MeshRecordNeighbor ParseNeighbor(string spec)
    {
        string[] parts = spec.Split(':');
        if (parts.Length != 5) throw new CommandLineException("neighbor must be NODE:RTT:LOSS:RATE:VIA (NODE is 16 hex characters; others decimal)");
        NodeId node = MeshCli.ParseNodeId(parts[0], "neighbor node");
        ushort roundTrip = MeshCli.ParseUInt16(parts[1], "neighbor round trip");
        byte loss = MeshCli.ParseByte(parts[2], "neighbor loss");
        byte rate = MeshCli.ParseByte(parts[3], "neighbor rate");
        byte via = MeshCli.ParseByte(parts[4], "neighbor via");
        return new MeshRecordNeighbor(node, roundTrip, loss, rate, via);
    }

    private static int RecordSet(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh record set DIR");
        uint? versionOption = null;
        var endpointSpecs = new List<string>();
        var neighborSpecs = new List<string>();
        var wantedSpecs = new List<string>();
        string? runsHex = null;
        bool clearEndpoints = false;
        bool clearNeighbors = false;
        bool clearWanted = false;
        uint? nowOption = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--version": versionOption = MeshCli.ParseUInt32(reader.TakeValue(option, inline), "--version"); break;
                case "--endpoint": endpointSpecs.Add(reader.TakeValue(option, inline)); break;
                case "--neighbor": neighborSpecs.Add(reader.TakeValue(option, inline)); break;
                case "--wanted": wantedSpecs.Add(reader.TakeValue(option, inline)); break;
                case "--runs": runsHex = MeshCliOptionReader.Once(option, runsHex, inline, reader.TakeValue(option, inline)); break;
                case "--clear-endpoints": MeshCliOptionReader.RequireFlag(option, inline); clearEndpoints = true; break;
                case "--clear-neighbors": MeshCliOptionReader.RequireFlag(option, inline); clearNeighbors = true; break;
                case "--clear-wanted": MeshCliOptionReader.RequireFlag(option, inline); clearWanted = true; break;
                case "--now": nowOption = ParseNowOption(reader, option, inline, nowOption); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        if (clearEndpoints && endpointSpecs.Count > 0) throw new CommandLineException("specify either --clear-endpoints or --endpoint, not both");
        if (clearNeighbors && neighborSpecs.Count > 0) throw new CommandLineException("specify either --clear-neighbors or --neighbor, not both");
        if (clearWanted && wantedSpecs.Count > 0) throw new CommandLineException("specify either --clear-wanted or --wanted, not both");
        uint now = nowOption ?? MeshCli.NowSeconds();
        string fullDirectory = Path.GetFullPath(dir);
        byte[] ownerPublicKey = MeshCli.LoadOwnerPublicKey(fullDirectory);
        using MeshNodeIdentity node = MeshCli.LoadNode(fullDirectory);
        MeshMap map = MeshCli.LoadMap(fullDirectory);
        MeshReducerResult reduced = MeshReducer.Reduce(ownerPublicKey, map.Certificates, map.Records, now);
        if (!reduced.TryGetMember(node.NodeId, out MeshMember? member) || member is null || member.IsInvitationDerived)
            throw MeshCli.Error("E_MESH_NOT_MEMBER", "local node must be a regular active member before it can publish a record");
        map.TryGetRecord(node.NodeId, out MeshRecord? previous);
        MeshRecord? validPrevious = previous is not null && MeshRecordCodec.VerifySignature(previous, node.Ed25519PublicKey, ownerPublicKey) ? previous : null;
        uint previousVersion = previous?.Version ?? 0;
        uint version;
        if (versionOption is not null)
        {
            version = versionOption.Value;
            if (version <= previousVersion) throw MeshCli.Error("E_MESH_RECORD_VERSION", "record version must be greater than the existing local record version");
        }
        else
        {
            if (previousVersion == uint.MaxValue) throw MeshCli.Error("E_MESH_RECORD_VERSION", "local record version is at its maximum");
            version = previousVersion + 1;
        }
        IReadOnlyList<MeshRecordEndpoint> endpoints = clearEndpoints ? Array.Empty<MeshRecordEndpoint>()
            : endpointSpecs.Count > 0 ? endpointSpecs.Select(ParseEndpoint).ToArray() : validPrevious?.Endpoints ?? Array.Empty<MeshRecordEndpoint>();
        IReadOnlyList<MeshRecordNeighbor> neighbors = clearNeighbors ? Array.Empty<MeshRecordNeighbor>()
            : neighborSpecs.Count > 0 ? neighborSpecs.Select(ParseNeighbor).ToArray() : validPrevious?.Neighbors ?? Array.Empty<MeshRecordNeighbor>();
        IReadOnlyList<NodeId> wanted = clearWanted ? Array.Empty<NodeId>()
            : wantedSpecs.Count > 0 ? wantedSpecs.Select(s => MeshCli.ParseNodeId(s, "wanted node")).Distinct().ToArray() : validPrevious?.Wanted ?? Array.Empty<NodeId>();
        byte[] runs = runsHex is not null ? MeshCli.HexToBytes(runsHex, "--runs") : validPrevious?.Runs ?? [];
        byte[] extensions = validPrevious?.Extensions ?? [];
        MeshRecord record = MeshRecordCodec.Sign(new MeshRecord
        {
            Node = node.NodeId,
            Version = version,
            Endpoints = endpoints,
            Neighbors = neighbors,
            Wanted = wanted,
            Runs = runs,
            Extensions = extensions,
        }, node, ownerPublicKey);
        if (!map.AddRecord(record)) throw MeshCli.Error("E_MESH_RECORD_VERSION", "new record did not replace the stored local record");
        MeshFileStore.SaveMap(fullDirectory, map);
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.record.set");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteStartObject("record");
                WriteRecordFields(writer, record);
                writer.WriteEndObject();
                writer.WriteNumber("mapEntries", map.Count);
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"record saved (signed, version {version.ToString(CultureInfo.InvariantCulture)}):");
        WriteRecordText(stdout, record);
        return 0;
    }

    private static int Map(string[] args, TextWriter stdout)
    {
        if (args.Length == 0) throw new CommandLineException("mesh map requires the 'export', 'import' or 'show' subcommand");
        string subcommand = args[0];
        return subcommand switch
        {
            "export" => MapExport(args[1..], stdout),
            "import" => MapImport(args[1..], stdout),
            "show" => MapShow(args[1..], stdout),
            _ => throw new CommandLineException("unknown mesh map subcommand; supported: export, import, show"),
        };
    }

    private static int MapExport(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh map export DIR");
        string? outPath = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--out": outPath = MeshCliOptionReader.Once(option, outPath, inline, reader.TakeValue(option, inline)); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        if (outPath is null) throw new CommandLineException("mesh map export requires --out FILE");
        string fullDirectory = Path.GetFullPath(dir);
        MeshMap map = MeshCli.LoadMap(fullDirectory);
        byte[] bytes = MeshFileStore.SerializeMap(map);
        try
        {
            MeshFileStore.WriteOwnerOnlyFile(outPath, bytes);
        }
        catch (DirectoryNotFoundException) { throw MeshCli.Error("E_MESH_IO", "destination directory for map export does not exist"); }
        string fullOut = Path.GetFullPath(outPath);
        string digest = MeshCli.LowerHex(map.ComputeHeldDigest());
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.map.export");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteString("file", fullOut);
                writer.WriteNumber("bytes", bytes.Length);
                writer.WriteNumber("entries", map.Count);
                writer.WriteNumber("certificates", map.CertificateCount);
                writer.WriteNumber("records", map.RecordCount);
                writer.WriteString("heldDigest", digest);
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"mesh map exported: {map.Count} entries ({map.CertificateCount} certificates, {map.RecordCount} records), held digest {digest}");
        stdout.WriteLine($"file (owner-only): {fullOut}");
        return 0;
    }

    private static int MapImport(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh map import DIR");
        string? file = null;
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--file": file = MeshCliOptionReader.Once(option, file, inline, reader.TakeValue(option, inline)); break;
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        if (file is null) throw new CommandLineException("mesh map import requires --file FILE");
        string fullDirectory = Path.GetFullPath(dir);
        MeshMap local = MeshCli.LoadMap(fullDirectory);
        var info = new FileInfo(file);
        if (!info.Exists) throw MeshCli.Error("E_MESH_IO", "import map file was not found");
        if (info.Length > MeshFileStore.MaxMapFileBytes) throw MeshCli.Error("E_MESH_FORMAT", "import map file exceeds the size limit");
        MeshMap imported;
        try { imported = MeshFileStore.DeserializeMap(File.ReadAllBytes(file)); }
        catch (InvalidDataException) { throw MeshCli.Error("E_MESH_FORMAT", "import map file is invalid"); }
        int before = local.Count;
        local.Merge(imported);
        int after = local.Count;
        MeshFileStore.SaveMap(fullDirectory, local);
        string digest = MeshCli.LowerHex(local.ComputeHeldDigest());
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.map.import");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteNumber("entriesBefore", before);
                writer.WriteNumber("entriesAfter", after);
                writer.WriteNumber("addedOrReplaced", after >= before ? after - before : 0);
                writer.WriteNumber("entries", local.Count);
                writer.WriteNumber("certificates", local.CertificateCount);
                writer.WriteNumber("records", local.RecordCount);
                writer.WriteString("heldDigest", digest);
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"mesh map imported: entries {before} -> {after} ({local.CertificateCount} certificates, {local.RecordCount} records), held digest {digest}");
        return 0;
    }

    private static int MapShow(string[] args, TextWriter stdout)
    {
        var reader = new MeshCliOptionReader(args);
        string dir = RequiredPositional(reader, "mesh map show DIR");
        bool json = false;
        while (reader.Next(out string option, out string? inline))
        {
            switch (option)
            {
                case "--json": MeshCliOptionReader.RequireFlag(option, inline); json = true; break;
                default: throw UnexpectedOption(option);
            }
        }
        string fullDirectory = Path.GetFullPath(dir);
        MeshMap map = MeshCli.LoadMap(fullDirectory);
        string digest = MeshCli.LowerHex(map.ComputeHeldDigest());
        if (json)
        {
            MeshCli.WriteJson(stdout, writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("schema", "tsubasa-sharp.mesh.map.show");
                writer.WriteNumber("v", MeshCli.SchemaVersion);
                writer.WriteBoolean("ok", true);
                writer.WriteString("heldDigest", digest);
                writer.WriteNumber("count", map.Count);
                writer.WriteNumber("certificates", map.CertificateCount);
                writer.WriteNumber("records", map.RecordCount);
                writer.WriteStartArray("entries");
                foreach (MeshListEntry entry in map.Entries)
                {
                    writer.WriteStartObject();
                    writer.WriteString("nodeId", entry.Node.ToString());
                    writer.WriteString("by", entry.By.ToString());
                    writer.WriteString("kind", entry.By == NodeId.AllOnes ? "record" : "certificate");
                    writer.WriteNumber("number", entry.Number);
                    writer.WriteString("check", entry.Check.ToString("x8", CultureInfo.InvariantCulture));
                    if (entry.By != NodeId.AllOnes && map.TryGetCertificate(entry.Node, entry.By, out MeshCertificate? certificate) && certificate is not null)
                    {
                        writer.WriteString("name", certificate.Name);
                        writer.WriteNumber("rank", certificate.Rank);
                        writer.WriteString("rights", MeshCli.FormatRights(certificate.Rights));
                        writer.WriteBoolean("invitation", certificate.IsInvitation);
                        writer.WriteBoolean("gone", certificate.IsGone);
                    }
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
                writer.WriteEndObject();
            });
            return 0;
        }
        stdout.WriteLine($"mesh map: {map.Count} entries ({map.CertificateCount} certificates, {map.RecordCount} records), held digest {digest}");
        foreach (MeshListEntry entry in map.Entries)
        {
            string kind = entry.By == NodeId.AllOnes ? "record" : "certificate";
            string extra = string.Empty;
            if (entry.By != NodeId.AllOnes && map.TryGetCertificate(entry.Node, entry.By, out MeshCertificate? certificate) && certificate is not null)
                extra = $" name={certificate.Name} rank={certificate.Rank.ToString(CultureInfo.InvariantCulture)} rights={MeshCli.FormatRights(certificate.Rights)}";
            stdout.WriteLine($"  {kind,-11} node={entry.Node} by={entry.By} number={entry.Number.ToString(CultureInfo.InvariantCulture)} check={entry.Check.ToString("x8", CultureInfo.InvariantCulture)}{extra}");
        }
        return 0;
    }
}
