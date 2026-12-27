using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Cli;

namespace TsubasaSharp.Mesh.Tests;

public sealed class CliMeshTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tsubasa-mesh-cli-tests", Guid.NewGuid().ToString("N"));

    public CliMeshTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private string PathIn(string name) => Path.Combine(_root, name);

    private sealed record CliResult(int ExitCode, string Stdout, string Stderr);

    private static CliResult Mesh(params string[] args)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        int exit = MeshCommand.Run(args, stdout, stderr);
        return new CliResult(exit, stdout.ToString(), stderr.ToString());
    }

    private static JsonDocument Ok(CliResult result)
    {
        Assert.True(result.ExitCode == 0, "exit " + result.ExitCode + "; stderr: " + result.Stderr + "; stdout: " + result.Stdout);
        return JsonDocument.Parse(result.Stdout);
    }

    private static void JsonError(CliResult result, int exitCode, string code)
    {
        Assert.True(result.ExitCode == exitCode, "exit " + result.ExitCode + "; stderr: " + result.Stderr + "; stdout: " + result.Stdout);
        using var document = JsonDocument.Parse(result.Stdout);
        JsonElement root = document.RootElement;
        Assert.Equal("tsubasa-sharp.mesh.error", root.GetProperty("schema").GetString());
        Assert.Equal(1, root.GetProperty("v").GetInt32());
        Assert.False(root.GetProperty("ok").GetBoolean());
        Assert.Equal(code, root.GetProperty("code").GetString());
        Assert.True(root.GetProperty("message").GetString()!.Length > 0);
    }

    private static void UsageError(CliResult result)
    {
        Assert.True(result.ExitCode == 2, "exit " + result.ExitCode + "; stderr: " + result.Stderr + "; stdout: " + result.Stdout);
        Assert.Contains("tsubasa-sharp: ", result.Stderr);
        Assert.Contains("Try 'tsubasa-sharp mesh --help'.", result.Stderr);
        Assert.Equal(string.Empty, result.Stdout);
    }

    private static string Str(JsonElement parent, string name) => parent.GetProperty(name).GetString()!;
    private static bool Flag(JsonElement parent, string name) => parent.GetProperty(name).GetBoolean();
    private static uint Num(JsonElement parent, string name) => parent.GetProperty(name).GetUInt32();

    [Fact]
    public void Help_GeneralHelp_AndUsageErrors_DescribeOnlyTheOfflineScope()
    {
        var help = new StringWriter();
        MeshCommand.WriteHelp(help);
        string text = help.ToString();
        Assert.Contains("Usage: tsubasa-sharp mesh <command> [options]", text);
        Assert.Contains("No network, hole punching,", text);
        Assert.Contains("mesh init DIR", text);
        Assert.Contains("mesh identity DIR", text);
        Assert.Contains("mesh invite DIR", text);
        Assert.Contains("mesh join DIR", text);
        Assert.Contains("mesh record set DIR", text);
        Assert.Contains("mesh map export DIR", text);
        Assert.Contains("mesh share grant DIR", text);
        Assert.Contains("SECRET OUTPUT", text);
        Assert.Contains("Exit codes: 0 success", text);
        Assert.Contains("Not implemented here: peer sessions", text);
        Assert.Contains("--json never contains the owner token", text);

        var general = new StringWriter();
        CommandLine.WriteGeneral(general);
        Assert.Contains("tsubasa-sharp mesh <init", general.ToString());

        CliResult none = Mesh();
        Assert.Equal(2, none.ExitCode);
        Assert.Equal(string.Empty, none.Stdout);
        Assert.Contains("requires a subcommand", none.Stderr);

        CliResult unknown = Mesh("frobnicate");
        Assert.Equal(2, unknown.ExitCode);
        Assert.Contains("unknown mesh subcommand", unknown.Stderr);
        Assert.Equal(string.Empty, unknown.Stdout);

        UsageError(Mesh("init", "--name", "root"));
        UsageError(Mesh("share"));
        UsageError(Mesh("record"));
        UsageError(Mesh("status", PathIn("missing"), "--bogus"));
    }

    [Fact]
    public void Init_Identity_Members_AndRecordCommands_WorkEndToEnd()
    {
        string dir = PathIn("owner");
        string tokenFile = PathIn("owner.token.export");
        CliResult init = Mesh("init", dir, "--name", "root", "--owner-token-out", tokenFile, "--json");
        string nodeId;
        string ownerHex;
        using (JsonDocument document = Ok(init))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.init", Str(root, "schema"));
            Assert.True(Flag(root, "ok"));
            Assert.False(Flag(root, "containsSecret"));
            Assert.False(Flag(root, "ownerTokenEmitted"));
            Assert.Equal(Path.GetFullPath(tokenFile), Str(root, "ownerTokenFile"));
            Assert.Equal("root", Str(root, "name"));
            Assert.Equal(1u, Num(root, "rank"));
            Assert.Equal(63u, Num(root, "rightsBits"));
            Assert.Equal(2, root.GetProperty("mapEntries").GetInt32());
            nodeId = Str(root, "nodeId");
            ownerHex = Str(root, "ownerPublicKey");
            Assert.Equal(16, nodeId.Length);
            Assert.Equal(64, ownerHex.Length);
            Assert.Equal(64, Str(root, "x25519PublicKey").Length);
            Assert.Equal(64, Str(root, "ed25519PublicKey").Length);
        }
        Assert.False(init.Stdout.Contains("tsubasa-owner:", StringComparison.Ordinal));
        Assert.False(init.Stderr.Contains("tsubasa-owner:", StringComparison.Ordinal));
        Assert.True(File.Exists(tokenFile));
        Assert.True(MeshFileStore.IsOwnerOnlyFile(tokenFile));
        Assert.StartsWith("tsubasa-owner:", File.ReadAllText(tokenFile));
        foreach (string name in new[] { MeshFileStore.OwnerTokenFileName, MeshFileStore.OwnerPublicKeyFileName, MeshFileStore.NodeSeedFileName, MeshFileStore.MapFileName })
        {
            string path = Path.Combine(dir, name);
            Assert.True(File.Exists(path), name);
            Assert.True(MeshFileStore.IsOwnerOnlyFile(path), name);
        }
        Assert.False(File.Exists(Path.Combine(dir, MeshShareFile.FileName)));

        CliResult secondInit = Mesh("init", dir, "--name", "again", "--json");
        JsonError(secondInit, 1, "E_MESH_ALREADY_INITIALIZED");

        CliResult identity = Mesh("identity", dir, "--json");
        using (JsonDocument document = Ok(identity))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.identity", Str(root, "schema"));
            Assert.Equal(nodeId, Str(root, "nodeId"));
            Assert.Equal(ownerHex, Str(root, "ownerPublicKey"));
            Assert.True(Flag(root, "ownerTokenPresent"));
            Assert.False(Flag(root, "containsSecret"));
            JsonElement files = root.GetProperty("stateFiles");
            foreach (string name in new[] { MeshFileStore.OwnerTokenFileName, MeshFileStore.OwnerPublicKeyFileName, MeshFileStore.NodeSeedFileName, MeshFileStore.MapFileName })
            {
                Assert.True(Flag(files.GetProperty(name), "present"), name);
                Assert.True(Flag(files.GetProperty(name), "ownerOnly"), name);
            }
            Assert.False(Flag(files.GetProperty(MeshShareFile.FileName), "present"));
        }

        CliResult status = Mesh("status", dir, "--now", "1700000000", "--json");
        using (JsonDocument document = Ok(status))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.status", Str(root, "schema"));
            Assert.True(Flag(root, "localPresent"));
            Assert.Equal("root", Str(root.GetProperty("local"), "name"));
            Assert.Equal(nodeId, Str(root.GetProperty("local"), "nodeId"));
            Assert.Equal(1u, Num(root.GetProperty("local"), "rank"));
            Assert.Equal(2, root.GetProperty("memberCount").GetInt32());
            Assert.Equal(1, root.GetProperty("keptRecordCount").GetInt32());
            Assert.Equal(2, root.GetProperty("heldEntryCount").GetInt32());
            Assert.Equal(16, Str(root, "heldDigest").Length);
            Assert.Equal(0, root.GetProperty("invitationCount").GetInt32());
            Assert.Equal(1u, Num(root, "localRecordVersion"));
        }

        CliResult members = Mesh("members", dir, "--now", "1700000000", "--json");
        using (JsonDocument document = Ok(members))
        {
            JsonElement root = document.RootElement;
            Assert.Equal(2, root.GetProperty("count").GetInt32());
            JsonElement owner = root.GetProperty("members")[0];
            Assert.True(Flag(owner, "isOwner"));
            Assert.Equal(0u, Num(owner, "rank"));
            Assert.Equal(63u, Num(owner, "rightsBits"));
            JsonElement rootMember = root.GetProperty("members")[1];
            Assert.Equal(nodeId, Str(rootMember, "nodeId"));
            Assert.Equal("root", Str(rootMember, "name"));
            Assert.False(Flag(rootMember, "isOwner"));
        }

        CliResult firstShow = Mesh("record", "show", dir, "--json");
        using (JsonDocument document = Ok(firstShow))
        {
            JsonElement record = document.RootElement.GetProperty("record");
            Assert.Equal(1u, Num(record, "version"));
            Assert.Equal(0, record.GetProperty("endpoints").GetArrayLength());
            Assert.Equal(string.Empty, Str(record, "runs"));
        }

        CliResult set2 = Mesh("record", "set", dir, "--version", "2", "--endpoint", "203.0.113.9:51820/1",
            "--neighbor", "0102030405060708:123:4:90:1", "--wanted", "0102030405060708", "--runs", "0102", "--now", "1700000001", "--json");
        using (JsonDocument document = Ok(set2))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.record.set", Str(root, "schema"));
            JsonElement record = root.GetProperty("record");
            Assert.Equal(2u, Num(record, "version"));
            Assert.Equal("0102", Str(record, "runs"));
            Assert.Equal(string.Empty, Str(record, "extensions"));
            JsonElement endpoint = record.GetProperty("endpoints")[0];
            Assert.Equal("203.0.113.9", Str(endpoint, "address"));
            Assert.Equal(51820, endpoint.GetProperty("port").GetInt32());
            Assert.Equal(1, endpoint.GetProperty("seen").GetInt32());
            JsonElement neighbor = record.GetProperty("neighbors")[0];
            Assert.Equal("0102030405060708", Str(neighbor, "nodeId"));
            Assert.Equal(123, neighbor.GetProperty("roundTrip").GetInt32());
            Assert.Equal(4, neighbor.GetProperty("loss").GetInt32());
            Assert.Equal(90, neighbor.GetProperty("rate").GetInt32());
            Assert.Equal(1, neighbor.GetProperty("via").GetInt32());
            Assert.Equal("0102030405060708", record.GetProperty("wanted")[0].GetString());
        }

        CliResult set3 = Mesh("record", "set", dir, "--runs", "aabb", "--json");
        using (JsonDocument document = Ok(set3))
        {
            JsonElement record = document.RootElement.GetProperty("record");
            Assert.Equal(3u, Num(record, "version"));
            Assert.Equal("aabb", Str(record, "runs"));
            Assert.Equal(1, record.GetProperty("endpoints").GetArrayLength());
            Assert.Equal(1, record.GetProperty("neighbors").GetArrayLength());
            Assert.Equal(1, record.GetProperty("wanted").GetArrayLength());
        }

        CliResult set4 = Mesh("record", "set", dir, "--clear-wanted", "--json");
        using (JsonDocument document = Ok(set4))
        {
            JsonElement record = document.RootElement.GetProperty("record");
            Assert.Equal(4u, Num(record, "version"));
            Assert.Equal(0, record.GetProperty("wanted").GetArrayLength());
            Assert.Equal(1, record.GetProperty("endpoints").GetArrayLength());
            Assert.Equal(1, record.GetProperty("neighbors").GetArrayLength());
            Assert.Equal("aabb", Str(record, "runs"));
        }

        JsonError(Mesh("record", "set", dir, "--version", "4", "--json"), 1, "E_MESH_RECORD_VERSION");
        CliResult staleShow = Mesh("record", "show", dir, "--json");
        using (JsonDocument document = Ok(staleShow))
        {
            Assert.Equal(4u, Num(document.RootElement.GetProperty("record"), "version"));
        }
        CliResult textShow = Mesh("record", "show", dir);
        Assert.Equal(0, textShow.ExitCode);
        Assert.Contains("record node=" + nodeId + " version=4", textShow.Stdout);

        using (JsonDocument document = Ok(Mesh("status", dir, "--now", "1700000002", "--json")))
        {
            Assert.Equal(4u, Num(document.RootElement, "localRecordVersion"));
        }

        UsageError(Mesh("record", "set", dir, "--endpoint", "203.0.113.9", "--json"));
        UsageError(Mesh("record", "set", dir, "--bogus"));
        UsageError(Mesh("record", "set", dir, "--version", "not-a-number", "--json"));
        UsageError(Mesh("record", "set", dir, "--clear-wanted", "--wanted", "0102030405060708", "--json"));
        JsonError(Mesh("status", PathIn("missing"), "--json"), 1, "E_MESH_STATE");
    }

    [Fact]
    public void OwnerExport_TokenInvite_JoinBootstrap_PendingImport_AndExpiry()
    {
        string dir = PathIn("owner");
        string tokenFile = PathIn("owner-token.export");
        string ownerHex;
        using (JsonDocument document = Ok(Mesh("init", dir, "--name", "root", "--owner-token-out", tokenFile, "--json")))
        {
            ownerHex = Str(document.RootElement, "ownerPublicKey");
        }

        CliResult exported = Mesh("owner", "export", dir, "--out", PathIn("owner-export.token"), "--json");
        using (JsonDocument document = Ok(exported))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.owner.export", Str(root, "schema"));
            Assert.False(Flag(root, "containsSecret"));
            Assert.False(Flag(root, "ownerTokenEmitted"));
            Assert.Equal(ownerHex, Str(root, "ownerPublicKey"));
            Assert.Equal(Path.GetFullPath(PathIn("owner-export.token")), Str(root, "ownerTokenFile"));
        }
        Assert.False(exported.Stdout.Contains("tsubasa-owner:", StringComparison.Ordinal));
        Assert.True(MeshFileStore.IsOwnerOnlyFile(PathIn("owner-export.token")));
        Assert.Equal(File.ReadAllText(tokenFile), File.ReadAllText(PathIn("owner-export.token")));

        UsageError(Mesh("owner", "export", dir, "--json"));
        CliResult textToken = Mesh("owner", "export", dir);
        Assert.Equal(0, textToken.ExitCode);
        string tokenText = textToken.Stdout.Trim();
        Assert.StartsWith("tsubasa-owner:", tokenText);
        using (MeshOwnerKeyPair parsedOwner = MeshOwnerToken.Parse(tokenText))
        {
            Assert.Equal(ownerHex, Convert.ToHexString(parsedOwner.PublicKey).ToLowerInvariant());
        }

        string inviteFile = PathIn("invite.line");
        CliResult invite = Mesh("invite", dir, "--owner-token-file", tokenFile, "--can", "own", "--serial", "1700000000",
            "--now", "1700000000", "--line-out", inviteFile, "--json");
        string invitationId;
        using (JsonDocument document = Ok(invite))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.invite", Str(root, "schema"));
            Assert.False(Flag(root, "containsSecret"));
            Assert.False(Flag(root, "invitationLineEmitted"));
            Assert.Equal(Path.GetFullPath(inviteFile), Str(root, "invitationLineFile"));
            Assert.Equal("owner", Str(root, "signer"));
            Assert.True(Flag(root, "ownerSigned"));
            Assert.Equal(1u, Num(root, "rank"));
            Assert.Equal(60u, Num(root, "givesBits"));
            Assert.Equal("open+leave+manage+admit", Str(root, "gives"));
            Assert.Equal(1700000000u, Num(root, "serial"));
            Assert.Equal(1700086400u, Num(root, "expiresAt"));
            invitationId = Str(root, "invitationId");
        }
        Assert.False(invite.Stdout.Contains("tsubasa-join:", StringComparison.Ordinal));
        Assert.True(MeshFileStore.IsOwnerOnlyFile(inviteFile));
        string lineText = File.ReadAllText(inviteFile).Trim();
        Assert.StartsWith("tsubasa-join:", lineText);
        Assert.False(invite.Stdout.Contains(lineText, StringComparison.Ordinal));
        MeshInvitation invitation = MeshInvitation.ParseLine(lineText);
        Assert.Equal(invitationId, invitation.InvitationId.ToString());
        Assert.Equal(1u, invitation.Rank);
        Assert.Empty(invitation.Nodes);
        Assert.False(invite.Stdout.Contains(Convert.ToHexString(invitation.Secret), StringComparison.OrdinalIgnoreCase));
        Assert.False(invite.Stdout.Contains(Convert.ToBase64String(invitation.Secret), StringComparison.Ordinal));
        CryptographicOperations.ZeroMemory(invitation.Secret);

        string mapFile = PathIn("export.bin");
        CliResult mapExport = Mesh("map", "export", dir, "--out", mapFile, "--json");
        using (JsonDocument document = Ok(mapExport))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.map.export", Str(root, "schema"));
            Assert.Equal(3, root.GetProperty("entries").GetInt32());
            Assert.Equal(2, root.GetProperty("certificates").GetInt32());
            Assert.Equal(1, root.GetProperty("records").GetInt32());
            Assert.Equal(Path.GetFullPath(mapFile), Str(root, "file"));
        }
        Assert.True(MeshFileStore.IsOwnerOnlyFile(mapFile));

        CliResult mapShow = Mesh("map", "show", dir, "--json");
        using (JsonDocument document = Ok(mapShow))
        {
            JsonElement root = document.RootElement;
            Assert.Equal(3, root.GetProperty("count").GetInt32());
            JsonElement invitationEntry = root.GetProperty("entries").EnumerateArray().Single(e => Str(e, "nodeId") == invitationId);
            Assert.True(Flag(invitationEntry, "invitation"));
            Assert.False(Flag(invitationEntry, "gone"));
            Assert.Equal("certificate", Str(invitationEntry, "kind"));
            Assert.Equal(1700000000u, Num(invitationEntry, "number"));
            Assert.Equal("0000000000000000", Str(invitationEntry, "by"));
            Assert.Contains("invitation", Str(invitationEntry, "rights"));
        }

        string laptopDir = PathIn("laptop");
        CliResult join = Mesh("join", laptopDir, "--name", "laptop", "--line-file", inviteFile, "--map", mapFile,
            "--serial", "1700000010", "--now", "1700000010", "--json");
        string laptopNodeId;
        using (JsonDocument document = Ok(join))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.join", Str(root, "schema"));
            Assert.Equal(invitationId, Str(root, "invitationId"));
            Assert.Equal(ownerHex, Str(root, "ownerPublicKey"));
            Assert.Equal(2u, Num(root, "rank"));
            Assert.Equal(1700000010u, Num(root, "serial"));
            Assert.True(Flag(root, "bootstrapMapApplied"));
            Assert.False(Flag(root, "pendingInvitationCertificate"));
            laptopNodeId = Str(root, "nodeId");
        }
        Assert.True(File.Exists(Path.Combine(laptopDir, MeshFileStore.OwnerPublicKeyFileName)));
        Assert.True(File.Exists(Path.Combine(laptopDir, MeshFileStore.NodeSeedFileName)));
        Assert.True(File.Exists(Path.Combine(laptopDir, MeshFileStore.MapFileName)));
        Assert.False(File.Exists(Path.Combine(laptopDir, MeshFileStore.OwnerTokenFileName)));

        CliResult laptopStatus = Mesh("status", laptopDir, "--now", "1700000020", "--json");
        using (JsonDocument document = Ok(laptopStatus))
        {
            JsonElement root = document.RootElement;
            Assert.True(Flag(root, "localPresent"));
            JsonElement local = root.GetProperty("local");
            Assert.Equal("laptop", Str(local, "name"));
            Assert.Equal(laptopNodeId, Str(local, "nodeId"));
            Assert.Equal(2u, Num(local, "rank"));
            Assert.Equal(60u, Num(local, "rightsBits"));
            Assert.True(Flag(local, "invitationDerived"));
            Assert.Equal(invitationId, Str(local, "heldBy"));
            Assert.Equal(3, root.GetProperty("memberCount").GetInt32());
            Assert.Equal(1, root.GetProperty("keptRecordCount").GetInt32());
            Assert.Equal(4, root.GetProperty("heldEntryCount").GetInt32());
            Assert.Equal(3, root.GetProperty("mapCertificateCount").GetInt32());
            Assert.Equal(1, root.GetProperty("mapRecordCount").GetInt32());
        }
        JsonError(Mesh("record", "set", laptopDir, "--endpoint", "192.0.2.5:5000", "--json"), 1, "E_MESH_NOT_MEMBER");

        CliResult laptopMembers = Mesh("members", laptopDir, "--now", "1700000020", "--json");
        using (JsonDocument document = Ok(laptopMembers))
        {
            JsonElement root = document.RootElement;
            Assert.Equal(3, root.GetProperty("count").GetInt32());
            JsonElement last = root.GetProperty("members")[2];
            Assert.Equal("laptop", Str(last, "name"));
            Assert.Equal(2u, Num(last, "rank"));
            Assert.True(Flag(last, "invitationDerived"));
            Assert.Equal(invitationId, Str(last, "heldBy"));
            Assert.Equal(60u, Num(last, "rightsBits"));
            Assert.Contains("+leave+manage+admit", Str(last, "rights"));
        }

        string pendingDir = PathIn("laptop2");
        CliResult pendingJoin = Mesh("join", pendingDir, "--name", "laptop2", "--line-file", inviteFile,
            "--serial", "1700000011", "--now", "1700000011", "--json");
        using (JsonDocument document = Ok(pendingJoin))
        {
            JsonElement root = document.RootElement;
            Assert.False(Flag(root, "bootstrapMapApplied"));
            Assert.True(Flag(root, "pendingInvitationCertificate"));
            Assert.Equal(invitationId, Str(root, "invitationId"));
        }
        using (JsonDocument document = Ok(Mesh("status", pendingDir, "--now", "1700000020", "--json")))
        {
            JsonElement root = document.RootElement;
            Assert.False(Flag(root, "localPresent"));
            Assert.Equal(JsonValueKind.Null, root.GetProperty("local").ValueKind);
            Assert.Equal(1, root.GetProperty("memberCount").GetInt32());
            Assert.Equal(1, root.GetProperty("mapCertificateCount").GetInt32());
        }
        CliResult imported = Mesh("map", "import", pendingDir, "--file", mapFile, "--json");
        using (JsonDocument document = Ok(imported))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.map.import", Str(root, "schema"));
            Assert.Equal(1, root.GetProperty("entriesBefore").GetInt32());
            Assert.Equal(3, root.GetProperty("addedOrReplaced").GetInt32());
            Assert.Equal(4, root.GetProperty("entries").GetInt32());
            Assert.Equal(3, root.GetProperty("certificates").GetInt32());
            Assert.Equal(1, root.GetProperty("records").GetInt32());
            Assert.Equal(16, Str(root, "heldDigest").Length);
        }
        using (JsonDocument document = Ok(Mesh("status", pendingDir, "--now", "1700000020", "--json")))
        {
            JsonElement root = document.RootElement;
            Assert.True(Flag(root, "localPresent"));
            Assert.Equal("laptop2", Str(root.GetProperty("local"), "name"));
            Assert.True(Flag(root.GetProperty("local"), "invitationDerived"));
            Assert.Equal(2u, Num(root.GetProperty("local"), "rank"));
            Assert.Equal(3, root.GetProperty("memberCount").GetInt32());
        }

        string otherDir = PathIn("other");
        using (JsonDocument document = Ok(Mesh("init", otherDir, "--name", "other", "--json")))
        {
            Assert.NotEqual(ownerHex, Str(document.RootElement, "ownerPublicKey"));
        }
        CliResult otherExport = Mesh("map", "export", otherDir, "--out", PathIn("other.bin"), "--json");
        using (JsonDocument document = Ok(otherExport))
        {
            Assert.Equal(2, document.RootElement.GetProperty("entries").GetInt32());
        }
        string wrongBootDir = PathIn("wrong-boot");
        CliResult wrongBootstrap = Mesh("join", wrongBootDir, "--name", "stranger", "--line-file", inviteFile,
            "--map", PathIn("other.bin"), "--serial", "1700000012", "--now", "1700000012", "--json");
        JsonError(wrongBootstrap, 1, "E_MESH_INVITATION");
        Assert.False(Directory.Exists(wrongBootDir));

        CliResult expired = Mesh("join", PathIn("expired"), "--name", "late", "--line-file", inviteFile,
            "--map", mapFile, "--serial", "1700000010", "--now", "1700086400", "--json");
        JsonError(expired, 1, "E_MESH_INVITATION");
        Assert.False(Directory.Exists(PathIn("expired")));

        File.WriteAllBytes(PathIn("garbage.bin"), new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9 });
        JsonError(Mesh("map", "import", pendingDir, "--file", PathIn("garbage.bin"), "--json"), 1, "E_MESH_FORMAT");
        JsonError(Mesh("map", "import", pendingDir, "--file", PathIn("missing.bin"), "--json"), 1, "E_MESH_IO");
        UsageError(Mesh("map", "import", pendingDir, "--file", mapFile, "--now", "1700000020", "--json"));
    }

    [Fact]
    public void Invite_Commands_EnforceRights_AndMemberSignedInvitationBootstraps()
    {
        string dir = PathIn("owner");
        string nodeId;
        using (JsonDocument document = Ok(Mesh("init", dir, "--name", "root", "--json")))
        {
            nodeId = Str(document.RootElement, "nodeId");
        }

        string memberLine = PathIn("member-invite.line");
        CliResult memberInvite = Mesh("invite", dir, "--can", "own", "--serial", "1700000000", "--now", "1700000000",
            "--line-out", memberLine, "--json");
        string invitationId;
        using (JsonDocument document = Ok(memberInvite))
        {
            JsonElement root = document.RootElement;
            Assert.False(Flag(root, "ownerSigned"));
            Assert.Equal(nodeId, Str(root, "signer"));
            Assert.Equal(2u, Num(root, "rank"));
            Assert.Equal(60u, Num(root, "givesBits"));
            Assert.Equal(1700086400u, Num(root, "expiresAt"));
            invitationId = Str(root, "invitationId");
        }
        Assert.False(memberInvite.Stdout.Contains("tsubasa-join:", StringComparison.Ordinal));
        MeshInvitation parsedMember = MeshInvitation.ParseLine(File.ReadAllText(memberLine).Trim());
        Assert.Equal(invitationId, parsedMember.InvitationId.ToString());
        Assert.Equal(2u, parsedMember.Rank);
        Assert.Single(parsedMember.Nodes);
        Assert.Equal(nodeId, parsedMember.Nodes[0].Node.ToString());
        Assert.True(parsedMember.Nodes[0].IsSignerEntry);
        Assert.True(parsedMember.Nodes[0].Address.IsEmpty);
        Assert.Equal(0, parsedMember.Nodes[0].Port);
        CryptographicOperations.ZeroMemory(parsedMember.Secret);

        CliResult memberExport = Mesh("map", "export", dir, "--out", PathIn("member-map.bin"), "--json");
        using (JsonDocument document = Ok(memberExport))
        {
            JsonElement root = document.RootElement;
            Assert.Equal(3, root.GetProperty("entries").GetInt32());
            Assert.Equal(2, root.GetProperty("certificates").GetInt32());
            Assert.Equal(1, root.GetProperty("records").GetInt32());
        }
        string kidDir = PathIn("kid");
        CliResult join = Mesh("join", kidDir, "--name", "kid", "--line-file", memberLine, "--map", PathIn("member-map.bin"),
            "--serial", "1700000010", "--now", "1700000010", "--json");
        using (JsonDocument document = Ok(join))
        {
            JsonElement root = document.RootElement;
            Assert.True(Flag(root, "bootstrapMapApplied"));
            Assert.False(Flag(root, "pendingInvitationCertificate"));
            Assert.Equal(invitationId, Str(root, "invitationId"));
            Assert.Equal(3u, Num(root, "rank"));
        }
        using (JsonDocument document = Ok(Mesh("status", kidDir, "--now", "1700000020", "--json")))
        {
            JsonElement root = document.RootElement;
            Assert.True(Flag(root, "localPresent"));
            JsonElement local = root.GetProperty("local");
            Assert.True(Flag(local, "invitationDerived"));
            Assert.Equal(3u, Num(local, "rank"));
            Assert.Equal(60u, Num(local, "rightsBits"));
            Assert.Equal(3, root.GetProperty("memberCount").GetInt32());
        }

        UsageError(Mesh("invite", dir, "--owner", "--owner-token-file", PathIn("unused.token"), "--json"));
        UsageError(Mesh("invite", dir, "--can", "superuser"));
        UsageError(Mesh("invite", dir, "--rank", "1", "--serial", "1700000000", "--now", "1700000000", "--json"));
        UsageError(Mesh("invite", dir, "--owner", "--rank", "0", "--json"));
        UsageError(Mesh("invite", dir, "--owner", "--owner-token", "garbage", "--json"));

        string ownerDir = PathIn("owner-token");
        string tokenFile = PathIn("owner-token.export");
        using (JsonDocument document = Ok(Mesh("init", ownerDir, "--name", "root2", "--owner-token-out", tokenFile, "--json")))
        {
            Assert.True(Flag(document.RootElement, "ok"));
        }
        string ownerInviteLine = PathIn("owner-invite.line");
        CliResult ownerInvite = Mesh("invite", ownerDir, "--owner-token-file", tokenFile, "--can", "own", "--rank", "3",
            "--serial", "1700000000", "--now", "1700000000", "--line-out", ownerInviteLine, "--json");
        string ownerInvitationId;
        using (JsonDocument document = Ok(ownerInvite))
        {
            JsonElement root = document.RootElement;
            Assert.True(Flag(root, "ownerSigned"));
            Assert.Equal("owner", Str(root, "signer"));
            Assert.Equal(3u, Num(root, "rank"));
            Assert.Equal(60u, Num(root, "givesBits"));
            ownerInvitationId = Str(root, "invitationId");
        }
        MeshInvitation parsedOwner = MeshInvitation.ParseLine(File.ReadAllText(ownerInviteLine).Trim());
        Assert.Equal(3u, parsedOwner.Rank);
        Assert.Empty(parsedOwner.Nodes);
        Assert.Equal(ownerInvitationId, parsedOwner.InvitationId.ToString());
        CryptographicOperations.ZeroMemory(parsedOwner.Secret);
        using (JsonDocument document = Ok(Mesh("map", "export", ownerDir, "--out", PathIn("owner-map.bin"), "--json")))
        {
            Assert.Equal(3, document.RootElement.GetProperty("entries").GetInt32());
        }
        string topDir = PathIn("top");
        CliResult topJoin = Mesh("join", topDir, "--name", "top", "--line-file", ownerInviteLine, "--map", PathIn("owner-map.bin"),
            "--serial", "1700000011", "--now", "1700000011", "--json");
        using (JsonDocument document = Ok(topJoin))
        {
            Assert.Equal(ownerInvitationId, Str(document.RootElement, "invitationId"));
            Assert.Equal(4u, Num(document.RootElement, "rank"));
            Assert.False(Flag(document.RootElement, "pendingInvitationCertificate"));
        }

        using (MeshOwnerKeyPair owner = Fixtures.Owner(0x31))
        using (MeshNodeIdentity limited = Fixtures.Node(0x41))
        using (MeshNodeIdentity noAdmit = Fixtures.Node(0x42))
        {
            string limitedDir = PathIn("limited");
            string noAdmitDir = PathIn("no-admit");
            var limitedMap = new MeshMap();
            limitedMap.AddCertificate(Fixtures.OwnerCert(owner, limited, rank: 1, serial: 1, rights: MeshRights.Open | MeshRights.Admit | MeshRights.Manage, name: "limited"));
            limitedMap.AddRecord(Fixtures.Record(limited, owner));
            MeshFileStore.SaveOwnerPublicKey(limitedDir, owner.PublicKey);
            MeshFileStore.SaveNode(limitedDir, limited);
            MeshFileStore.SaveMap(limitedDir, limitedMap);
            var noAdmitMap = new MeshMap();
            noAdmitMap.AddCertificate(Fixtures.OwnerCert(owner, noAdmit, rank: 1, serial: 1, rights: MeshRights.Open | MeshRights.Manage, name: "noadmit"));
            noAdmitMap.AddRecord(Fixtures.Record(noAdmit, owner));
            MeshFileStore.SaveOwnerPublicKey(noAdmitDir, owner.PublicKey);
            MeshFileStore.SaveNode(noAdmitDir, noAdmit);
            MeshFileStore.SaveMap(noAdmitDir, noAdmitMap);

            JsonError(Mesh("invite", limitedDir, "--can", "own", "--serial", "1700000000", "--now", "1700000000", "--json"), 1, "E_MESH_FORBIDDEN");
            JsonError(Mesh("invite", noAdmitDir, "--can", "own", "--serial", "1700000000", "--now", "1700000000", "--json"), 1, "E_MESH_FORBIDDEN");
            CliResult allowed = Mesh("invite", limitedDir, "--can", "admit", "--serial", "1700000000", "--now", "1700000000",
                "--line-out", PathIn("limited.line"), "--json");
            using (JsonDocument document = Ok(allowed))
            {
                JsonElement root = document.RootElement;
                Assert.False(Flag(root, "ownerSigned"));
                Assert.Equal(limited.NodeId.ToString(), Str(root, "signer"));
                Assert.Equal(2u, Num(root, "rank"));
                Assert.Equal(32u, Num(root, "givesBits"));
                Assert.Equal("admit", Str(root, "gives"));
            }
            CliResult freeExit = Mesh("invite", limitedDir, "--can", "exit", "--serial", "1700000000", "--now", "1700000000",
                "--line-out", PathIn("limited-exit.line"), "--json");
            using (JsonDocument document = Ok(freeExit))
            {
                Assert.Equal(2u, Num(document.RootElement, "givesBits"));
                Assert.Equal(2u, Num(document.RootElement, "rank"));
            }
            JsonError(Mesh("invite", noAdmitDir, "--owner", "--json"), 1, "E_MESH_OWNER_KEY");
        }
    }

    [Fact]
    public void ShareCommands_GrantListRevoke_KeepSecretsOutOfJson_AndEnforceOwnership()
    {
        string dir = PathIn("share-owner");
        using (JsonDocument document = Ok(Mesh("init", dir, "--name", "root", "--json")))
        {
            Assert.True(Flag(document.RootElement, "ok"));
        }

        CliResult g1 = Mesh("share", "grant", dir, "root:8096", "--serial", "1700000100", "--lifetime", "3600", "--now", "1700000100", "--json");
        string id1;
        using (JsonDocument document = Ok(g1))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.share.grant", Str(root, "schema"));
            Assert.False(Flag(root, "containsSecret"));
            Assert.False(Flag(root, "shareLineEmitted"));
            Assert.Equal(JsonValueKind.Null, root.GetProperty("shareLineFile").ValueKind);
            Assert.Equal("tcp:8096", Str(root, "target"));
            Assert.Equal("port", Str(root, "targetKind"));
            Assert.Equal("tcp", Str(root, "transport"));
            Assert.Equal(string.Empty, Str(root, "address"));
            Assert.Equal(8096, root.GetProperty("port").GetInt32());
            Assert.Equal(0, root.GetProperty("relays").GetArrayLength());
            Assert.Equal(1700000100u, Num(root, "serial"));
            Assert.Equal(1700003700u, Num(root, "expiresAt"));
            Assert.Equal(3600u, Num(root, "lifetime"));
            id1 = Str(root, "grantId");
            Assert.Equal(64, id1.Length);
        }
        Assert.False(g1.Stdout.Contains("tsubasa-share:", StringComparison.Ordinal));
        string sharesPath = Path.Combine(dir, MeshShareFile.FileName);
        Assert.True(File.Exists(sharesPath));
        Assert.True(MeshFileStore.IsOwnerOnlyFile(sharesPath));
        MeshShareFileContent afterFirst = MeshShareFile.Load(dir);
        Assert.Single(afterFirst.Grants);
        Assert.Equal(id1, afterFirst.Grants[0].Id());

        CliResult g2 = Mesh("share", "grant", dir, "root:udp:53", "--serial", "1700000100", "--lifetime", "3600", "--now", "1700000100", "--json");
        using (JsonDocument document = Ok(g2))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("udp:53", Str(root, "target"));
            Assert.Equal("udp", Str(root, "transport"));
            Assert.Equal(53, root.GetProperty("port").GetInt32());
        }
        CliResult g3 = Mesh("share", "grant", dir, "root:192.168.1.20:80", "--serial", "1700000100", "--lifetime", "3600", "--now", "1700000100", "--json");
        using (JsonDocument document = Ok(g3))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tcp:192.168.1.20:80", Str(root, "target"));
            Assert.Equal("address-port", Str(root, "targetKind"));
            Assert.Equal("tcp", Str(root, "transport"));
            Assert.Equal("192.168.1.20", Str(root, "address"));
            Assert.Equal(80, root.GetProperty("port").GetInt32());
        }
        CliResult g4 = Mesh("share", "grant", dir, "root:*", "--relay", "0102030405060708", "--relay", "1112131415161718",
            "--serial", "1700000100", "--lifetime", "3600", "--now", "1700000100", "--json");
        using (JsonDocument document = Ok(g4))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("*", Str(root, "target"));
            Assert.Equal("exit", Str(root, "targetKind"));
            Assert.Equal("none", Str(root, "transport"));
            Assert.Equal(string.Empty, Str(root, "address"));
            Assert.Equal(0, root.GetProperty("port").GetInt32());
            Assert.Equal(2, root.GetProperty("relays").GetArrayLength());
            Assert.Equal("0102030405060708", root.GetProperty("relays")[0].GetString());
            Assert.Equal("1112131415161718", root.GetProperty("relays")[1].GetString());
        }
        string shareLineFile = PathIn("share.line");
        CliResult g5 = Mesh("share", "grant", dir, "root:udp:9999", "--serial", "1700000100", "--lifetime", "3600", "--now", "1700000100",
            "--line-out", shareLineFile, "--json");
        string id5;
        using (JsonDocument document = Ok(g5))
        {
            JsonElement root = document.RootElement;
            Assert.Equal(Path.GetFullPath(shareLineFile), Str(root, "shareLineFile"));
            Assert.False(Flag(root, "shareLineEmitted"));
            id5 = Str(root, "grantId");
        }
        Assert.False(g5.Stdout.Contains("tsubasa-share:", StringComparison.Ordinal));
        Assert.True(MeshFileStore.IsOwnerOnlyFile(shareLineFile));
        string lineText = File.ReadAllText(shareLineFile).Trim();
        Assert.StartsWith("tsubasa-share:", lineText);
        MeshShareLine parsedLine = MeshShareLine.ParseLine(lineText);
        Assert.Equal(id5, parsedLine.Grant.Id());
        Assert.Equal(id5, MeshShareGrantCodec.Id(parsedLine.Grant));
        Assert.NotEqual(default, parsedLine.GuestNodeId);
        Assert.Equal(9999, parsedLine.Grant.Target.Port);
        Assert.Equal(MeshShareTransport.Udp, parsedLine.Grant.Target.Transport);
        CryptographicOperations.ZeroMemory(parsedLine.Secret);

        CliResult textGrant = Mesh("share", "grant", dir, "root:8096", "--serial", "1700000100", "--lifetime", "3600", "--now", "1700000100");
        Assert.True(textGrant.ExitCode == 0, textGrant.Stderr);
        Assert.Contains("share line (SECRET", textGrant.Stdout);
        string? emitted = textGrant.Stdout.Split('\n').Select(line => line.Trim()).FirstOrDefault(line => line.StartsWith("tsubasa-share:", StringComparison.Ordinal));
        Assert.NotNull(emitted);
        MeshShareLine emittedLine = MeshShareLine.ParseLine(emitted!);
        Assert.Equal(8096, emittedLine.Grant.Target.Port);
        CryptographicOperations.ZeroMemory(emittedLine.Secret);

        CliResult dupRelay = Mesh("share", "grant", dir, "root:udp:53", "--relay", "0102030405060708", "--relay", "0102030405060708",
            "--serial", "1700000100", "--lifetime", "3600", "--now", "1700000100", "--json");
        using (JsonDocument document = Ok(dupRelay))
        {
            Assert.Equal(1, document.RootElement.GetProperty("relays").GetArrayLength());
        }

        CliResult list = Mesh("share", "list", dir, "--now", "1700000200", "--json");
        using (JsonDocument document = Ok(list))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.share.list", Str(root, "schema"));
            Assert.False(Flag(root, "containsSecret"));
            Assert.Equal(1700000200u, Num(root, "now"));
            Assert.False(Flag(root, "activeOnly"));
            Assert.Equal(7, root.GetProperty("total").GetInt32());
            Assert.Equal(7, root.GetProperty("count").GetInt32());
            JsonElement first = root.GetProperty("grants").EnumerateArray().Single(g => Str(g, "grantId") == id1);
            Assert.Equal("active", Str(first, "state"));
            Assert.Equal(8096, first.GetProperty("port").GetInt32());
        }
        Assert.False(list.Stdout.Contains("tsubasa-share:", StringComparison.Ordinal));
        Assert.False(list.Stdout.Contains(File.ReadAllText(shareLineFile).Trim(), StringComparison.Ordinal));

        using (JsonDocument document = Ok(Mesh("share", "list", dir, "--now", "1700003700", "--json")))
        {
            JsonElement root = document.RootElement;
            Assert.Equal(7, root.GetProperty("count").GetInt32());
            Assert.All(root.GetProperty("grants").EnumerateArray(), grant => Assert.Equal("expired", Str(grant, "state")));
        }
        using (JsonDocument document = Ok(Mesh("share", "list", dir, "--now", "1700003700", "--active", "--json")))
        {
            Assert.True(Flag(document.RootElement, "activeOnly"));
            Assert.Equal(0, document.RootElement.GetProperty("count").GetInt32());
            Assert.Equal(7, document.RootElement.GetProperty("total").GetInt32());
        }

        CliResult revoke = Mesh("share", "revoke", dir, id1, "--serial", "1700000180", "--json");
        using (JsonDocument document = Ok(revoke))
        {
            JsonElement root = document.RootElement;
            Assert.Equal("tsubasa-sharp.mesh.share.revoke", Str(root, "schema"));
            Assert.Equal(id1, Str(root, "grantId"));
            Assert.Equal("revoked", Str(root, "state"));
            Assert.False(Flag(root, "containsSecret"));
            Assert.Equal(1700000180u, Num(root, "serial"));
        }
        using (JsonDocument document = Ok(Mesh("share", "list", dir, "--now", "1700000200", "--json")))
        {
            JsonElement root = document.RootElement;
            JsonElement first = root.GetProperty("grants").EnumerateArray().Single(g => Str(g, "grantId") == id1);
            Assert.Equal("revoked", Str(first, "state"));
            Assert.Equal(7, root.GetProperty("count").GetInt32());
        }
        JsonError(Mesh("share", "revoke", dir, new string('0', 64), "--json"), 1, "E_MESH_GRANT");

        string otherDir = PathIn("share-other");
        using (JsonDocument document = Ok(Mesh("init", otherDir, "--name", "other", "--json")))
        {
            Assert.True(Flag(document.RootElement, "ok"));
        }
        File.Copy(sharesPath, Path.Combine(otherDir, MeshShareFile.FileName));
        JsonError(Mesh("share", "revoke", otherDir, id1, "--serial", "1700000190", "--json"), 1, "E_MESH_FORBIDDEN");
        using (JsonDocument document = Ok(Mesh("share", "list", dir, "--now", "1700000200", "--json")))
        {
            Assert.Equal("revoked", Str(document.RootElement.GetProperty("grants").EnumerateArray().Single(g => Str(g, "grantId") == id1), "state"));
        }

        UsageError(Mesh("share", "grant", dir, "root:8096", "--lifetime", "0", "--json"));
        UsageError(Mesh("share", "grant", dir, "root:8096", "--lifetime", "86401", "--json"));
        UsageError(Mesh("share", "grant", dir, "root:8096", "--relay", "0000000000000000", "--json"));
        UsageError(Mesh("share", "grant", dir, "root:8096", "--relay", "0102030405060708", "--relay", "1112131415161718", "--relay", "2122232425262728", "--json"));
        UsageError(Mesh("share", "grant", dir, "root:8096", "--relay", "not-hex", "--json"));
        UsageError(Mesh("share", "grant", dir, "root:0", "--json"));
        UsageError(Mesh("share", "grant", dir, "udp:*", "--json"));
        UsageError(Mesh("share", "grant", dir, "root:port", "--json"));
        UsageError(Mesh("share", "grant", dir, "--json"));
        JsonError(Mesh("share", "grant", dir, "laptop:80", "--json"), 1, "E_MESH_TARGET");
        UsageError(Mesh("share", "grant", dir, "host.example:80", "--json"));
    }
}
