using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using TsubasaSharp.Cli;
using TsubasaSharp.Mesh;
using TsubasaSharp.Transport;
using Xunit;

namespace TsubasaSharp.Protocol.Tests;

/// <summary>Opt-in live mesh runtime over real loopback transport sessions.</summary>
public sealed partial class CliServerProductTests
{
    private sealed class LiveMeshFixture : IDisposable
    {
        public required MeshOwnerKeyPair Owner { get; init; }
        public required MeshNodeIdentity Server { get; init; }
        public required MeshNodeIdentity A { get; init; }
        public required MeshNodeIdentity B { get; init; }
        public required string Directory { get; init; }
        public required ServerConfigFile Config { get; init; }

        public static LiveMeshFixture Create(string parent)
        {
            MeshOwnerKeyPair owner = MeshOwnerKeyPair.Generate();
            MeshNodeIdentity server = MeshNodeIdentity.Generate();
            MeshNodeIdentity a = MeshNodeIdentity.Generate();
            MeshNodeIdentity b = MeshNodeIdentity.Generate();
            try
            {
                string directory = Path.Combine(parent, "mesh-live-" + Guid.NewGuid().ToString("N"));
                MeshFileStore.EnsurePrivateDirectory(directory);
                MeshFileStore.SaveOwnerPublicKey(directory, owner.PublicKey);
                MeshFileStore.SaveNode(directory, server);
                var map = new MeshMap();
                map.AddCertificate(OwnerMeshCert(owner, server, 1, MeshRights.All, "server"));
                map.AddCertificate(OwnerMeshCert(owner, a, 1, MeshRights.All, "a"));
                map.AddCertificate(OwnerMeshCert(owner, b, 1, MeshRights.None, "b"));
                map.AddRecord(SignedMeshRecord(server, owner, 1, new byte[] { 1, 2, 3 }));
                MeshFileStore.SaveMap(directory, map);
                return new LiveMeshFixture
                {
                    Owner = owner,
                    Server = server,
                    A = a,
                    B = b,
                    Directory = directory,
                    Config = LatestTestConfig(listenPort: GetUnusedUdpPort()),
                };
            }
            catch
            {
                owner.Dispose();
                server.Dispose();
                a.Dispose();
                b.Dispose();
                throw;
            }
        }

        public void Dispose()
        {
            Owner.Dispose();
            Server.Dispose();
            A.Dispose();
            B.Dispose();
        }
    }

    private static MeshCertificate OwnerMeshCert(MeshOwnerKeyPair owner, MeshNodeIdentity node, uint serial, MeshRights rights, string name) =>
        MeshCertificateCodec.SignWithOwner(new MeshCertificate
        {
            Rank = 1,
            Serial = serial,
            Rights = rights,
            Ed25519PublicKey = node.Ed25519PublicKey,
            X25519PublicKey = node.X25519PublicKey,
            Name = name,
        }, owner);

    private static MeshRecord SignedMeshRecord(MeshNodeIdentity node, MeshOwnerKeyPair owner, uint version, byte[] runs) =>
        MeshRecordCodec.Sign(new MeshRecord
        {
            Node = node.NodeId,
            Version = version,
            Runs = runs,
        }, node, owner.PublicKey);

    private static TransportOptions MeshClientOptions(LiveMeshFixture fixture, MeshNodeIdentity client)
    {
        byte[] psk = client.DerivePairPsk(fixture.Owner.PublicKey, fixture.Server.NodeId, fixture.Server.X25519PublicKey);
        return RawClientOptions(psk, fixture.Config) with { MeshEnabled = true };
    }

    private static JsonElement LiveMeshStatus(LiveMeshRuntime runtime) => ParseJson(runtime.StatusJson());

    private static JsonElement? LiveMeshPeer(JsonElement status, NodeId node)
    {
        foreach (JsonElement peer in status.GetProperty("peers").EnumerateArray())
            if (peer.GetProperty("nodeId").GetString() == node.ToString()) return peer;
        return null;
    }

    [Fact]
    public void ServeCommand_MeshOption_IsStrictAndDocumented()
    {
        Assert.Null(ServeCommand.Parse(new[] { "--config", "server.json" }).MeshDirectory);
        ServeOptions parsed = ServeCommand.Parse(new[] { "--config", "server.json", "--mesh", "mesh-state" });
        Assert.Equal(Path.GetFullPath("mesh-state"), parsed.MeshDirectory);
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--mesh" }));
        Assert.Throws<CommandLineException>(() => ServeCommand.Parse(new[] { "--config", "server.json", "--mesh", "a", "--mesh", "b" }));
        Assert.Equal(Path.GetFullPath("a"), ServeCommand.Parse(new[] { "--config", "server.json", "--mesh=a" }).MeshDirectory);
        using var help = new StringWriter();
        ServeCommand.WriteHelp(help);
        string text = help.ToString();
        Assert.Contains("[--mesh DIR]", text, StringComparison.Ordinal);
        Assert.Contains("/v1/mesh", text, StringComparison.Ordinal);
        Assert.Contains("metadata-only v1 mesh control seam", text, StringComparison.Ordinal);
        Assert.Contains("does not implement hole punching", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ServeCommand_MissingMeshDirectory_FailsBeforeListening()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig(listenPort: GetUnusedUdpPort());
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "state.json");
        await File.WriteAllTextAsync(configPath, config.Serialize());
        CliResult result = await RunCliAsync(new[]
        {
            "serve", "--config", configPath, "--state-file", statePath, "--mesh", Path.Combine(dir.Path, "missing"), "--firewall", "off",
        });
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("E_MESH_LIVE_LOAD_FAILED", result.Stdout + result.Stderr, StringComparison.Ordinal);
        Assert.False(File.Exists(statePath));
    }

    [Fact]
    public async Task MeshLive_LoopbackExchange_ViaRelay_AndRevocation()
    {
        using var dir = new TempDir();
        using LiveMeshFixture fixture = LiveMeshFixture.Create(dir.Path);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        LiveMeshRuntime runtime = LiveMeshRuntime.Load(fixture.Directory);
        using ServerCredentialSet baseCredentials = ServerCredentialSet.Derive(fixture.Config);
        ServerCredentialSet? overlay = null;
        LatestLayer3Gateway? gateway = null;
        UdpTransportClient? clientA = null;
        UdpTransportClient? clientB = null;
        UdpTransportClient? plain = null;
        try
        {
            IReadOnlyList<TransportPeer> meshPeers = runtime.CreateTransportPeers(baseCredentials.Keyring.Peers);
            Assert.Equal(2, meshPeers.Count);
            overlay = baseCredentials.WithAdditionalPeers(meshPeers);
            gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), fixture.Config, overlay, congestionControl: false, meshEnabled: true);
            runtime.Attach(gateway, baseCredentials);
            await gateway.StartAsync(cts.Token);

            var fieldsA = new ConcurrentQueue<TransportFields>();
            var framesA = new ConcurrentQueue<TransportMeshFrame>();
            clientA = new UdpTransportClient(gateway.LocalEndPoint, MeshClientOptions(fixture, fixture.A));
            clientA.MeshFieldsReceived += fields => fieldsA.Enqueue(fields);
            clientA.MeshFrameReceived += frame => framesA.Enqueue(frame);
            await clientA.StartAsync(cts.Token);
            await WaitUntilCliAsync(() => clientA.IsEstablished && clientA.SupportsMesh, "mesh client A established", 12000);
            uint sessionA = clientA.SessionId;

            await WaitUntilCliAsync(() => fieldsA.Any(fields => fields.Fields.Any(field => field.Tag == MeshWireConstants.HeldFieldTag)),
                "runtime initial held declaration", 12000);
            TransportFields initialFields = fieldsA.First(fields => fields.Fields.Any(field => field.Tag == MeshWireConstants.HeldFieldTag));
            TransportField heldField = initialFields.Fields.First(field => field.Tag == MeshWireConstants.HeldFieldTag);
            Assert.True(MeshHeldDeclaration.TryDecodeValue(heldField.Value, out MeshHeldDeclaration? observedHeld));
            JsonElement initialStatus = LiveMeshStatus(runtime);
            byte[] serverDigest = Convert.FromHexString(initialStatus.GetProperty("heldDigest").GetString()!);
            Assert.Equal(Convert.ToHexString(serverDigest), Convert.ToHexString(observedHeld!.DigestSpan));
            Assert.Equal(initialStatus.GetProperty("heldVersion").GetUInt16(), observedHeld.Version);
            Assert.Equal(initialStatus.GetProperty("heldHalf").GetUInt32(), observedHeld.Half);
            TransportField seenFromField = initialFields.Fields.First(field => field.Tag == MeshWireConstants.SeenFromFieldTag);
            Assert.True(MeshSeenFromDeclaration.TryDecodeValue(seenFromField.Value, out MeshSeenFromDeclaration? seenFrom));
            Assert.Equal(4, seenFrom!.Address.Length);
            Assert.True(seenFrom.Port > 0);
            await WaitUntilCliAsync(() => LiveMeshPeer(LiveMeshStatus(runtime), fixture.A.NodeId) is not null, "runtime authenticates client A", 12000);

            await clientA.SendMeshFieldsAsync(new[]
            {
                new TransportField(MeshWireConstants.HeldFieldTag, new MeshHeldDeclaration(9, serverDigest, 0xA1B2C3D4).EncodeValue()),
            });
            await WaitUntilCliAsync(() =>
            {
                JsonElement? peer = LiveMeshPeer(LiveMeshStatus(runtime), fixture.A.NodeId);
                return peer is not null && peer.Value.GetProperty("heldReceived").GetBoolean() && peer.Value.GetProperty("heldMatch").GetBoolean();
            }, "client A held digest agrees with server");

            plain = new UdpTransportClient(gateway.LocalEndPoint, RawClientOptions(PasswordKeyDerivation.DerivePsk(fixture.Config.Password!), fixture.Config));
            await plain.StartAsync(cts.Token);
            await WaitUntilCliAsync(() => plain.IsEstablished, "plain non-mesh client established", 12000);
            Assert.False(plain.SupportsMesh);
            Assert.False(gateway.IsMeshNegotiated(plain.SessionId));
            await Assert.ThrowsAsync<NotSupportedException>(() => plain.SendMeshFrameAsync(new byte[] { MeshWireConstants.MapFrameType, 0, 0 }));
            Assert.Equal(1, LiveMeshStatus(runtime).GetProperty("peers").GetArrayLength());

            var framesB = new ConcurrentQueue<TransportMeshFrame>();
            clientB = new UdpTransportClient(gateway.LocalEndPoint, MeshClientOptions(fixture, fixture.B));
            clientB.MeshFrameReceived += frame => framesB.Enqueue(frame);
            await clientB.StartAsync(cts.Token);
            await WaitUntilCliAsync(() => clientB.IsEstablished && clientB.SupportsMesh, "mesh client B established", 12000);
            await WaitUntilCliAsync(() => LiveMeshStatus(runtime).GetProperty("peers").GetArrayLength() == 2, "both mesh peers authenticated", 12000);

            byte[] foreignDigest = (byte[])serverDigest.Clone();
            foreignDigest[0] ^= 0x5A;
            await clientB.SendMeshFieldsAsync(new[]
            {
                new TransportField(MeshWireConstants.HeldFieldTag, new MeshHeldDeclaration(11, foreignDigest, 0x01020304).EncodeValue()),
            });
            await WaitUntilCliAsync(() => framesB.ToArray().Any(frame => frame.RawType == MeshWireConstants.MapFrameType),
                "runtime answers a divergent held digest with a list", 12000);
            TransportMeshFrame heldListFrame = framesB.ToArray().First(frame => frame.RawType == MeshWireConstants.MapFrameType);
            MeshMapFrame heldListMap = MeshMapFrameCodec.Decode(heldListFrame.Frame);
            Assert.Single(heldListMap.Messages);
            MeshList heldList = MeshListCodec.Decode(heldListMap.Messages[0]);
            Assert.Equal(4, heldList.Entries.Count);

            int mapFramesBefore = framesB.ToArray().Count(frame => frame.RawType == MeshWireConstants.MapFrameType);
            await clientB.SendMeshFrameAsync(MeshMapFrameCodec.Encode(new[] { MeshListCodec.Encode(new MeshMap().CreateList()) }));
            await WaitUntilCliAsync(() => framesB.ToArray().Count(frame => frame.RawType == MeshWireConstants.MapFrameType) > mapFramesBefore,
                "runtime answers an empty peer list", 12000);
            TransportMeshFrame answerFrame = framesB.ToArray().Where(frame => frame.RawType == MeshWireConstants.MapFrameType).Last();
            MeshMapFrame answerMap = MeshMapFrameCodec.Decode(answerFrame.Frame);
            Assert.Equal(4, answerMap.Messages.Count);
            Assert.All(answerMap.Messages, message => Assert.True(message[0] is MeshCertificate.Kind or MeshRecord.Kind));

            byte[] payload = new byte[] { 0x45, 0x00, 0x00, 0x1c, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };
            await clientA.SendMeshFrameAsync(MeshViaFrameCodec.Encode(MeshViaFrame.Create(fixture.B.NodeId, payload)));
            TransportMeshFrame? forwarded = null;
            await WaitUntilCliAsync(() =>
            {
                forwarded = framesB.ToArray().FirstOrDefault(frame => frame.RawType == MeshWireConstants.ViaFrameType);
                return forwarded is not null;
            }, "VIA forwarded to B", 12000);
            MeshViaFrame via = MeshViaFrameCodec.Decode(forwarded!.Frame);
            Assert.Equal(fixture.A.NodeId, via.Node);
            Assert.True(via.IsForwarded);
            Assert.Equal(payload, via.Datagram);
            Assert.Equal(1L, LiveMeshStatus(runtime).GetProperty("counters").GetProperty("viaForwarded").GetInt64());

            long droppedBefore = LiveMeshStatus(runtime).GetProperty("counters").GetProperty("viaDropped").GetInt64();
            await clientB.SendMeshFrameAsync(MeshViaFrameCodec.Encode(MeshViaFrame.Create(fixture.A.NodeId, new byte[] { 1, 2, 3 })));
            await WaitUntilCliAsync(() => LiveMeshStatus(runtime).GetProperty("counters").GetProperty("viaDropped").GetInt64() == droppedBefore + 1,
                "VIA from a non-relay peer dropped", 12000);
            Assert.DoesNotContain(framesA.ToArray(), frame => frame.RawType == MeshWireConstants.ViaFrameType);

            MeshRecord record2 = SignedMeshRecord(fixture.A, fixture.Owner, 2, new byte[] { 9, 8, 7 });
            await clientA.SendMeshFrameAsync(MeshMapFrameCodec.Encode(new[] { MeshRecordCodec.Encode(record2) }));
            await WaitUntilCliAsync(() =>
            {
                JsonElement status = LiveMeshStatus(runtime);
                return status.GetProperty("mapRecordCount").GetInt32() == 2 &&
                    status.GetProperty("heldVersion").GetUInt16() > 1 &&
                    LiveMeshPeer(status, fixture.A.NodeId) is not null;
            }, "signed record applied, persisted and held declaration broadcast", 12000);
            await WaitUntilCliAsync(() => fieldsA.ToArray().Any(fields => fields.Fields.Any(field =>
                field.Tag == MeshWireConstants.HeldFieldTag && MeshHeldDeclaration.TryDecodeValue(field.Value, out MeshHeldDeclaration? held) && held is not null && held.Version >= 2)),
                "client A receives updated held declaration", 12000);
            MeshMap storedAfterRecord = MeshFileStore.LoadMap(fixture.Directory);
            Assert.Equal(2, storedAfterRecord.RecordCount);
            Assert.True(storedAfterRecord.TryGetRecord(fixture.A.NodeId, out MeshRecord? storedRecord) && storedRecord!.Version == 2);

            long rejectedBefore = LiveMeshStatus(runtime).GetProperty("counters").GetProperty("mapMessagesRejected").GetInt64();
            MeshRecord tampered = SignedMeshRecord(fixture.A, fixture.Owner, 3, new byte[] { 1, 1, 1 }) with { Runs = new byte[] { 9, 9, 9 } };
            await clientA.SendMeshFrameAsync(MeshMapFrameCodec.Encode(new[] { MeshRecordCodec.Encode(tampered) }));
            await WaitUntilCliAsync(() => LiveMeshStatus(runtime).GetProperty("counters").GetProperty("mapMessagesRejected").GetInt64() > rejectedBefore,
                "bad record signature rejected", 12000);
            Assert.Equal(2, LiveMeshStatus(runtime).GetProperty("mapRecordCount").GetInt32());
            Assert.True(MeshFileStore.LoadMap(fixture.Directory).TryGetRecord(fixture.A.NodeId, out MeshRecord? stillV2) && stillV2!.Version == 2);

            ushort heldBeforeRevoke = LiveMeshStatus(runtime).GetProperty("heldVersion").GetUInt16();
            MeshCertificate gone = OwnerMeshCert(fixture.Owner, fixture.A, 2, MeshRights.Gone, "a");
            await clientA.SendMeshFrameAsync(MeshMapFrameCodec.Encode(new[] { MeshCertificateCodec.Encode(gone) }));
            await WaitUntilCliAsync(() =>
            {
                JsonElement status = LiveMeshStatus(runtime);
                return status.GetProperty("peers").GetArrayLength() == 1 && LiveMeshPeer(status, fixture.A.NodeId) is null &&
                    status.GetProperty("memberCount").GetInt32() == 3 && status.GetProperty("heldVersion").GetUInt16() > heldBeforeRevoke;
            }, "owner-signed revocation applied and A deauthenticated", 12000);
            await WaitUntilCliAsync(() => gateway.Sessions.All(session => session.SessionId != sessionA), "revoked session closed", 12000);
            Assert.True(clientB.IsEstablished);
            Assert.True(plain.IsEstablished);

            using LiveMeshRuntime reloaded = LiveMeshRuntime.Load(fixture.Directory);
            JsonElement reloadedStatus = LiveMeshStatus(reloaded);
            Assert.Equal(LiveMeshStatus(runtime).GetProperty("heldDigest").GetString(), reloadedStatus.GetProperty("heldDigest").GetString());
            Assert.Equal(3, reloadedStatus.GetProperty("memberCount").GetInt32());
            Assert.True(reloadedStatus.GetProperty("localActive").GetBoolean());
            Assert.Equal(1, reloadedStatus.GetProperty("mapRecordCount").GetInt32());
            Assert.Equal(3, reloadedStatus.GetProperty("mapCertificateCount").GetInt32());
            Assert.Null(LiveMeshPeer(reloadedStatus, fixture.A.NodeId));

            ushort heldBeforeLocalRevoke = LiveMeshStatus(runtime).GetProperty("heldVersion").GetUInt16();
            MeshCertificate serverGone = OwnerMeshCert(fixture.Owner, fixture.Server, 2, MeshRights.Gone, "server");
            await clientB.SendMeshFrameAsync(MeshMapFrameCodec.Encode(new[] { MeshCertificateCodec.Encode(serverGone) }));
            await WaitUntilCliAsync(() =>
            {
                JsonElement status = LiveMeshStatus(runtime);
                return !status.GetProperty("localActive").GetBoolean() && status.GetProperty("local").ValueKind == JsonValueKind.Null &&
                    status.GetProperty("peers").GetArrayLength() == 0 && status.GetProperty("memberCount").GetInt32() == 2 &&
                    status.GetProperty("heldVersion").GetUInt16() > heldBeforeLocalRevoke;
            }, "revocation of the local node withdraws all mesh credentials", 12000);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 1 && gateway.Sessions.All(session => session.PeerName.Length == 0),
                "mesh sessions closed after local revocation; plain peer remains", 12000);
            using LiveMeshRuntime finalReload = LiveMeshRuntime.Load(fixture.Directory);
            JsonElement finalStatus = LiveMeshStatus(finalReload);
            Assert.False(finalStatus.GetProperty("localActive").GetBoolean());
            Assert.Equal(JsonValueKind.Null, finalStatus.GetProperty("local").ValueKind);
            Assert.Equal(2, finalStatus.GetProperty("memberCount").GetInt32());
            Assert.Equal(0, finalStatus.GetProperty("mapRecordCount").GetInt32());
            Assert.Equal(3, finalStatus.GetProperty("mapCertificateCount").GetInt32());
        }
        finally
        {
            if (clientA is not null) await clientA.DisposeAsync();
            if (clientB is not null) await clientB.DisposeAsync();
            if (plain is not null) await plain.DisposeAsync();
            if (gateway is not null) await gateway.DisposeAsync();
            runtime.Dispose();
            overlay?.Dispose();
        }
    }

    [Fact]
    public async Task ServeWithMesh_ControlReportsAuthenticatedPeer_AndDeclarations()
    {
        using var dir = new TempDir();
        using LiveMeshFixture fixture = LiveMeshFixture.Create(dir.Path);
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "state.json");
        await File.WriteAllTextAsync(configPath, fixture.Config.Serialize());
        int controlPort = GetUnusedTcpPort();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Task<int> serve = ServeCommand.RunAsync(new[]
        {
            "--config", configPath, "--state-file", statePath, "--control", $"127.0.0.1:{controlPort}",
            "--mesh", fixture.Directory, "--firewall", "off",
        }, cts.Token);
        UdpTransportClient? client = null;
        try
        {
            await WaitForStateFileAsync(statePath, "running", serveTask: serve);
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{controlPort}/") };
            JsonElement initial = await ReadServeControlJsonAsync(http, "/v1/mesh", cts.Token);
            Assert.Equal("tsubasa-sharp.mesh.live-status", initial.GetProperty("schema").GetString());
            Assert.Equal(1, initial.GetProperty("v").GetInt32());
            Assert.True(initial.GetProperty("enabled").GetBoolean());
            Assert.True(initial.GetProperty("gatewayAttached").GetBoolean());
            Assert.True(initial.GetProperty("localActive").GetBoolean());
            Assert.Equal(0, initial.GetProperty("peers").GetArrayLength());
            Assert.False(initial.GetProperty("shares").GetProperty("enforced").GetBoolean());
            string initialText = await http.GetStringAsync("/v1/mesh", cts.Token);
            AssertNoServePassword(fixture.Config, initialText);
            Assert.DoesNotContain("PRIVATE KEY", initialText, StringComparison.OrdinalIgnoreCase);

            client = new UdpTransportClient(new IPEndPoint(IPAddress.Loopback, fixture.Config.ListenPort), MeshClientOptions(fixture, fixture.A));
            await client.StartAsync(cts.Token);
            await WaitUntilCliAsync(() => client.IsEstablished && client.SupportsMesh, "mesh client connected to serve", 12000);
            JsonElement live = initial;
            for (int attempt = 0; attempt < 100; attempt++)
            {
                live = await ReadServeControlJsonAsync(http, "/v1/mesh", cts.Token);
                if (live.GetProperty("peers").GetArrayLength() == 1) break;
                await Task.Delay(50, cts.Token);
            }
            Assert.Equal(1, live.GetProperty("peers").GetArrayLength());
            JsonElement peer = LiveMeshPeer(live, fixture.A.NodeId)!.Value;
            Assert.True(peer.GetProperty("meshNegotiated").GetBoolean());
            Assert.Equal("mesh-" + fixture.A.NodeId, peer.GetProperty("name").GetString());

            byte[] digest = Convert.FromHexString(live.GetProperty("heldDigest").GetString()!);
            await client.SendMeshFieldsAsync(new[]
            {
                new TransportField(MeshWireConstants.HeldFieldTag, new MeshHeldDeclaration(4, digest, 0x55667788).EncodeValue()),
                new TransportField(MeshWireConstants.SeenFromFieldTag, new MeshSeenFromDeclaration(1, MeshAddress.FromIPAddress(IPAddress.Loopback), 4242).EncodeValue()),
            });
            for (int attempt = 0; attempt < 100; attempt++)
            {
                live = await ReadServeControlJsonAsync(http, "/v1/mesh", cts.Token);
                JsonElement? current = LiveMeshPeer(live, fixture.A.NodeId);
                if (current is not null && current.Value.GetProperty("heldReceived").GetBoolean() && current.Value.GetProperty("heldMatch").GetBoolean()) break;
                await Task.Delay(50, cts.Token);
            }
            JsonElement matched = LiveMeshPeer(live, fixture.A.NodeId)!.Value;
            Assert.True(matched.GetProperty("heldReceived").GetBoolean());
            Assert.True(matched.GetProperty("heldMatch").GetBoolean());
            Assert.Equal(4, matched.GetProperty("heldVersion").GetInt32());
            Assert.True(matched.GetProperty("seenFromReceived").GetBoolean());
            JsonElement gatewayStatus = await ReadServeControlJsonAsync(http, "/v1/status", cts.Token);
            Assert.Equal(JsonValueKind.Object, gatewayStatus.ValueKind);

            await cts.CancelAsync();
            Assert.Equal(0, await serve.WaitAsync(TimeSpan.FromSeconds(15)));
            JsonElement stopped = await WaitForStateFileAsync(statePath, "stopped");
            Assert.Equal("stopped", stopped.GetProperty("state").GetString());
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
            if (!serve.IsCompleted)
            {
                await cts.CancelAsync();
                try { await serve.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
        }
    }
}
