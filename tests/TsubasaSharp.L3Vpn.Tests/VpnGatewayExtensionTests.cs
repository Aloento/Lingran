using System.Security.Cryptography;
using System.Text;
using TsubasaSharp.Vpn;
using Xunit;

namespace TsubasaSharp.L3Vpn.Tests;

public sealed class VpnGatewayExtensionTests
{
    private const string AliceFile = "[alice]\npassword = \"alice-pw\"\nips = [\"10.9.0.2\"]\n";
    private const string BobFile = "[bob]\npassword = \"bob-pw\"\nips = [\"10.9.0.3\"]\n";

    private sealed class DerivationCounter
    {
        private readonly Dictionary<string, int> _calls = new(StringComparer.Ordinal);

        public int Calls(string password)
        {
            lock (_calls) return _calls.TryGetValue(password, out int count) ? count : 0;
        }

        public byte[] Derive(string password)
        {
            lock (_calls)
            {
                _calls[password] = Calls(password) + 1;
                return SHA256.HashData(Encoding.UTF8.GetBytes("extension-derivation:" + password));
            }
        }
    }

    private sealed class RecordingInstaller
    {
        private readonly List<(VpnPeerDirectory Previous, VpnPeerDirectory Next)> _calls = [];

        public Func<VpnPeerDirectory, VpnPeerDirectory, Exception?>? Failure { get; set; }

        public IReadOnlyList<(VpnPeerDirectory Previous, VpnPeerDirectory Next)> Calls
        {
            get
            {
                lock (_calls) return [.. _calls];
            }
        }

        public ValueTask InstallAsync(VpnPeerDirectory previous, VpnPeerDirectory next, CancellationToken cancellationToken)
        {
            lock (_calls) _calls.Add((previous, next));
            Exception? failure = Failure?.Invoke(previous, next);
            if (failure is not null) throw failure;
            return ValueTask.CompletedTask;
        }
    }

    private static VpnGatewayCore NewCore() => new(
        new VpnGatewayPolicy { EnableClientToClient = true },
        VpnPeerDirectory.Create([VpnTestKit.Peer("bootstrap", 98, "10.99.0.1/32")]));

    private static string[] Names(VpnPeerDirectory directory) => [.. directory.Peers.Select(peer => peer.Name)];

    [Fact]
    public async Task UnlimitedSessions_AdmitsPastTheDefaultAndStillClosesIndividually()
    {
        VpnPeer alice = VpnTestKit.Peer("alice", 1, "10.9.0.2/32");
        VpnGatewayCore core = VpnTestKit.CreateCore(new VpnGatewayPolicy { MaxSessions = 0 }, [alice]);
        var sessions = new List<VpnGatewaySession>();
        for (int i = 0; i < 70; i++) sessions.Add(core.AdmitSession(VpnTestKit.Credential(core, 1), new RecordingSink()));
        VpnGatewayStatus status = core.GetStatus();
        Assert.Equal(70, status.ActiveSessions);
        Assert.Equal(70UL, status.SessionsOpened);
        Assert.Equal(0UL, status.SessionsRejectedLimit);
        Assert.Equal(70, core.GetUsers().Single(user => user.Name == "alice").Sessions);

        await core.CloseSessionAsync(sessions[0]);
        Assert.False(sessions[0].IsOpen);
        Assert.Equal(69, core.GetStatus().ActiveSessions);
        VpnGatewaySession last = core.AdmitSession(VpnTestKit.Credential(core, 1), new RecordingSink());
        Assert.Equal(70, core.GetStatus().ActiveSessions);
        Assert.Equal(71UL, core.GetStatus().SessionsOpened);

        await core.DisposeAsync();
        Assert.Equal(0, core.GetStatus().ActiveSessions);
        Assert.All(sessions.Skip(1), session => Assert.False(session.IsOpen));
        Assert.False(last.IsOpen);
    }

    [Fact]
    public void SharedPsk_ExposesTheSharedCredentialOrEmpty()
    {
        VpnPeer alice = VpnTestKit.Peer("alice", 1, "10.9.0.2/32");
        byte[] shared = VpnTestKit.Key(77);
        VpnPeerDirectory withShared = VpnPeerDirectory.Create([alice], shared);
        Assert.True(withShared.HasSharedKey);
        Assert.Equal(VpnPeer.PskSize, withShared.SharedPsk.Length);
        Assert.True(withShared.SharedPsk.Span.SequenceEqual(shared));

        VpnPeerDirectory withoutShared = VpnPeerDirectory.Create([alice]);
        Assert.False(withoutShared.HasSharedKey);
        Assert.True(withoutShared.SharedPsk.IsEmpty);

        VpnPeerDirectory afterWithPeers = withShared.WithPeers([VpnTestKit.Peer("bob", 2, "10.9.0.3/32")]);
        Assert.True(afterWithPeers.HasSharedKey);
        Assert.True(afterWithPeers.SharedPsk.Span.SequenceEqual(shared));
    }

    [Fact]
    public async Task Reloader_InstallsIntoRuntimeBeforeGateway_AndRollsBackWhenGatewayReloadFails()
    {
        using var folder = new TempPeersFolder();
        string path = folder.PathOf("peers.conf");
        VpnGatewayCore core = NewCore();
        var derive = new DerivationCounter();
        var installer = new RecordingInstaller();
        var reloader = new VpnPeerFileReloader(path, core, derive.Derive, installer.InstallAsync);

        folder.Write("peers.conf", AliceFile);
        VpnReloadResult first = await reloader.ReloadAsync();
        Assert.Equal(new[] { "alice" }, first.Added);
        Assert.Single(installer.Calls);
        (VpnPeerDirectory firstPrevious, VpnPeerDirectory firstNext) = installer.Calls[0];
        Assert.Equal(new[] { "bootstrap" }, Names(firstPrevious));
        Assert.Equal(new[] { "alice" }, Names(firstNext));
        Assert.Same(firstNext, core.Directory);

        // After disposal the gateway refuses the new set; the runtime must get the old set back.
        await core.DisposeAsync();
        folder.Write("peers.conf", BobFile);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await reloader.ReloadAsync());
        Assert.Equal(3, installer.Calls.Count);
        Assert.Same(firstNext, installer.Calls[1].Previous);
        Assert.Equal(new[] { "bob" }, Names(installer.Calls[1].Next));
        Assert.Same(installer.Calls[1].Next, installer.Calls[2].Previous);
        Assert.Same(firstNext, installer.Calls[2].Next);
        Assert.Equal(new[] { "alice" }, Names(core.Directory));
        Assert.Equal(1, derive.Calls("bob-pw"));
        Assert.Equal(1, reloader.ReloadsSucceeded);
        Assert.Equal(1, reloader.ReloadsRejected);
    }

    [Fact]
    public async Task Reloader_InstallerFailure_LeavesGatewayAndPasswordCacheUntouched()
    {
        using var folder = new TempPeersFolder();
        string path = folder.PathOf("peers.conf");
        VpnGatewayCore core = NewCore();
        var derive = new DerivationCounter();
        var installer = new RecordingInstaller();
        var reloader = new VpnPeerFileReloader(path, core, derive.Derive, installer.InstallAsync);

        folder.Write("peers.conf", AliceFile);
        await reloader.ReloadAsync();
        installer.Failure = (_, _) => new InvalidOperationException("keyring busy");
        folder.Write("peers.conf", BobFile);
        InvalidOperationException thrown = await Assert.ThrowsAsync<InvalidOperationException>(async () => await reloader.ReloadAsync());
        Assert.Equal("keyring busy", thrown.Message);
        Assert.Equal(2, installer.Calls.Count);
        Assert.Equal(new[] { "alice" }, Names(core.Directory));
        Assert.Equal(1, derive.Calls("bob-pw"));
        Assert.Equal(1, reloader.ReloadsSucceeded);
        Assert.Equal(1, reloader.ReloadsRejected);

        installer.Failure = null;
        VpnReloadResult recovered = await reloader.ReloadAsync();
        Assert.Equal(new[] { "bob" }, recovered.Added);
        Assert.Equal(new[] { "alice" }, recovered.Removed);
        Assert.Equal(new[] { "bob" }, Names(core.Directory));
        Assert.Equal(2, derive.Calls("bob-pw"));
        Assert.Equal(2, reloader.ReloadsSucceeded);
        Assert.Equal(1, reloader.ReloadsRejected);
    }

    [Fact]
    public async Task Reloader_WhenRuntimeRollbackAlsoFails_ReportsBothFailures()
    {
        using var folder = new TempPeersFolder();
        string path = folder.PathOf("peers.conf");
        VpnGatewayCore core = NewCore();
        var installer = new RecordingInstaller();
        var reloader = new VpnPeerFileReloader(path, core, null, installer.InstallAsync);

        folder.Write("peers.conf", AliceFile);
        await reloader.ReloadAsync();
        await core.DisposeAsync();
        installer.Failure = (previous, _) => previous.Peers.Any(peer => peer.Name == "bob")
            ? new InvalidOperationException("restore failed")
            : null;
        folder.Write("peers.conf", BobFile);
        AggregateException thrown = await Assert.ThrowsAsync<AggregateException>(async () => await reloader.ReloadAsync());
        Assert.Equal(2, thrown.InnerExceptions.Count);
        Assert.IsType<ObjectDisposedException>(thrown.InnerExceptions[0]);
        Assert.IsType<InvalidOperationException>(thrown.InnerExceptions[1]);
        Assert.Equal("restore failed", thrown.InnerExceptions[1].Message);
        Assert.Equal(3, installer.Calls.Count);
        Assert.Equal(1, reloader.ReloadsSucceeded);
        Assert.Equal(1, reloader.ReloadsRejected);
    }
}
