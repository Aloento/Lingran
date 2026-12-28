using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.RuleSets;
using TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

namespace TsubasaSharp.V1.RuleSets.Update.Tests;

public sealed class PublisherAuthenticationTests
{
    [Fact]
    public async Task PinnedP256SignedCanonicalManifest_IsVerifiedBeforeAtomicUpgrade()
    {
        SyntheticBundle candidate = Fixture.CanonicalBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        using var key = new TestSigningKey();
        byte[] envelope = key.Envelope(candidate.ManifestJson);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.EnvelopeFeed(envelope, candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri) with
        {
            PinnedPublisherKeys = [key.PublisherKey],
            RequireSignedManifest = true,
        };
        using var service = TestScenario.CreateService(store, options, clock, server);

        Assert.Equal(RuleSetPublisherAuthentication.PinnedEcdsaP256, service.PublisherAuthentication);
        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        Assert.Equal(RuleSetUpdateStatus.Updated, result.Status);
        Assert.Equal(RuleSetUpdateReason.Updated, result.Reason);
        Assert.Equal(RuleSetPublisherAuthentication.PinnedEcdsaP256, result.PublisherAuthentication);
        Assert.Equal(2, store.State.Current!.BundleVersion);
        Assert.Equal(1, store.State.Builtin!.BundleVersion);
        Assert.Equal(1, store.State.Previous!.BundleVersion);
        Assert.Equal(17, server.Requests.Count);
        Assert.Equal(16, server.Requests.Count(r => r.PathAndQuery.EndsWith(".srs", StringComparison.Ordinal)));

        RuleSetBundle active = await store.LoadActiveAsync(CancellationToken.None);
        Assert.Equal(2, active.Descriptor.BundleVersion);
        Assert.Equal(16, active.Sets.Count);
        Assert.Equal(38, active.Sets.Sum(compiled => compiled.Rules.Count));
    }

    [Fact]
    public async Task PinnedKeyAndRequireSigned_RejectRawManifestAsMissingSignature()
    {
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        using var key = new TestSigningKey();
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri) with
        {
            PinnedPublisherKeys = [key.PublisherKey],
            RequireSignedManifest = true,
        };
        using var service = TestScenario.CreateService(store, options, clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        Assert.Equal(RuleSetUpdateStatus.Failed, result.Status);
        Assert.Equal(RuleSetUpdateReason.MissingSignature, result.Reason);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Equal(RuleSetUpdateReason.MissingSignature, store.State.LastAttempt!.Reason);
        Assert.Single(server.Requests);
        Assert.Equal("/manifest.json", server.Requests[0].PathAndQuery);
    }

    [Fact]
    public async Task PinnedKey_RejectsUnknownKeyIdAndForgedSignatureFromAnotherKey()
    {
        using var trusted = new TestSigningKey();
        using var attacker = new TestSigningKey("attacker-key");
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);

        // Scenario 1: envelope names an unpinned key id.
        JsonObject unknownId = trusted.EnvelopeObject(candidate.ManifestJson);
        unknownId["keyId"] = "some-unknown-key-id";
        using var temp1 = new TempDirectory();
        RuleSetBundleStore store1 = await TestScenario.CreateStoreAsync(temp1.RootPath, builtin);
        await using (var server1 = await LoopbackHttpsServer.StartAsync(TestHttp.EnvelopeFeed(Encoding.UTF8.GetBytes(unknownId.ToJsonString()), candidate)))
        {
            using var clock1 = new ManualTimeProvider(Fixture.Now);
            RuleSetUpdateOptions options1 = TestOptions.Fast(server1.BaseUri) with { PinnedPublisherKeys = [trusted.PublisherKey], RequireSignedManifest = true };
            using var service1 = TestScenario.CreateService(store1, options1, clock1, server1);
            RuleSetUpdateResult result1 = await service1.CheckAndApplyAsync(CancellationToken.None);
            Assert.Equal(RuleSetUpdateStatus.Failed, result1.Status);
            Assert.Equal(RuleSetUpdateReason.UnknownSigningKey, result1.Reason);
            Assert.Equal(1, store1.State.Current!.BundleVersion);
            Assert.Single(server1.Requests);
        }

        // Scenario 2: attacker signs the correct payload but claims the trusted key id.
        JsonObject forged = attacker.EnvelopeObject(candidate.ManifestJson);
        forged["keyId"] = trusted.KeyId;
        using var temp2 = new TempDirectory();
        RuleSetBundleStore store2 = await TestScenario.CreateStoreAsync(temp2.RootPath, builtin);
        await using (var server2 = await LoopbackHttpsServer.StartAsync(TestHttp.EnvelopeFeed(Encoding.UTF8.GetBytes(forged.ToJsonString()), candidate)))
        {
            using var clock2 = new ManualTimeProvider(Fixture.Now);
            RuleSetUpdateOptions options2 = TestOptions.Fast(server2.BaseUri) with { PinnedPublisherKeys = [trusted.PublisherKey], RequireSignedManifest = true };
            using var service2 = TestScenario.CreateService(store2, options2, clock2, server2);
            RuleSetUpdateResult result2 = await service2.CheckAndApplyAsync(CancellationToken.None);
            Assert.Equal(RuleSetUpdateStatus.Failed, result2.Status);
            Assert.Equal(RuleSetUpdateReason.InvalidSignature, result2.Reason);
            Assert.Equal(1, store2.State.Current!.BundleVersion);
            Assert.Single(server2.Requests);
        }
    }

    [Fact]
    public async Task PinnedKey_RejectsTamperedPayloadAndZeroedSignatureBeforeParsing()
    {
        using var key = new TestSigningKey();
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);

        // Tamper the signed payload but keep the original signature.
        JsonObject tamperedEnvelope = key.EnvelopeObject(candidate.ManifestJson);
        tamperedEnvelope["payload"] = TestSigningKey.Base64Url(candidate.ManifestWith(r => r["generator"] = "tampered"));
        using var temp1 = new TempDirectory();
        RuleSetBundleStore store1 = await TestScenario.CreateStoreAsync(temp1.RootPath, builtin);
        await using (var server1 = await LoopbackHttpsServer.StartAsync(TestHttp.EnvelopeFeed(Encoding.UTF8.GetBytes(tamperedEnvelope.ToJsonString()), candidate)))
        {
            using var clock1 = new ManualTimeProvider(Fixture.Now);
            RuleSetUpdateOptions options1 = TestOptions.Fast(server1.BaseUri) with { PinnedPublisherKeys = [key.PublisherKey], RequireSignedManifest = true };
            using var service1 = TestScenario.CreateService(store1, options1, clock1, server1);
            RuleSetUpdateResult result1 = await service1.CheckAndApplyAsync(CancellationToken.None);
            Assert.Equal(RuleSetUpdateStatus.Failed, result1.Status);
            Assert.Equal(RuleSetUpdateReason.InvalidSignature, result1.Reason);
            Assert.Equal(1, store1.State.Current!.BundleVersion);
        }

        // Replace the signature with 64 zero bytes; it is correctly sized but mathematically invalid.
        JsonObject badSignature = key.EnvelopeObject(candidate.ManifestJson);
        badSignature["signature"] = TestSigningKey.Base64Url(new byte[64]);
        using var temp2 = new TempDirectory();
        RuleSetBundleStore store2 = await TestScenario.CreateStoreAsync(temp2.RootPath, builtin);
        await using (var server2 = await LoopbackHttpsServer.StartAsync(TestHttp.EnvelopeFeed(Encoding.UTF8.GetBytes(badSignature.ToJsonString()), candidate)))
        {
            using var clock2 = new ManualTimeProvider(Fixture.Now);
            RuleSetUpdateOptions options2 = TestOptions.Fast(server2.BaseUri) with { PinnedPublisherKeys = [key.PublisherKey], RequireSignedManifest = true };
            using var service2 = TestScenario.CreateService(store2, options2, clock2, server2);
            RuleSetUpdateResult result2 = await service2.CheckAndApplyAsync(CancellationToken.None);
            Assert.Equal(RuleSetUpdateStatus.Failed, result2.Status);
            Assert.Equal(RuleSetUpdateReason.InvalidSignature, result2.Reason);
            Assert.Equal(1, store2.State.Current!.BundleVersion);
            Assert.Single(server2.Requests);
        }
    }

    [Fact]
    public async Task NoPinnedKeys_AcceptsRawManifestOnlyAsExplicitTlsOnly()
    {
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri);
        using var service = TestScenario.CreateService(store, options, clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        Assert.Equal(RuleSetUpdateStatus.Updated, result.Status);
        Assert.Equal(RuleSetPublisherAuthentication.TlsOnly, service.PublisherAuthentication);
        Assert.Equal(RuleSetPublisherAuthentication.TlsOnly, result.PublisherAuthentication);
        Assert.NotEqual(RuleSetPublisherAuthentication.PinnedEcdsaP256, result.PublisherAuthentication);
        Assert.Equal(2, store.State.Current!.BundleVersion);
    }

    [Fact]
    public async Task NoPinnedKeys_RejectsUnexpectedSignedEnvelopeAsUnknownSigningKey()
    {
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        SyntheticBundle builtin = candidate.With(1);
        using var key = new TestSigningKey();
        byte[] envelope = key.Envelope(candidate.ManifestJson);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.EnvelopeFeed(envelope, candidate));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetUpdateOptions options = TestOptions.Fast(server.BaseUri);
        using var service = TestScenario.CreateService(store, options, clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        Assert.Equal(RuleSetUpdateStatus.Failed, result.Status);
        Assert.Equal(RuleSetUpdateReason.UnknownSigningKey, result.Reason);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Single(server.Requests);
    }

    [Fact]
    public void OptionsValidation_RequireSignedNeedsPinnedKey_AndRejectsInvalidKeys()
    {
        var baseOptions = new RuleSetUpdateOptions { FeedUri = new Uri("https://feed.example.test/manifest.json") };
        ArgumentException unsigned = Assert.Throws<ArgumentException>(() => (baseOptions with { RequireSignedManifest = true }).Validate());
        Assert.Contains("RequireSignedManifest", unsigned.Message);
        Assert.Equal("RequireSignedManifest", unsigned.ParamName);

        using var rsa = RSA.Create(2048);
        var rsaKey = new RuleSetPublisherKey
        {
            KeyId = "rsa-key",
            SubjectPublicKeyInfoBase64 = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()),
        };
        Assert.Throws<ArgumentException>(() => (baseOptions with { PinnedPublisherKeys = [rsaKey] }).Validate());
        Assert.Throws<ArgumentException>(() => (baseOptions with
        {
            PinnedPublisherKeys = [new RuleSetPublisherKey { KeyId = "bad", SubjectPublicKeyInfoBase64 = "not-base64" }],
        }).Validate());
    }
}
