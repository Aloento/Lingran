using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace TsubasaSharp.V1.Identity.Tests;

public sealed class KeyStoreTests
{
    private static IdentityId RandomIdentityId()
        => IdentityId.FromBytes(RandomNumberGenerator.GetBytes(IdentityId.ByteLength));

    [Fact]
    public async Task In_memory_store_round_trips_keys_and_returns_disposable_copies()
    {
        var store = new InMemoryIdentityKeyStore();
        Assert.Empty(await store.ListAsync());
        Assert.Null(await store.FindAsync(RandomIdentityId()));
        Assert.False(await store.DeleteAsync(RandomIdentityId()));

        using IdentityKeyPair first = IdentityKeyPair.Create();
        using IdentityKeyPair second = IdentityKeyPair.Create();
        using IdentityKeyPair third = IdentityKeyPair.Create();
        await store.SaveAsync(first);
        await store.SaveAsync(second);
        await store.SaveAsync(third);
        await store.SaveAsync(first);

        IReadOnlyList<IdentityId> ids = await store.ListAsync();
        Assert.Equal(3, ids.Count);
        Assert.Equal(ids.OrderBy(id => id.Value, StringComparer.Ordinal).ToArray(), ids.ToArray());
        Assert.Contains(first.Id, ids);

        byte[] message = "identity key store round trip"u8.ToArray();
        IdentityKeyPair loaded = await store.FindAsync(first.Id) ?? throw new InvalidOperationException("Expected a key.");
        Assert.NotSame(first, loaded);
        Assert.Equal(first.Id, loaded.Id);
        Assert.Equal(first.PublicKey, loaded.PublicKey);
        byte[] signature = loaded.Sign(message);
        Assert.True(first.PublicKey.Verify(message, signature));
        loaded.Dispose();
        Assert.Throws<ObjectDisposedException>(() => loaded.Sign(message));

        using (IdentityKeyPair reopened = await store.FindAsync(first.Id) ?? throw new InvalidOperationException("Expected a key."))
        {
            Assert.True(reopened.PublicKey.Verify(message, reopened.Sign(message)));
        }

        Assert.True(await store.DeleteAsync(first.Id));
        Assert.False(await store.DeleteAsync(first.Id));
        Assert.Null(await store.FindAsync(first.Id));
        Assert.Equal(2, (await store.ListAsync()).Count);

        IdentityKeyPair ephemeral = IdentityKeyPair.Create();
        IdentityId ephemeralId = ephemeral.Id;
        IdentityPublicKey ephemeralPublicKey = ephemeral.PublicKey;
        await store.SaveAsync(ephemeral);
        ephemeral.Dispose();
        using IdentityKeyPair recovered = await store.FindAsync(ephemeralId) ?? throw new InvalidOperationException("Expected a key.");
        Assert.True(ephemeralPublicKey.Verify(message, recovered.Sign(message)));
    }

    [Fact]
    public async Task Protected_in_memory_store_binds_associated_data_and_rejects_authentication_failures()
    {
        var protector = new CapturingTamperProtector(new TestKeyProtector());
        var store = new InMemoryIdentityKeyStore(protector);
        using IdentityKeyPair key = IdentityKeyPair.Create();
        byte[] pkcs8 = key.ExportPkcs8();
        try
        {
            await store.SaveAsync(key);
            Assert.Equal(1, protector.ProtectCalls);
            byte[] expectedAad = IdentityKeyRecordContext.AssociatedData(key.Id, protector.Scheme);
            Assert.Equal(expectedAad, protector.LastAssociatedData);
            Assert.False(expectedAad.AsSpan().SequenceEqual(
                IdentityKeyRecordContext.AssociatedData(key.Id, "other-scheme")));
            Assert.False(expectedAad.AsSpan().SequenceEqual(
                IdentityKeyRecordContext.AssociatedData(RandomIdentityId(), protector.Scheme)));
            Assert.False(protector.LastProtected!.AsSpan().SequenceEqual(pkcs8));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }

        using (IdentityKeyPair loaded = await store.FindAsync(key.Id) ?? throw new InvalidOperationException("Expected a key."))
        {
            Assert.Equal(1, protector.UnprotectCalls);
            Assert.Equal(key.PublicKey, loaded.PublicKey);
        }

        protector.TamperOnUnprotect = true;
        InvalidDataException exception = await Assert.ThrowsAsync<InvalidDataException>(
            () => store.FindAsync(key.Id).AsTask());
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);

        protector.TamperOnUnprotect = false;
        using IdentityKeyPair recovered = await store.FindAsync(key.Id) ?? throw new InvalidOperationException("Expected a key.");
        Assert.Equal(key.PublicKey, recovered.PublicKey);
    }

    [Fact]
    public async Task Protected_file_store_round_trips_and_persists_only_protected_key_material()
    {
        using var temp = new TempDirectory();
        string directory = temp.SubPath("keys");
        var protector = new TestKeyProtector();
        var store = new FileIdentityKeyStore(directory, protector);
        Assert.Equal("test-aes-gcm", store.Scheme);
        Assert.Empty(await store.ListAsync());

        using IdentityKeyPair key = IdentityKeyPair.Create();
        byte[] pkcs8 = key.ExportPkcs8();
        try
        {
            await store.SaveAsync(key);
            Assert.Equal(key.Id, Assert.Single(await store.ListAsync()));

            string keyPath = Path.Combine(store.DirectoryPath, key.Id.Value + ".json");
            Assert.True(File.Exists(keyPath));
            string json = File.ReadAllText(keyPath);
            Assert.Contains("\"scheme\": \"test-aes-gcm\"", json);
            Assert.Contains("\"id\": \"" + key.Id.Value + "\"", json);
            Assert.Contains("\"payload\":", json);
            Assert.DoesNotContain(Convert.ToBase64String(pkcs8), json);
            JsonNode storedRecord = JsonNode.Parse(json)!;
            byte[] storedPayload = Convert.FromBase64String(storedRecord["payload"]!.GetValue<string>());
            Assert.False(storedPayload.AsSpan().SequenceEqual(pkcs8));
            Assert.True(storedPayload.Length > pkcs8.Length);

            byte[] message = "protected file key"u8.ToArray();
            var reopenedStore = new FileIdentityKeyStore(directory, protector);
            using (IdentityKeyPair loaded = await reopenedStore.FindAsync(key.Id) ?? throw new InvalidOperationException("Expected a key."))
            {
                Assert.Equal(key.PublicKey, loaded.PublicKey);
                Assert.True(key.PublicKey.Verify(message, loaded.Sign(message)));
            }

            var wrongProtector = new FileIdentityKeyStore(directory, new TestKeyProtector());
            await Assert.ThrowsAsync<InvalidDataException>(() => wrongProtector.FindAsync(key.Id).AsTask());

            var downgraded = new FileIdentityKeyStore(directory);
            await Assert.ThrowsAsync<InvalidDataException>(() => downgraded.FindAsync(key.Id).AsTask());
            Assert.Contains("test-aes-gcm", File.ReadAllText(keyPath));

            Assert.True(await reopenedStore.DeleteAsync(key.Id));
            Assert.False(await reopenedStore.DeleteAsync(key.Id));
            Assert.False(File.Exists(keyPath));
            Assert.Empty(await reopenedStore.ListAsync());
            Assert.Null(await reopenedStore.FindAsync(key.Id));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    [Fact]
    public async Task Unprotected_file_store_relies_on_the_acl_and_does_not_upgrade_to_a_protected_store()
    {
        using var temp = new TempDirectory();
        string directory = temp.SubPath("plain-keys");
        var store = new FileIdentityKeyStore(directory);
        Assert.Equal(KeyProtectionSchemes.None, store.Scheme);

        using IdentityKeyPair key = IdentityKeyPair.Create();
        byte[] pkcs8 = key.ExportPkcs8();
        try
        {
            await store.SaveAsync(key);
            string keyPath = Path.Combine(store.DirectoryPath, key.Id.Value + ".json");
            string json = File.ReadAllText(keyPath);
            Assert.Contains("\"scheme\": \"none\"", json);
            JsonNode parsed = JsonNode.Parse(json)!;
            byte[] storedPayload = Convert.FromBase64String(parsed["payload"]!.GetValue<string>());
            Assert.True(storedPayload.AsSpan().SequenceEqual(pkcs8));

            var reopened = new FileIdentityKeyStore(directory);
            using (IdentityKeyPair loaded = await reopened.FindAsync(key.Id) ?? throw new InvalidOperationException("Expected a key."))
            {
                Assert.Equal(key.PublicKey, loaded.PublicKey);
            }

            var expectingProtection = new FileIdentityKeyStore(directory, new TestKeyProtector());
            await Assert.ThrowsAsync<InvalidDataException>(() => expectingProtection.FindAsync(key.Id).AsTask());
            Assert.True(await reopened.DeleteAsync(key.Id));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    [Fact]
    public async Task File_store_rejects_corrupt_relocated_and_tampered_records_without_repair()
    {
        using var temp = new TempDirectory();
        string directory = temp.SubPath("keys");
        var protector = new TestKeyProtector();
        var store = new FileIdentityKeyStore(directory, protector);
        using IdentityKeyPair key = IdentityKeyPair.Create();
        using IdentityKeyPair other = IdentityKeyPair.Create();
        await store.SaveAsync(key);
        await store.SaveAsync(other);
        string keyPath = Path.Combine(store.DirectoryPath, key.Id.Value + ".json");
        string otherPath = Path.Combine(store.DirectoryPath, other.Id.Value + ".json");
        string original = File.ReadAllText(keyPath);

        async Task AssertRejectedAsync(string candidate)
        {
            await File.WriteAllTextAsync(keyPath, candidate);
            await Assert.ThrowsAsync<InvalidDataException>(() => store.FindAsync(key.Id).AsTask());
            Assert.Equal(candidate, await File.ReadAllTextAsync(keyPath));
        }

        await AssertRejectedAsync("{ \"version\": 1,");

        JsonObject wrongVersion = JsonNode.Parse(original)!.AsObject();
        wrongVersion["version"] = 2;
        await AssertRejectedAsync(wrongVersion.ToJsonString());

        JsonObject wrongId = JsonNode.Parse(original)!.AsObject();
        wrongId["id"] = other.Id.Value;
        await AssertRejectedAsync(wrongId.ToJsonString());

        JsonObject wrongScheme = JsonNode.Parse(original)!.AsObject();
        wrongScheme["scheme"] = KeyProtectionSchemes.None;
        await AssertRejectedAsync(wrongScheme.ToJsonString());

        JsonObject extraField = JsonNode.Parse(original)!.AsObject();
        extraField["extra"] = true;
        await AssertRejectedAsync(extraField.ToJsonString());

        JsonObject tamperedPayload = JsonNode.Parse(original)!.AsObject();
        byte[] payload = Convert.FromBase64String(tamperedPayload["payload"]!.GetValue<string>());
        payload[^1] ^= 0x01;
        tamperedPayload["payload"] = Convert.ToBase64String(payload);
        await AssertRejectedAsync(tamperedPayload.ToJsonString());

        await File.WriteAllTextAsync(keyPath, original);
        using (IdentityKeyPair restored = await store.FindAsync(key.Id) ?? throw new InvalidOperationException("Expected a key."))
        {
            Assert.Equal(key.PublicKey, restored.PublicKey);
        }

        JsonObject relocated = JsonNode.Parse(original)!.AsObject();
        relocated["id"] = other.Id.Value;
        string relocatedText = relocated.ToJsonString();
        await File.WriteAllTextAsync(otherPath, relocatedText);
        await Assert.ThrowsAsync<InvalidDataException>(() => store.FindAsync(other.Id).AsTask());
        Assert.Equal(relocatedText, await File.ReadAllTextAsync(otherPath));
    }

    [Fact]
    public async Task File_store_restricts_directory_and_key_files_to_the_owner()
    {
        using var temp = new TempDirectory();
        string directory = temp.SubPath("private-keys");
        Directory.CreateDirectory(directory);
        var store = new FileIdentityKeyStore(directory);
        using IdentityKeyPair key = IdentityKeyPair.Create();
        await store.SaveAsync(key);

        string keyPath = Path.Combine(store.DirectoryPath, key.Id.Value + ".json");
        string lockPath = Path.Combine(store.DirectoryPath, FileIdentityKeyStore.LockFileName);
        Assert.True(File.Exists(keyPath));
        Assert.True(File.Exists(lockPath));
        Assert.True(Directory.Exists(store.DirectoryPath));

        if (OperatingSystem.IsWindows())
        {
            AssertWindowsAccessControl(store.DirectoryPath, isDirectory: true);
            AssertWindowsAccessControl(keyPath, isDirectory: false);
            AssertWindowsAccessControl(lockPath, isDirectory: false);
        }
        else
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
                File.GetUnixFileMode(store.DirectoryPath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(keyPath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(lockPath));
        }
    }

    [Fact]
    public void Invalid_protector_scheme_names_are_rejected()
    {
        string[] invalidSchemes = ["none", "", "Upper", "has space", "-leading", "has/slash", new string('a', 65)];
        foreach (string scheme in invalidSchemes)
        {
            Assert.Throws<ArgumentException>(() => new InMemoryIdentityKeyStore(new TestKeyProtector(scheme)));
        }

        using var temp = new TempDirectory();
        string directory = temp.SubPath("invalid-scheme");
        Assert.Throws<ArgumentException>(() => new FileIdentityKeyStore(directory, new TestKeyProtector("Upper")));
        Assert.False(Directory.Exists(directory));
    }

    [SupportedOSPlatform("windows")]
    private static void AssertWindowsAccessControl(string path, bool isDirectory)
    {
        FileSystemSecurity security = isDirectory
            ? FileSystemAclExtensions.GetAccessControl(new DirectoryInfo(path))
            : FileSystemAclExtensions.GetAccessControl(new FileInfo(path));
        SecurityIdentifier currentUser = WindowsIdentity.GetCurrent().User!;
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
        FileSystemAccessRule[] fileRules = rules.Cast<FileSystemAccessRule>().ToArray();
        Assert.NotEmpty(fileRules);
        Assert.Contains(fileRules, rule => rule.IdentityReference.Equals(currentUser));
        foreach (FileSystemAccessRule rule in fileRules)
        {
            SecurityIdentifier identity = Assert.IsType<SecurityIdentifier>(rule.IdentityReference);
            Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
            Assert.True(identity.Equals(currentUser) || identity.Equals(administrators) || identity.Equals(system),
                "Unexpected identity in ACL: " + identity.Value);
            Assert.Equal(FileSystemRights.FullControl, rule.FileSystemRights);
        }

        if (isDirectory || Path.GetFileName(path) != FileIdentityKeyStore.LockFileName)
        {
            Assert.True(security.AreAccessRulesProtected);
        }
    }

    private sealed class CapturingTamperProtector(TestKeyProtector inner) : IKeyProtector
    {
        public string Scheme => inner.Scheme;

        public int ProtectCalls { get; private set; }

        public int UnprotectCalls { get; private set; }

        public byte[]? LastAssociatedData { get; private set; }

        public byte[]? LastProtected { get; private set; }

        public bool TamperOnUnprotect { get; set; }

        public ValueTask<byte[]> ProtectAsync(ReadOnlyMemory<byte> plaintext, ReadOnlyMemory<byte> associatedData,
            CancellationToken cancellationToken = default)
        {
            ProtectCalls++;
            LastAssociatedData = associatedData.ToArray();
            return ProtectWithCaptureAsync(plaintext, associatedData, cancellationToken);
        }

        private async ValueTask<byte[]> ProtectWithCaptureAsync(ReadOnlyMemory<byte> plaintext,
            ReadOnlyMemory<byte> associatedData, CancellationToken cancellationToken)
        {
            byte[] result = await inner.ProtectAsync(plaintext, associatedData, cancellationToken);
            LastProtected = result.ToArray();
            return result;
        }

        public ValueTask<byte[]> UnprotectAsync(ReadOnlyMemory<byte> protectedData, ReadOnlyMemory<byte> associatedData,
            CancellationToken cancellationToken = default)
        {
            UnprotectCalls++;
            if (TamperOnUnprotect)
            {
                byte[] tampered = protectedData.ToArray();
                tampered[^1] ^= 0x01;
                return inner.UnprotectAsync(tampered, associatedData, cancellationToken);
            }

            return inner.UnprotectAsync(protectedData, associatedData, cancellationToken);
        }
    }
}
