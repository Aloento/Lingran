using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace TsubasaSharp.V1.Auth.Tests;

public sealed class JsonFileBearerTokenStoreTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public async Task Restart_PreservesLifecycle_AndPersistsOnlyDigests()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        Guid oldTokenId;
        Guid newTokenId;
        string oldSecret;
        string newSecret;
        string revokedSecret;
        {
            JsonFileBearerTokenStore store = new(dir.Path);
            BearerTokenService service = new(store, time);
            using IssuedBearerToken oldToken = await service.IssueAsync("phone-a", TimeSpan.FromDays(2));
            oldTokenId = oldToken.TokenId;
            oldSecret = oldToken.RevealSecret();
            Assert.True((await service.AuthenticateAsync(oldSecret)).Succeeded);

            BearerTokenRotationResult rotation = await service.RotateAsync(oldTokenId, TimeSpan.FromDays(3));
            Assert.True(rotation.Succeeded);
            using IssuedBearerToken successor = rotation.Issued!;
            newTokenId = successor.TokenId;
            newSecret = successor.RevealSecret();

            using IssuedBearerToken revoked = await service.IssueAsync("laptop-b", TimeSpan.FromDays(3));
            revokedSecret = revoked.RevealSecret();
            Assert.True(await service.RevokeAsync(revoked.TokenId));
            Assert.Equal(BearerTokenFailureReason.Rotated, (await service.AuthenticateAsync(oldSecret)).FailureReason);
            Assert.Equal(BearerTokenFailureReason.Revoked, (await service.AuthenticateAsync(revokedSecret)).FailureReason);

            string snapshotText = await File.ReadAllTextAsync(store.SnapshotPath);
            Assert.False(snapshotText.Contains(oldSecret, StringComparison.Ordinal));
            Assert.False(snapshotText.Contains(newSecret, StringComparison.Ordinal));
            Assert.False(snapshotText.Contains(revokedSecret, StringComparison.Ordinal));
            string expectedDigest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(newSecret)));
            Assert.True(snapshotText.Contains(expectedDigest, StringComparison.Ordinal));
            Assert.Equal(store.SnapshotPath, Path.Combine(store.DirectoryPath, JsonFileBearerTokenStore.SnapshotFileName));
        }

        {
            JsonFileBearerTokenStore reopened = new(dir.Path);
            BearerTokenService service = new(reopened, time);
            Assert.Equal(BearerTokenFailureReason.Rotated, (await service.AuthenticateAsync(oldSecret)).FailureReason);
            BearerTokenAuthenticationResult current = await service.AuthenticateAsync(newSecret);
            Assert.True(current.Succeeded);
            Assert.Equal(newTokenId, current.Identity!.TokenId);
            Assert.Equal(BearerTokenFailureReason.Revoked, (await service.AuthenticateAsync(revokedSecret)).FailureReason);

            IReadOnlyList<BearerTokenDescriptor> descriptors = await service.ListAsync();
            Assert.Equal(3, descriptors.Count);
            BearerTokenDescriptor previous = Assert.Single(descriptors, descriptor => descriptor.TokenId == oldTokenId);
            Assert.Equal(newTokenId, previous.ReplacedByTokenId);
            Assert.NotNull(previous.RevokedAt);

            time.Advance(TimeSpan.FromDays(4));
            Assert.Equal(BearerTokenFailureReason.Expired, (await service.AuthenticateAsync(newSecret)).FailureReason);
            Assert.Equal(BearerTokenFailureReason.Rotated, (await service.AuthenticateAsync(oldSecret)).FailureReason);
            Assert.Equal(BearerTokenFailureReason.Revoked, (await service.AuthenticateAsync(revokedSecret)).FailureReason);
        }
    }

    [Fact]
    public async Task SeparateInstances_SeeEachOthersCommittedMutationsImmediately()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        BearerTokenService first = new(new JsonFileBearerTokenStore(dir.Path), time);
        BearerTokenService second = new(new JsonFileBearerTokenStore(dir.Path), time);

        using IssuedBearerToken issued = await first.IssueAsync("shared-device");
        string oldSecret = issued.RevealSecret();
        Assert.True((await second.AuthenticateAsync(oldSecret)).Succeeded);

        BearerTokenRotationResult rotation = await second.RotateAsync(issued.TokenId);
        Assert.True(rotation.Succeeded);
        using IssuedBearerToken successor = rotation.Issued!;
        string newSecret = successor.RevealSecret();
        Assert.Equal(BearerTokenFailureReason.Rotated, (await first.AuthenticateAsync(oldSecret)).FailureReason);
        Assert.True((await first.AuthenticateAsync(newSecret)).Succeeded);

        Assert.True(await first.RevokeAsync(successor.TokenId));
        Assert.Equal(BearerTokenFailureReason.Revoked, (await second.AuthenticateAsync(newSecret)).FailureReason);

        using IssuedBearerToken other = await second.IssueAsync("second-device");
        Assert.True((await first.AuthenticateAsync(other.RevealSecret())).Succeeded);
    }

    [Fact]
    public async Task ConcurrentIssue_AcrossTwoInstances_IsSerializedAndDurable()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        BearerTokenService first = new(new JsonFileBearerTokenStore(dir.Path), time);
        BearerTokenService second = new(new JsonFileBearerTokenStore(dir.Path), time);

        Task<(Guid TokenId, string Secret)>[] tasks = Enumerable.Range(0, 64).Select(index => Task.Run(async () =>
        {
            BearerTokenService service = index % 2 == 0 ? first : second;
            using IssuedBearerToken issued = await service.IssueAsync("device-" + index);
            return (issued.TokenId, issued.RevealSecret());
        })).ToArray();
        (Guid TokenId, string Secret)[] results = await Task.WhenAll(tasks);
        Assert.Equal(64, results.Select(result => result.TokenId).Distinct().Count());
        Assert.Equal(64, results.Select(result => result.Secret).Distinct(StringComparer.Ordinal).Count());

        BearerTokenService reopened = new(new JsonFileBearerTokenStore(dir.Path), time);
        Assert.Equal(64, (await reopened.ListAsync()).Count);
        foreach ((Guid _, string secret) in results)
        {
            Assert.True((await reopened.AuthenticateAsync(secret)).Succeeded);
        }
    }

    [Fact]
    public async Task ConcurrentRotate_AcrossTwoInstances_HasExactlyOneWinner()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        BearerTokenService first = new(new JsonFileBearerTokenStore(dir.Path), time);
        BearerTokenService second = new(new JsonFileBearerTokenStore(dir.Path), time);
        using IssuedBearerToken issued = await first.IssueAsync("rotating", TimeSpan.FromDays(2));
        string oldSecret = issued.RevealSecret();

        Task<BearerTokenRotationResult>[] tasks =
        [
            Task.Run(async () => await first.RotateAsync(issued.TokenId)),
            Task.Run(async () => await second.RotateAsync(issued.TokenId)),
        ];
        BearerTokenRotationResult[] results = await Task.WhenAll(tasks);
        BearerTokenRotationResult winner = Assert.Single(results, result => result.Succeeded);
        BearerTokenRotationResult loser = Assert.Single(results, result => !result.Succeeded);
        Assert.True(loser.FailureReason is BearerTokenFailureReason.Conflict or BearerTokenFailureReason.Rotated);

        using IssuedBearerToken successor = winner.Issued!;
        string newSecret = successor.RevealSecret();
        BearerTokenService reopened = new(new JsonFileBearerTokenStore(dir.Path), time);
        Assert.Equal(BearerTokenFailureReason.Rotated, (await reopened.AuthenticateAsync(oldSecret)).FailureReason);
        Assert.True((await reopened.AuthenticateAsync(newSecret)).Succeeded);
        IReadOnlyList<BearerTokenDescriptor> descriptors = await reopened.ListAsync();
        Assert.Equal(2, descriptors.Count);
        Assert.Equal(successor.TokenId, Assert.Single(descriptors, descriptor => descriptor.TokenId == issued.TokenId).ReplacedByTokenId);
    }

    [Fact]
    public async Task ConcurrentRevoke_AcrossTwoInstances_HasExactlyOneWinner()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        BearerTokenService first = new(new JsonFileBearerTokenStore(dir.Path), time);
        BearerTokenService second = new(new JsonFileBearerTokenStore(dir.Path), time);
        using IssuedBearerToken issued = await first.IssueAsync("revoking");
        string secret = issued.RevealSecret();

        Task<bool> firstRevoke = Task.Run(async () => await first.RevokeAsync(issued.TokenId));
        Task<bool> secondRevoke = Task.Run(async () => await second.RevokeAsync(issued.TokenId));
        bool[] results = await Task.WhenAll(firstRevoke, secondRevoke);
        Assert.Single(results, result => result);
        Assert.Single(results, result => !result);

        BearerTokenService reopened = new(new JsonFileBearerTokenStore(dir.Path), time);
        Assert.Equal(BearerTokenFailureReason.Revoked, (await reopened.AuthenticateAsync(secret)).FailureReason);
    }

    [Fact]
    public async Task LockContention_TimesOut_WithoutChangingSnapshot()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        JsonFileBearerTokenStore store = new(dir.Path);
        BearerTokenService service = new(store, time);
        using IssuedBearerToken issued = await service.IssueAsync("locked");
        string secret = issued.RevealSecret();
        byte[] before = await File.ReadAllBytesAsync(store.SnapshotPath);

        using (FileStream holder = new(
            Path.Combine(dir.Path, JsonFileBearerTokenStore.LockFileName),
            FileMode.OpenOrCreate,
            FileAccess.ReadWrite,
            FileShare.None))
        {
            JsonFileBearerTokenStore contender = new(dir.Path, new JsonFileBearerTokenStoreOptions { LockTimeout = TimeSpan.FromMilliseconds(200) });
            await Assert.ThrowsAsync<TimeoutException>(() => contender.ListAsync().AsTask());
            await Assert.ThrowsAsync<TimeoutException>(() => contender.TryIssueAsync(
                MakeRecord(Guid.NewGuid(), Guid.NewGuid(), 99, Start)).AsTask());
        }

        Assert.Equal(before, await File.ReadAllBytesAsync(store.SnapshotPath));
        BearerTokenService reopened = new(new JsonFileBearerTokenStore(dir.Path), time);
        Assert.True((await reopened.AuthenticateAsync(secret)).Succeeded);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("{\"version\":2,\"tokens\":[]}")]
    [InlineData("{\"version\":1}")]
    [InlineData("{\"version\":1,\"tokens\":null}")]
    [InlineData("{\"version\":1,\"tokens\":[],\"extra\":true}")]
    public async Task CorruptSnapshot_ThrowsAndIsNeverOverwritten(string content)
    {
        await AssertCorruptSnapshotAsync(content);
    }

    [Fact]
    public async Task SnapshotWithInvalidInvariants_FailsClosed_WithoutBeingRepaired()
    {
        string valid = await CreateValidSnapshotJsonAsync();

        await AssertTamperedSnapshotAsync(valid, node => node["version"] = 99);
        await AssertTamperedSnapshotAsync(valid, node =>
        {
            JsonObject clone = node["tokens"]![1]!.AsObject().DeepClone().AsObject();
            clone["tokenId"] = Guid.NewGuid().ToString();
            clone["revokedAt"] = "2026-01-03T00:00:00Z";
            clone["replacedByTokenId"] = null;
            node["tokens"]!.AsArray().Add(clone);
        });
        await AssertTamperedSnapshotAsync(valid, node =>
        {
            JsonObject clone = node["tokens"]![2]!.AsObject().DeepClone().AsObject();
            clone["tokenId"] = Guid.NewGuid().ToString();
            clone["digest"] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("different-digest")));
            node["tokens"]!.AsArray().Add(clone);
        });
        await AssertTamperedSnapshotAsync(valid, node =>
        {
            JsonArray tokens = node["tokens"]!.AsArray();
            tokens[2]!["tokenId"] = tokens[1]!["tokenId"]!.GetValue<string>();
        });
        await AssertTamperedSnapshotAsync(valid, node => node["tokens"]![0]!["digest"] = "not-hex");
        await AssertTamperedSnapshotAsync(valid, node => node["tokens"]![2]!["label"] = "   ");
        await AssertTamperedSnapshotAsync(valid, node => node["tokens"]![0]!["revokedAt"] = null);
        await AssertTamperedSnapshotAsync(valid, node => node["tokens"]![2]!["futureField"] = true);
        await AssertTamperedSnapshotAsync(valid, node => node["tokens"] = new JsonObject());
    }

    [Fact]
    public async Task AtomicReplaceFailure_PreservesOldSnapshot_AndDeletesTempFile()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        Guid originalId;
        Guid originalDeviceId;
        {
            JsonFileBearerTokenStore healthy = new(dir.Path);
            BearerTokenService service = new(healthy, time);
            using IssuedBearerToken issued = await service.IssueAsync("original");
            originalId = issued.TokenId;
            originalDeviceId = issued.DeviceId;
        }

        string snapshotPath = Path.Combine(dir.Path, JsonFileBearerTokenStore.SnapshotFileName);
        byte[] before = await File.ReadAllBytesAsync(snapshotPath);
        JsonFileBearerTokenStore failing = new(dir.Path, null, new JsonFileBearerTokenStoreTestHooks
        {
            BeforeAtomicReplace = _ => throw new UnauthorizedAccessException("simulated failure before atomic replace"),
        });

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => failing.TryIssueAsync(
            MakeRecord(Guid.NewGuid(), Guid.NewGuid(), 42, Start)).AsTask());
        Assert.Equal(before, await File.ReadAllBytesAsync(snapshotPath));
        Assert.DoesNotContain(Directory.GetFiles(dir.Path), path => path.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));

        JsonFileBearerTokenStore reopened = new(dir.Path);
        BearerTokenRecord only = Assert.Single(await reopened.ListAsync());
        Assert.Equal(originalId, only.TokenId);
        Assert.Equal(originalDeviceId, only.DeviceId);
        Assert.Null(only.RevokedAt);
    }

    [Fact]
    public async Task AtomicReplaceFailure_DuringRotation_LeavesOldTokenActive()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        Guid tokenId;
        string secret;
        {
            JsonFileBearerTokenStore healthy = new(dir.Path);
            BearerTokenService service = new(healthy, time);
            using IssuedBearerToken issued = await service.IssueAsync("original");
            tokenId = issued.TokenId;
            secret = issued.RevealSecret();
        }

        string snapshotPath = Path.Combine(dir.Path, JsonFileBearerTokenStore.SnapshotFileName);
        byte[] before = await File.ReadAllBytesAsync(snapshotPath);
        JsonFileBearerTokenStore failing = new(dir.Path, null, new JsonFileBearerTokenStoreTestHooks
        {
            BeforeAtomicReplace = _ => throw new UnauthorizedAccessException("simulated failure before atomic replace"),
        });
        BearerTokenService failingService = new(failing, time);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => failingService.RotateAsync(tokenId).AsTask());

        Assert.Equal(before, await File.ReadAllBytesAsync(snapshotPath));
        Assert.DoesNotContain(Directory.GetFiles(dir.Path), path => path.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));
        BearerTokenService reopened = new(new JsonFileBearerTokenStore(dir.Path), time);
        Assert.True((await reopened.AuthenticateAsync(secret)).Succeeded);
        BearerTokenDescriptor only = Assert.Single(await reopened.ListAsync());
        Assert.Equal(tokenId, only.TokenId);
        Assert.Null(only.RevokedAt);
        Assert.Null(only.ReplacedByTokenId);
    }

    [Fact]
    public async Task PermissionFailure_PreservesCommittedState()
    {
        using TempStoreDirectory dir = new();
        ManualTimeProvider time = new(Start);
        JsonFileBearerTokenStore store = new(dir.Path);
        BearerTokenService service = new(store, time);
        using IssuedBearerToken issued = await service.IssueAsync("protected");
        string secret = issued.RevealSecret();
        byte[] before = await File.ReadAllBytesAsync(store.SnapshotPath);

        if (OperatingSystem.IsWindows())
        {
            File.SetAttributes(store.SnapshotPath, File.GetAttributes(store.SnapshotPath) | FileAttributes.ReadOnly);
            try
            {
                await Assert.ThrowsAnyAsync<Exception>(async () => await service.IssueAsync("must-fail"));
            }
            finally
            {
                File.SetAttributes(store.SnapshotPath, FileAttributes.Normal);
            }
        }
        else
        {
            if (Environment.UserName == "root")
            {
                return;
            }

            UnixFileMode originalMode = File.GetUnixFileMode(store.DirectoryPath);
            File.SetUnixFileMode(store.DirectoryPath, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            try
            {
                await Assert.ThrowsAnyAsync<Exception>(async () => await service.IssueAsync("must-fail"));
            }
            finally
            {
                File.SetUnixFileMode(store.DirectoryPath, originalMode);
            }
        }

        Assert.Equal(before, await File.ReadAllBytesAsync(store.SnapshotPath));
        Assert.DoesNotContain(Directory.GetFiles(dir.Path), path => path.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));
        Assert.True((await service.AuthenticateAsync(secret)).Succeeded);
        Assert.Equal(issued.TokenId, Assert.Single(await service.ListAsync()).TokenId);
    }

    [Fact]
    public async Task Permissions_AreRestrictedToOwnerAndAdministrators()
    {
        using TempStoreDirectory dir = new();
        Directory.CreateDirectory(dir.Path);
        if (OperatingSystem.IsWindows())
        {
            DirectoryInfo info = new(dir.Path);
            DirectorySecurity loose = FileSystemAclExtensions.GetAccessControl(info);
            loose.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            FileSystemAclExtensions.SetAccessControl(info, loose);
        }
        else
        {
            File.SetUnixFileMode(
                dir.Path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                    | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead);
        }

        JsonFileBearerTokenStore store = new(dir.Path);
        BearerTokenService service = new(store, new ManualTimeProvider(Start));
        using IssuedBearerToken issued = await service.IssueAsync("permissions");
        string snapshotPath = store.SnapshotPath;
        string lockPath = Path.Combine(dir.Path, JsonFileBearerTokenStore.LockFileName);
        Assert.True(File.Exists(snapshotPath));
        Assert.True(File.Exists(lockPath));

        if (OperatingSystem.IsWindows())
        {
            AssertWindowsAccessControl(dir.Path, isDirectory: true);
            AssertWindowsAccessControl(snapshotPath, isDirectory: false);
            AssertWindowsAccessControl(lockPath, isDirectory: false);
        }
        else
        {
            UnixFileMode directoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            UnixFileMode fileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            Assert.Equal(directoryMode, File.GetUnixFileMode(dir.Path));
            Assert.Equal(fileMode, File.GetUnixFileMode(snapshotPath));
            Assert.Equal(fileMode, File.GetUnixFileMode(lockPath));
        }
    }

    [Fact]
    public async Task MissingSnapshot_StartsEmpty_IsCreatedOnFirstMutation_AndRejectsInvalidInput()
    {
        using TempStoreDirectory dir = new();
        JsonFileBearerTokenStore store = new(dir.Path);
        Assert.True(Directory.Exists(store.DirectoryPath));
        Assert.Empty(await store.ListAsync());
        Assert.False(File.Exists(store.SnapshotPath));
        Assert.True(File.Exists(Path.Combine(dir.Path, JsonFileBearerTokenStore.LockFileName)));

        await Assert.ThrowsAsync<ArgumentNullException>(() => store.TryIssueAsync(null!).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => store.TryIssueAsync(
            MakeRecord(Guid.NewGuid(), Guid.NewGuid(), 3, Start) with { Label = " " }).AsTask());
        Assert.False(File.Exists(store.SnapshotPath));

        BearerTokenRecord record = MakeRecord(Guid.NewGuid(), Guid.NewGuid(), 3, Start);
        Assert.True(await store.TryIssueAsync(record));
        Assert.True(File.Exists(store.SnapshotPath));
        Assert.Equal(record.TokenId, Assert.Single(await store.ListAsync()).TokenId);

        byte[] afterIssue = await File.ReadAllBytesAsync(store.SnapshotPath);
        Assert.False(await store.TryIssueAsync(record with { TokenId = Guid.NewGuid() }));
        Assert.Equal(afterIssue, await File.ReadAllBytesAsync(store.SnapshotPath));

        IReadOnlyList<BearerTokenRecord> snapshot = await store.ListAsync();
        Assert.IsType<BearerTokenRecord[]>(snapshot);
    }

    [Fact]
    public void Constructor_RejectsInvalidPathsAndOptions()
    {
        using TempStoreDirectory dir = new();
        Assert.Throws<ArgumentNullException>(() => new JsonFileBearerTokenStore(null!));
        Assert.Throws<ArgumentException>(() => new JsonFileBearerTokenStore("   "));
        string root = Path.GetPathRoot(Path.GetFullPath("."))!;
        Assert.Throws<ArgumentException>(() => new JsonFileBearerTokenStore(root));
        Assert.Throws<ArgumentOutOfRangeException>(() => new JsonFileBearerTokenStore(
            dir.Path, new JsonFileBearerTokenStoreOptions { LockTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new JsonFileBearerTokenStore(
            dir.Path, new JsonFileBearerTokenStoreOptions { LockTimeout = TimeSpan.FromMilliseconds(-5) }));

        Directory.CreateDirectory(dir.Path);
        string conflictingFile = Path.Combine(dir.Path, "not-a-directory");
        File.WriteAllText(conflictingFile, "x");
        Assert.Throws<IOException>(() => new JsonFileBearerTokenStore(conflictingFile));
    }

    private static async Task AssertCorruptSnapshotAsync(string content)
    {
        using TempStoreDirectory dir = new();
        Directory.CreateDirectory(dir.Path);
        string snapshotPath = Path.Combine(dir.Path, JsonFileBearerTokenStore.SnapshotFileName);
        await File.WriteAllTextAsync(snapshotPath, content);
        byte[] before = await File.ReadAllBytesAsync(snapshotPath);

        JsonFileBearerTokenStore store = new(dir.Path);
        await Assert.ThrowsAsync<BearerTokenStoreCorruptException>(() => store.ListAsync().AsTask());
        await Assert.ThrowsAsync<BearerTokenStoreCorruptException>(() => store.TryIssueAsync(
            MakeRecord(Guid.NewGuid(), Guid.NewGuid(), 5, Start)).AsTask());
        await Assert.ThrowsAsync<BearerTokenStoreCorruptException>(() => store.TryRevokeAsync(Guid.NewGuid(), Start).AsTask());
        await Assert.ThrowsAsync<BearerTokenStoreCorruptException>(() => store.TryRevokeDeviceAsync(Guid.NewGuid(), Start).AsTask());

        Assert.Equal(before, await File.ReadAllBytesAsync(snapshotPath));
        Assert.DoesNotContain(Directory.GetFiles(dir.Path), path => path.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));
    }

    private static async Task AssertTamperedSnapshotAsync(string validJson, Action<JsonObject> tamper)
    {
        JsonObject root = JsonNode.Parse(validJson)!.AsObject();
        tamper(root);
        await AssertCorruptSnapshotAsync(root.ToJsonString());
    }

    private static async Task<string> CreateValidSnapshotJsonAsync()
    {
        using TempStoreDirectory seed = new();
        JsonFileBearerTokenStore store = new(seed.Path);
        BearerTokenService service = new(store, new ManualTimeProvider(Start));
        using IssuedBearerToken first = await service.IssueAsync("first");
        BearerTokenRotationResult rotation = await service.RotateAsync(first.TokenId);
        Assert.True(rotation.Succeeded);
        using IssuedBearerToken successor = rotation.Issued!;
        using IssuedBearerToken second = await service.IssueAsync("second");
        return await File.ReadAllTextAsync(store.SnapshotPath);
    }

    private static BearerTokenRecord MakeRecord(Guid tokenId, Guid deviceId, int seed, DateTimeOffset issuedAt)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes("test-digest-" + seed));
        return new BearerTokenRecord
        {
            TokenId = tokenId,
            DeviceId = deviceId,
            Label = "device-" + seed,
            Digest = BearerTokenDigest.FromBytes(digest),
            IssuedAt = issuedAt,
            ExpiresAt = issuedAt.AddDays(1),
        };
    }

    [SupportedOSPlatform("windows")]
    private static void AssertWindowsAccessControl(string path, bool isDirectory)
    {
        FileSystemSecurity security = isDirectory
            ? FileSystemAclExtensions.GetAccessControl(new DirectoryInfo(path))
            : FileSystemAclExtensions.GetAccessControl(new FileInfo(path));
        SecurityIdentifier currentUser = WindowsIdentity.GetCurrent().User!;
        SecurityIdentifier administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
        SecurityIdentifier system = new(WellKnownSidType.LocalSystemSid, null);
        AuthorizationRuleCollection rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            targetType: typeof(SecurityIdentifier));
        FileSystemAccessRule[] fileRules = rules.Cast<FileSystemAccessRule>().ToArray();
        Assert.NotEmpty(fileRules);
        Assert.Contains(fileRules, rule => rule.IdentityReference.Equals(currentUser));
        foreach (FileSystemAccessRule rule in fileRules)
        {
            SecurityIdentifier identity = Assert.IsType<SecurityIdentifier>(rule.IdentityReference);
            Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
            Assert.True(
                identity.Equals(currentUser) || identity.Equals(administrators) || identity.Equals(system),
                "Unexpected identity in ACL: " + identity.Value);
            Assert.Equal(FileSystemRights.FullControl, rule.FileSystemRights);
        }

        if (isDirectory || path.EndsWith(JsonFileBearerTokenStore.SnapshotFileName, StringComparison.Ordinal))
        {
            Assert.True(security.AreAccessRulesProtected);
        }
    }

    private sealed class TempStoreDirectory : IDisposable
    {
        public TempStoreDirectory()
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "tsubasa-auth-tests-" + Guid.NewGuid().ToString("N"));
        }

        public string Path { get; }

        public void Dispose()
        {
            try
            {
                if (!Directory.Exists(Path))
                {
                    return;
                }

                if (!OperatingSystem.IsWindows())
                {
                    try
                    {
                        File.SetUnixFileMode(Path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }

                foreach (string file in Directory.EnumerateFiles(Path, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(file, FileAttributes.Normal);
                }

                Directory.Delete(Path, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
