using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// File store tests use synthetic keys only and state directories under the test output directory
/// (inside the repository worktree). Nothing here touches the network or real certificate material.
/// </summary>
public sealed class AcmeSecretStoreTests
{
    private static readonly DateTimeOffset SeedTime = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static AcmePendingOrder CreateOrder(AcmeAccountKey key, string recordName = "_acme-challenge.example.com", string domain = "example.com", bool wildcard = false)
    {
        return new AcmePendingOrder
        {
            OrderId = "order-0001",
            AccountThumbprint = key.Thumbprint,
            AllowedChallengeTypes = [AcmeChallengeType.Dns01],
            Domains = [domain],
            OrderUrl = "https://acme.example.com/acme/order/order-0001",
            PrivateKeyPkcs8Base64 = Convert.ToBase64String(key.ExportPkcs8()),
            Plans =
            [
                new AcmeStoredChallengePlan
                {
                    AuthorizationUrl = "https://acme.example.com/acme/authz/order-0001",
                    BaseDomain = "example.com",
                    IsWildcard = wildcard,
                    Type = AcmeChallengeType.Dns01,
                    ChallengeUrl = "https://acme.example.com/acme/challenge/order-0001",
                    Token = "token-0001",
                    Expires = SeedTime.AddHours(1),
                    RecordName = recordName,
                    RecordValue = AcmeKeyAuthorization.CreateTxtValue("token-0001.thumbprint-value"),
                },
            ],
            CreatedAt = SeedTime,
            UpdatedAt = SeedTime,
        };
    }

    [Fact]
    public async Task FileAccountKeyStore_PersistsKey_ReusesIt_AndNeverLogsPlaintextPem()
    {
        string dir = Phase2TestSupport.NewStateDirectory("key-persist");
        try
        {
            using FileAccountKeyStore first = new(dir);
            Assert.False(await first.ExistsAsync());
            AcmeAccountKey created = await first.GetOrCreateAsync(AcmeAccountKey.Generate);
            using (created)
            {
                Assert.True(await first.ExistsAsync());
                string json = await File.ReadAllTextAsync(first.KeyFilePath);
                Assert.Contains("\"algorithm\":\"ES256\"", json);
                Assert.Contains("\"privateKeyPkcs8Base64\":", json);
                Assert.DoesNotContain("PRIVATE KEY", json);
                Assert.DoesNotContain("BEGIN", json);
                Assert.True(new FileInfo(first.KeyFilePath).Length < 4096);

                using FileAccountKeyStore second = new(dir);
                int factoryCalls = 0;
                AcmeAccountKey reused = await second.GetOrCreateAsync(() =>
                {
                    factoryCalls++;
                    return AcmeAccountKey.Generate();
                });
                using (reused)
                {
                    Assert.Equal(0, factoryCalls);
                    Assert.Equal(created.Thumbprint, reused.Thumbprint);
                    AcmeAccountKey? loaded = await second.LoadAsync();
                    Assert.NotNull(loaded);
                    using (loaded)
                    {
                        Assert.Equal(created.Thumbprint, loaded!.Thumbprint);
                        Assert.Equal(created.ExportPkcs8(), loaded.ExportPkcs8());
                        Assert.DoesNotContain("PRIVATE KEY", loaded.ToString());
                    }
                }

                // Only the base64 PKCS#8 field carries key material; no PEM wrapper or clear-text key appears.
                Assert.DoesNotContain("-----BEGIN", json);
            }
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FileAccountKeyStore_ConcurrentGetOrCreate_AcrossInstances_GeneratesExactlyOneKey()
    {
        string dir = Phase2TestSupport.NewStateDirectory("key-concurrent");
        try
        {
            const int workers = 12;
            FileAccountKeyStore[] stores =
            [
                new(dir), new(dir), new(dir), new(dir),
            ];
            try
            {
                int factoryCalls = 0;
                Task<AcmeAccountKey>[] tasks = new Task<AcmeAccountKey>[workers];
                for (int i = 0; i < workers; i++)
                {
                    FileAccountKeyStore store = stores[i % stores.Length];
                    tasks[i] = Task.Run(async () =>
                    {
                        return await store.GetOrCreateAsync(() =>
                        {
                            Interlocked.Increment(ref factoryCalls);
                            Thread.Sleep(25);
                            return AcmeAccountKey.Generate();
                        });
                    });
                }

                AcmeAccountKey[] keys = await Task.WhenAll(tasks);
                try
                {
                    Assert.Equal(1, factoryCalls);
                    Assert.All(keys, key => Assert.Equal(keys[0].Thumbprint, key.Thumbprint));
                }
                finally
                {
                    foreach (AcmeAccountKey key in keys)
                    {
                        key.Dispose();
                    }
                }
            }
            finally
            {
                foreach (FileAccountKeyStore store in stores)
                {
                    store.Dispose();
                }
            }
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FileAccountKeyStore_CorruptFile_IsReported_AndFactoryIsNeverCalled()
    {
        string dir = Phase2TestSupport.NewStateDirectory("key-corrupt");
        try
        {
            using FileAccountKeyStore store = new(dir);
            using (AcmeAccountKey created = await store.GetOrCreateAsync(AcmeAccountKey.Generate))
            {
                const string corrupt = "{not-json";
                await File.WriteAllTextAsync(store.KeyFilePath, corrupt);

                await Assert.ThrowsAsync<AcmeStateException>(async () => await store.LoadAsync());
                int factoryCalls = 0;
                await Assert.ThrowsAsync<AcmeStateException>(async () => await store.GetOrCreateAsync(() =>
                {
                    factoryCalls++;
                    return AcmeAccountKey.Generate();
                }));
                Assert.Equal(0, factoryCalls);
                Assert.Equal(corrupt, await File.ReadAllTextAsync(store.KeyFilePath));
            }
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FilePendingOrderStore_RoundTripsManualDnsPlan_AndDeletesIdempotently()
    {
        string dir = Phase2TestSupport.NewStateDirectory("order-roundtrip");
        try
        {
            using AcmeAccountKey key = AcmeAccountKey.Generate();
            AcmePendingOrder order = CreateOrder(key);
            FilePendingOrderStore store = new(dir);
            Assert.Null(await store.LoadAsync());

            await store.SaveAsync(order);
            AcmePendingOrder? loaded = await store.LoadAsync();
            Assert.NotNull(loaded);
            Assert.Equal(order.OrderId, loaded!.OrderId);
            Assert.Equal("pending", loaded.OrderStatus);
            Assert.Equal(order.AccountThumbprint, loaded.AccountThumbprint);
            Assert.Equal(order.Domains, loaded.Domains);
            Assert.Equal(order.AllowedChallengeTypes, loaded.AllowedChallengeTypes);
            Assert.Equal(order.OrderUrl, loaded.OrderUrl);
            Assert.Equal(order.PrivateKeyPkcs8Base64, loaded.PrivateKeyPkcs8Base64);
            Assert.Equal(order.CreatedAt, loaded.CreatedAt);
            AcmeStoredChallengePlan plan = Assert.Single(loaded.Plans);
            Assert.Equal("_acme-challenge.example.com", plan.RecordName);
            Assert.Equal(order.Plans[0].RecordValue, plan.RecordValue);
            Assert.Equal(order.Plans[0].ChallengeUrl, plan.ChallengeUrl);
            Assert.Equal(order.Plans[0].Expires, plan.Expires);
            Assert.False(plan.IsWildcard);
            Assert.DoesNotContain("PRIVATE KEY", await File.ReadAllTextAsync(store.FilePath));
            Assert.DoesNotContain("BEGIN", await File.ReadAllTextAsync(store.FilePath));

            await store.DeleteAsync();
            Assert.Null(await store.LoadAsync());
            await store.DeleteAsync();
            await store.SaveAsync(order);
            Assert.NotNull(await store.LoadAsync());
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FilePendingOrderStore_InvalidOrder_IsRejected_AndExistingOrderIsKeptByteForByte()
    {
        string dir = Phase2TestSupport.NewStateDirectory("order-invalid");
        try
        {
            using AcmeAccountKey key = AcmeAccountKey.Generate();
            FilePendingOrderStore store = new(dir);
            await store.SaveAsync(CreateOrder(key));
            byte[] before = await File.ReadAllBytesAsync(store.FilePath);

            AcmePendingOrder mismatchedPlan = CreateOrder(key, recordName: "_acme-challenge.other.example.com", domain: "*.example.com", wildcard: true);
            await Assert.ThrowsAsync<AcmeStateException>(async () => await store.SaveAsync(mismatchedPlan));
            Assert.Equal(before, await File.ReadAllBytesAsync(store.FilePath));
            AcmePendingOrder? loaded = await store.LoadAsync();
            Assert.Equal("order-0001", loaded!.OrderId);
            Assert.Equal(["example.com"], loaded.Domains);
            Assert.Equal([], Directory.GetFiles(dir, ".pending-order.json.*.tmp"));
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FileStores_DoNotOverwriteCorruptExistingState()
    {
        string dir = Phase2TestSupport.NewStateDirectory("stores-corrupt");
        try
        {
            using AcmeAccountKey key = AcmeAccountKey.Generate();
            FilePendingOrderStore orders = new(dir);
            await orders.SaveAsync(CreateOrder(key));
            const string corruptOrder = "{\"version\":1,\"orderId\":";
            await File.WriteAllTextAsync(orders.FilePath, corruptOrder);
            await Assert.ThrowsAsync<AcmeStateException>(async () => await orders.SaveAsync(CreateOrder(key)));
            Assert.Equal(corruptOrder, await File.ReadAllTextAsync(orders.FilePath));
            await Assert.ThrowsAsync<AcmeStateException>(async () => await orders.LoadAsync());

            using AcmeHarness harness = new();
            using TlsCertificateBundle bundle = await harness.IssueInitialAsync("example.com");
            AcmeStoredCertificate stored = AcmeStoredCertificate.FromBundle(bundle, "order-0001", harness.Clock.Now);
            FileCertificateStore certificates = new(dir);
            await certificates.SaveAsync(stored);
            const string corruptCertificate = "{\"version\":1,\"certificateChainPem\":\"truncated";
            await File.WriteAllTextAsync(certificates.FilePath, corruptCertificate);
            AcmeStoredCertificate replacement = AcmeStoredCertificate.FromBundle(bundle, "order-0002", harness.Clock.Now);
            await Assert.ThrowsAsync<AcmeStateException>(async () => await certificates.SaveAsync(replacement));
            Assert.Equal(corruptCertificate, await File.ReadAllTextAsync(certificates.FilePath));
            await Assert.ThrowsAsync<AcmeStateException>(async () => await certificates.LoadAsync());

            // Explicit deletion is the only way to clear a corrupt file; after that a clean save succeeds.
            await certificates.DeleteAsync();
            await certificates.SaveAsync(replacement);
            Assert.Equal("order-0002", (await certificates.LoadAsync())!.OrderId);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FileCertificateStore_RoundTripsValidatedBundle_AndReimportsIt()
    {
        string dir = Phase2TestSupport.NewStateDirectory("cert-roundtrip");
        try
        {
            using AcmeHarness harness = new();
            using TlsCertificateBundle bundle = await harness.IssueInitialAsync("example.com");
            AcmeStoredCertificate stored = AcmeStoredCertificate.FromBundle(bundle, "order-0001", harness.Clock.Now);
            FileCertificateStore store = new(dir);
            Assert.Null(await store.LoadAsync());

            await store.SaveAsync(stored);
            AcmeStoredCertificate? loaded = await store.LoadAsync();
            Assert.NotNull(loaded);
            Assert.Equal(stored.Domains, loaded!.Domains);
            Assert.Equal(stored.CertificateChainPem, loaded.CertificateChainPem);
            Assert.Equal(stored.PrivateKeyPkcs8Base64, loaded.PrivateKeyPkcs8Base64);
            Assert.Equal(stored.NotBefore, loaded.NotBefore);
            Assert.Equal(stored.NotAfter, loaded.NotAfter);
            Assert.Equal(stored.IssuedAt, loaded.IssuedAt);
            Assert.Equal(stored.OrderId, loaded.OrderId);
            string json = await File.ReadAllTextAsync(store.FilePath);
            Assert.DoesNotContain("PRIVATE KEY", json);
            Assert.DoesNotContain("BEGIN EC PRIVATE KEY", json);
            Assert.DoesNotContain("-----BEGIN PRIVATE", json);

            using TlsCertificateBundle restored = loaded.CreateBundle(harness.Clock.Now, harness.Server.CreateTrustRoots());
            Assert.Equal(bundle.CertificateChainPem, restored.CertificateChainPem);
            Assert.Equal(bundle.Sha256Fingerprint, restored.Sha256Fingerprint);
            Assert.Equal(bundle.Domains, restored.Domains);
            Assert.Equal(bundle.NotAfter, restored.NotAfter);
            Assert.Equal(bundle.PrivateKey.ExportPkcs8PrivateKey(), restored.PrivateKey.ExportPkcs8PrivateKey());
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FileStores_CreatePrivateDirectoryAndFiles_RevalidatedOnRead()
    {
        string dir = Phase2TestSupport.NewStateDirectory("store-perms");
        try
        {
            using FileAccountKeyStore store = new(dir);
            using AcmeAccountKey key = await store.GetOrCreateAsync(AcmeAccountKey.Generate);
            Assert.True(Directory.Exists(dir));
            Assert.True(File.Exists(store.KeyFilePath));

            if (OperatingSystem.IsWindows())
            {
                DirectorySecurity directorySecurity = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Access);
                Assert.True(directorySecurity.AreAccessRulesProtected);
                SecurityIdentifier currentUser = WindowsIdentity.GetCurrent().User!;
                foreach (FileSystemAccessRule rule in directorySecurity.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType == AccessControlType.Allow)
                    {
                        Assert.Equal(currentUser, rule.IdentityReference);
                    }
                }

                FileSecurity fileSecurity = new FileInfo(store.KeyFilePath).GetAccessControl(AccessControlSections.Access);
                foreach (FileSystemAccessRule rule in fileSecurity.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType == AccessControlType.Allow)
                    {
                        Assert.Equal(currentUser, rule.IdentityReference);
                    }
                }
            }
            else
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(dir));
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(store.KeyFilePath));
            }

            // Re-reading through a fresh store proves the private directory/file pass the store's own permission checks.
            using FileAccountKeyStore second = new(dir);
            AcmeAccountKey? loaded = await second.LoadAsync();
            Assert.NotNull(loaded);
            using (loaded)
            {
                Assert.Equal(key.Thumbprint, loaded!.Thumbprint);
            }
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FileStores_RejectStateDirectoryWithInheritedOrGroupAccess_AndWriteNothing()
    {
        string dir = Phase2TestSupport.NewStateDirectory("store-insecure");
        try
        {
            Directory.CreateDirectory(dir);
            if (OperatingSystem.IsWindows())
            {
                // A freshly created directory inherits its parent's rules (typically including SYSTEM/Administrators).
                DirectorySecurity security = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Access);
                Assert.False(security.AreAccessRulesProtected);
            }
            else
            {
                File.SetUnixFileMode(
                    dir,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                    | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            }

            using FileAccountKeyStore store = new(dir);
            await Assert.ThrowsAsync<AcmeStateSecurityException>(async () => await store.GetOrCreateAsync(AcmeAccountKey.Generate));
            Assert.False(File.Exists(store.KeyFilePath));
            await Assert.ThrowsAsync<AcmeStateSecurityException>(async () => await store.LoadAsync());

            FileCertificateStore certificates = new(dir);
            await Assert.ThrowsAsync<AcmeStateSecurityException>(async () => await certificates.LoadAsync());
            await Assert.ThrowsAsync<AcmeStateSecurityException>(async () => await certificates.SaveAsync(new AcmeStoredCertificate
            {
                Domains = ["example.com"],
                CertificateChainPem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
                PrivateKeyPkcs8Base64 = "AAAA",
                NotBefore = SeedTime,
                NotAfter = SeedTime.AddDays(1),
                IssuedAt = SeedTime,
                OrderId = "order-0001",
            }));
            Assert.False(File.Exists(certificates.FilePath));
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }
}
