using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using TsubasaSharp.V1.Cover.Certificates;
using Xunit;

namespace TsubasaSharp.V1.Cover.Tests;

public sealed class CertificateTests
{
    private static string Fingerprint(X509Certificate2 certificate) => Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    private static ILogger<CertificateManager> ManagerLogger(TestLoggerFactory logs) => logs.CreateLogger<CertificateManager>();

    private static ManualCertificateSource PemSource(string path, bool watch = false, TimeSpan? pollInterval = null)
        => ManualCertificateSource.Create(new ManualCertificateOptions
        {
            PemPath = path,
            WatchForChanges = watch,
            PollInterval = pollInterval ?? TimeSpan.FromMilliseconds(25),
        });

    private static void DisposeLoad(CertificateLoadResult result)
    {
        result.Certificate?.Dispose();
        foreach (X509Certificate2 certificate in result.Chain) certificate.Dispose();
    }

    [Fact]
    public async Task ManualPem_WithEmbeddedKeyAndChain_LoadsAndReportsUntrustedChain()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var intermediate = root.CreateIntermediate();
        using var leaf = intermediate.IssueLeaf(["cover.example", "www.cover.example"]);
        using var directory = new TestDirectory();
        var path = directory.WriteText("site.pem", TestPem.Bundle(leaf, intermediate.Certificate, root.Certificate));
        var logs = new TestLoggerFactory();
        await using var manager = new CertificateManager(new CoverCertificateOptions
        {
            Source = PemSource(path),
            Domains = ["cover.example", "www.cover.example"],
        }, ManagerLogger(logs));

        var status = await manager.InitializeAsync();

        Assert.True(status.HasActiveCertificate);
        Assert.Null(status.LastReloadError);
        Assert.Equal(0, status.ConsecutiveReloadFailures);
        Assert.Equal(CertificateSourceKind.ManualPem, status.SourceKind);
        Assert.Equal("manual-pem", status.SourceName);
        Assert.Equal(CertificateTrustLevel.UntrustedChain, status.TrustLevel);
        Assert.False(status.HighRiskSelfSignedInUse);
        Assert.False(status.AntiDetectionEligible);
        Assert.Equal(Fingerprint(leaf.Certificate), status.Sha256Fingerprint);
        Assert.Equal(leaf.Certificate.Subject, status.Subject);
        Assert.True(status.NotAfter > DateTimeOffset.UtcNow.AddDays(10));
        var warning = Assert.Single(status.Warnings);
        Assert.Equal(CertificateWarningCode.UntrustedChain, warning.Code);
        Assert.Contains("not trusted", warning.Message, StringComparison.OrdinalIgnoreCase);
        var snapshot = Assert.IsType<CertificateSnapshot>(manager.Current);
        Assert.Equal(CertificateTrustLevel.UntrustedChain, snapshot.TrustLevel);
        Assert.Equal(2, snapshot.Chain.Count);
        Assert.False(snapshot.AntiDetectionEligible);
        Assert.False(snapshot.IsPubliclyTrusted);
        Assert.Equal(new[] { "cover.example", "www.cover.example" }, snapshot.CoveredDomains);
        Assert.NotNull(snapshot.ServerCertificateContext);
        Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Warning && entry.Message.Contains("not trusted by the operating system", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(logs.Entries, entry => entry.Message.Contains("HIGH RISK", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ManualPem_EncryptedSeparateKey_RequiresTheCorrectPasswordProvider()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var leaf = root.IssueLeaf(["encrypted.example"]);
        using var directory = new TestDirectory();
        const string password = "unit-test-key-password";
        var certificatePath = directory.WriteText("cert.pem", TestPem.CertificatesOnly(leaf.Certificate));
        var keyPath = directory.WriteText("key.pem", leaf.ExportEncryptedPrivateKeyPem(password));

        var withoutPassword = new CertificateManager(new CoverCertificateOptions
        {
            Source = ManualCertificateSource.Create(new ManualCertificateOptions { PemPath = certificatePath, PemKeyPath = keyPath }),
            Domains = ["encrypted.example"],
        }, ManagerLogger(new TestLoggerFactory()));
        var missing = await withoutPassword.InitializeAsync();
        await withoutPassword.DisposeAsync();
        Assert.False(missing.HasActiveCertificate);
        Assert.NotNull(missing.LastReloadError);
        Assert.Contains("encrypted", missing.LastReloadError, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(password, missing.LastReloadError, StringComparison.Ordinal);

        var wrong = new CertificateManager(new CoverCertificateOptions
        {
            Source = ManualCertificateSource.Create(new ManualCertificateOptions
            {
                PemPath = certificatePath,
                PemKeyPath = keyPath,
                PemKeyPasswordProvider = _ => ValueTask.FromResult<string?>("definitely-not-the-password"),
            }),
            Domains = ["encrypted.example"],
        }, ManagerLogger(new TestLoggerFactory()));
        var wrongStatus = await wrong.InitializeAsync();
        await wrong.DisposeAsync();
        Assert.False(wrongStatus.HasActiveCertificate);
        Assert.NotNull(wrongStatus.LastReloadError);
        Assert.DoesNotContain("definitely-not-the-password", wrongStatus.LastReloadError, StringComparison.Ordinal);

        var passwordCalls = 0;
        await using var accepted = new CertificateManager(new CoverCertificateOptions
        {
            Source = ManualCertificateSource.Create(new ManualCertificateOptions
            {
                PemPath = certificatePath,
                PemKeyPath = keyPath,
                PemKeyPasswordProvider = _ =>
                {
                    passwordCalls++;
                    return ValueTask.FromResult<string?>(password);
                },
            }),
            Domains = ["encrypted.example"],
        }, ManagerLogger(new TestLoggerFactory()));
        var ok = await accepted.InitializeAsync();
        Assert.True(ok.HasActiveCertificate);
        Assert.Null(ok.LastReloadError);
        Assert.Equal(Fingerprint(leaf.Certificate), ok.Sha256Fingerprint);
        Assert.Equal(CertificateTrustLevel.UntrustedChain, ok.TrustLevel);
        Assert.Equal(1, passwordCalls);
    }

    [Fact]
    public async Task ManualPem_RejectsReorderedChain_MissingKey_MalformedMaterial_AndMismatchedKey()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var intermediate = root.CreateIntermediate();
        using var leaf = intermediate.IssueLeaf(["cover.example"]);
        using var other = root.IssueLeaf(["other.example"]);
        using var directory = new TestDirectory();
        var logs = new TestLoggerFactory();

        async Task<CertificateStatus> LoadStatusAsync(string path)
        {
            await using var manager = new CertificateManager(new CoverCertificateOptions
            {
                Source = PemSource(path),
                Domains = ["cover.example"],
            }, ManagerLogger(logs));
            return await manager.InitializeAsync();
        }

        var reordered = await LoadStatusAsync(directory.WriteText("reordered.pem", TestPem.Bundle(leaf, root.Certificate, intermediate.Certificate)));
        Assert.False(reordered.HasActiveCertificate);
        Assert.Contains("not ordered from leaf to root", reordered.LastReloadError, StringComparison.Ordinal);
        Assert.Contains(reordered.Warnings, warning => warning.Code == CertificateWarningCode.ReloadFailed);
        Assert.False(reordered.AntiDetectionEligible);

        var missingIntermediate = await LoadStatusAsync(directory.WriteText("missing-intermediate.pem", TestPem.Bundle(leaf, root.Certificate)));
        Assert.False(missingIntermediate.HasActiveCertificate);
        Assert.Contains("not ordered from leaf to root", missingIntermediate.LastReloadError, StringComparison.Ordinal);

        var missingKey = await LoadStatusAsync(directory.WriteText("certificate-only.pem", TestPem.CertificatesOnly(leaf.Certificate)));
        Assert.False(missingKey.HasActiveCertificate);
        Assert.Contains("No private key PEM block", missingKey.LastReloadError, StringComparison.Ordinal);

        var malformed = await LoadStatusAsync(directory.WriteText("malformed.pem", "this is not PEM material"));
        Assert.False(malformed.HasActiveCertificate);
        Assert.Contains("does not contain a CERTIFICATE block", malformed.LastReloadError, StringComparison.Ordinal);

        var mismatched = await LoadStatusAsync(directory.WriteText("mismatched.pem", leaf.CertificatePem + "\n" + other.PrivateKeyPem));
        Assert.False(mismatched.HasActiveCertificate);
        Assert.Contains("matching pair", mismatched.LastReloadError, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(other.PrivateKeyPem, mismatched.LastReloadError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ManualPfx_LoadsWithPassword_AndRejectsWrongPasswordAmbiguousOrKeylessBundles()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var leaf = root.IssueLeaf(["cover.example"]);
        using var second = root.IssueLeaf(["second.example"]);
        using var directory = new TestDirectory();
        const string password = "unit-test-pfx-password";
        var path = directory.WriteBytes("site.pfx", TestCertificates.ExportPfx(leaf.Certificate, [root.Certificate], password));
        var logs = new TestLoggerFactory();
        var passwordCalls = 0;

        await using (var manager = new CertificateManager(new CoverCertificateOptions
        {
            Source = ManualCertificateSource.Create(new ManualCertificateOptions
            {
                PfxPath = path,
                PfxPasswordProvider = _ =>
                {
                    passwordCalls++;
                    return ValueTask.FromResult<string?>(password);
                },
            }),
            Domains = ["cover.example"],
        }, ManagerLogger(logs)))
        {
            var status = await manager.InitializeAsync();
            Assert.True(status.HasActiveCertificate);
            Assert.Null(status.LastReloadError);
            Assert.Equal(CertificateSourceKind.ManualPfx, status.SourceKind);
            Assert.Equal("manual-pfx", status.SourceName);
            Assert.Equal(CertificateTrustLevel.UntrustedChain, status.TrustLevel);
            Assert.Equal(Fingerprint(leaf.Certificate), status.Sha256Fingerprint);
            Assert.Equal(1, passwordCalls);
            var snapshot = Assert.IsType<CertificateSnapshot>(manager.Current);
            Assert.Single(snapshot.Chain);
        }

        await using (var wrong = new CertificateManager(new CoverCertificateOptions
        {
            Source = ManualCertificateSource.Create(new ManualCertificateOptions
            {
                PfxPath = path,
                PfxPasswordProvider = _ => ValueTask.FromResult<string?>("definitely-wrong-password"),
            }),
            Domains = ["cover.example"],
        }, ManagerLogger(logs)))
        {
            var status = await wrong.InitializeAsync();
            Assert.False(status.HasActiveCertificate);
            Assert.NotNull(status.LastReloadError);
            Assert.Contains("password incorrect", status.LastReloadError, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("definitely-wrong-password", status.LastReloadError, StringComparison.Ordinal);
            Assert.Null(wrong.Current);
        }
        Assert.DoesNotContain(logs.Entries, entry => entry.Message.Contains("definitely-wrong-password", StringComparison.Ordinal));

        var ambiguousCollection = new X509Certificate2Collection { leaf.Certificate, second.Certificate };
        var ambiguousPath = directory.WriteBytes("ambiguous.pfx", ambiguousCollection.Export(X509ContentType.Pkcs12) ?? []);
        await using (var ambiguous = new CertificateManager(new CoverCertificateOptions
        {
            Source = ManualCertificateSource.Create(new ManualCertificateOptions { PfxPath = ambiguousPath }),
            Domains = ["cover.example"],
        }, ManagerLogger(logs)))
        {
            var status = await ambiguous.InitializeAsync();
            Assert.False(status.HasActiveCertificate);
            Assert.Contains("more than one certificate with a private key", status.LastReloadError, StringComparison.Ordinal);
        }

        using var publicLeaf = X509CertificateLoader.LoadCertificate(leaf.Certificate.RawData);
        var keylessCollection = new X509Certificate2Collection { publicLeaf };
        var keylessPath = directory.WriteBytes("keyless.pfx", keylessCollection.Export(X509ContentType.Pkcs12) ?? []);
        await using (var keyless = new CertificateManager(new CoverCertificateOptions
        {
            Source = ManualCertificateSource.Create(new ManualCertificateOptions { PfxPath = keylessPath }),
            Domains = ["cover.example"],
        }, ManagerLogger(logs)))
        {
            var status = await keyless.InitializeAsync();
            Assert.False(status.HasActiveCertificate);
            Assert.Contains("does not contain a certificate with a private key", status.LastReloadError, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ManualSource_PermissionPolicy_RejectsWorldReadableKey_AndCanBeDisabledExplicitly()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var leaf = root.IssueLeaf(["cover.example"]);
        using var directory = new TestDirectory();
        var path = directory.WriteText("site.pem", TestPem.Bundle(leaf, root.Certificate));
        Assert.True(FilePermissionInspector.HasSafePermissions(path, out var baselineError), baselineError);

        TestFilePermissions.MakeWorldReadable(path);

        Assert.False(FilePermissionInspector.HasSafePermissions(path, out var permissionError));
        Assert.NotNull(permissionError);
        Assert.Contains("site.pem", permissionError, StringComparison.Ordinal);

        await using (var enforced = ManualCertificateSource.Create(new ManualCertificateOptions { PemPath = path }))
        {
            var result = await enforced.LoadAsync(CancellationToken.None);
            Assert.False(result.Succeeded);
            Assert.Null(result.Certificate);
            Assert.NotNull(result.Error);
            Assert.Contains("site.pem", result.Error, StringComparison.Ordinal);
        }

        await using var optOut = ManualCertificateSource.Create(new ManualCertificateOptions { PemPath = path, EnforcePrivateFilePermissions = false });
        var allowed = await optOut.LoadAsync(CancellationToken.None);
        Assert.True(allowed.Succeeded);
        Assert.NotNull(allowed.Certificate);
        Assert.Equal(Fingerprint(leaf.Certificate), Fingerprint(allowed.Certificate));
        DisposeLoad(allowed);
    }

    [Fact]
    public async Task SelfSigned_RequiresExplicitOptIn_AndPersistsHighRiskWarningsAcrossReloads()
    {
        var refusedLogs = new TestLoggerFactory();
        await using (var refused = new CertificateManager(new CoverCertificateOptions
        {
            Source = SelfSignedCertificateSource.Create(["cover.example"]),
            Domains = ["cover.example"],
            ExplicitlyAllowSelfSigned = false,
        }, ManagerLogger(refusedLogs)))
        {
            var status = await refused.InitializeAsync();
            Assert.False(status.HasActiveCertificate);
            Assert.Null(refused.Current);
            Assert.NotNull(status.LastReloadError);
            Assert.Contains("Refusing a self-signed certificate", status.LastReloadError, StringComparison.Ordinal);
            Assert.Contains(status.Warnings, warning => warning.Code == CertificateWarningCode.ReloadFailed);
            Assert.False(status.AntiDetectionEligible);
            Assert.False(status.HighRiskSelfSignedInUse);
            Assert.Contains(refusedLogs.Entries, entry => entry.Level == LogLevel.Error && entry.Message.Contains("initial load failed; HTTPS cannot start", StringComparison.Ordinal));
            Assert.DoesNotContain(refusedLogs.Entries, entry => entry.Message.Contains("Cover certificate accepted", StringComparison.Ordinal));
        }

        var logs = new TestLoggerFactory();
        await using var accepted = new CertificateManager(new CoverCertificateOptions
        {
            Source = SelfSignedCertificateSource.Create(["cover.example"], TimeSpan.FromDays(2)),
            Domains = ["cover.example"],
            ExplicitlyAllowSelfSigned = true,
            ExpiryWarningWindow = TimeSpan.FromDays(14),
        }, ManagerLogger(logs));
        var initial = await accepted.InitializeAsync();
        Assert.True(initial.HasActiveCertificate);
        Assert.Equal(CertificateTrustLevel.SelfSigned, initial.TrustLevel);
        Assert.True(initial.HighRiskSelfSignedInUse);
        Assert.False(initial.AntiDetectionEligible);
        Assert.Equal(CertificateSourceKind.SelfSigned, initial.SourceKind);
        Assert.Equal("self-signed", initial.SourceName);
        Assert.Contains(initial.Warnings, warning => warning.Code == CertificateWarningCode.SelfSignedInUse
            && warning.Message.Contains("HIGH RISK", StringComparison.Ordinal)
            && warning.Message.Contains("does not count as anti-detection readiness", StringComparison.Ordinal));
        Assert.Contains(initial.Warnings, warning => warning.Code == CertificateWarningCode.ExpiringSoon);
        var first = Assert.IsType<CertificateSnapshot>(accepted.Current);
        Assert.True(first.IsSelfSigned);
        Assert.False(first.IsPubliclyTrusted);
        Assert.False(first.AntiDetectionEligible);
        Assert.NotNull(first.ServerCertificateContext);
        var highRiskLogsBeforeReload = logs.Entries.Count(entry => entry.Level == LogLevel.Warning && entry.Message.Contains("HIGH RISK", StringComparison.Ordinal));
        Assert.True(highRiskLogsBeforeReload >= 1);
        Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Warning && entry.Message.Contains("does not count as anti-detection readiness", StringComparison.Ordinal));

        var reloaded = await accepted.ReloadAsync();
        Assert.True(reloaded.HasActiveCertificate);
        Assert.True(reloaded.HighRiskSelfSignedInUse);
        Assert.False(reloaded.AntiDetectionEligible);
        Assert.Contains(reloaded.Warnings, warning => warning.Code == CertificateWarningCode.SelfSignedInUse);
        Assert.NotEqual(initial.Sha256Fingerprint, reloaded.Sha256Fingerprint);
        var highRiskLogsAfterReload = logs.Entries.Count(entry => entry.Level == LogLevel.Warning && entry.Message.Contains("HIGH RISK", StringComparison.Ordinal));
        Assert.True(highRiskLogsAfterReload > highRiskLogsBeforeReload);
    }

    [Fact]
    public async Task SelfSignedSource_ValidatesArguments_AndSupportsIpAddresses()
    {
        Assert.Throws<ArgumentException>(() => SelfSignedCertificateSource.Create(Array.Empty<string>()));
        Assert.Throws<ArgumentException>(() => SelfSignedCertificateSource.Create(["bad name"]));
        Assert.Throws<ArgumentOutOfRangeException>(() => SelfSignedCertificateSource.Create(["cover.example"], TimeSpan.FromMinutes(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => SelfSignedCertificateSource.Create(["cover.example"], TimeSpan.FromDays(398)));

        await using var manager = new CertificateManager(new CoverCertificateOptions
        {
            Source = SelfSignedCertificateSource.Create(["127.0.0.1"]),
            Domains = ["127.0.0.1"],
            ExplicitlyAllowSelfSigned = true,
            ExpiryWarningWindow = TimeSpan.FromDays(1),
        }, ManagerLogger(new TestLoggerFactory()));
        var status = await manager.InitializeAsync();
        Assert.True(status.HasActiveCertificate);
        Assert.Null(status.LastReloadError);
        Assert.True(status.HighRiskSelfSignedInUse);
        Assert.Equal(CertificateTrustLevel.SelfSigned, status.TrustLevel);
        Assert.Equal(CertificateWarningCode.SelfSignedInUse, Assert.Single(status.Warnings).Code);
        Assert.Equal(new[] { "127.0.0.1" }, manager.Current!.CoveredDomains);
    }

    [Fact]
    public async Task Manager_RejectsWrongName_ExpiredOrNotYetValid_AndHonorsClockSkewAndWildcards()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        var now = DateTimeOffset.UtcNow;
        using var unrelated = root.IssueLeaf(["other.example"]);
        // Expired beyond the default five-minute clock-skew tolerance.
        using var expired = root.IssueLeaf(["cover.example"], notBefore: now.AddMinutes(-90), notAfter: now.AddMinutes(-10));
        using var future = root.IssueLeaf(["cover.example"], notBefore: now.AddMinutes(10), notAfter: now.AddDays(30));
        using var skewed = root.IssueLeaf(["cover.example"], notBefore: now.AddMinutes(2), notAfter: now.AddDays(30));
        using var wildcard = root.IssueLeaf(["*.cover.example"]);
        using var ipLeaf = root.IssueLeaf(["127.0.0.1"]);
        using var directory = new TestDirectory();

        async Task<CertificateStatus> AttemptAsync(string fileName, IssuedTestCertificate certificate, params string[] domains)
        {
            var path = directory.WriteText(fileName, TestPem.Bundle(certificate, root.Certificate));
            await using var manager = new CertificateManager(new CoverCertificateOptions
            {
                Source = PemSource(path),
                Domains = domains,
            }, ManagerLogger(new TestLoggerFactory()));
            return await manager.InitializeAsync();
        }

        var wrongName = await AttemptAsync("wrong-name.pem", unrelated, "cover.example");
        Assert.False(wrongName.HasActiveCertificate);
        Assert.Contains("does not cover the configured site name", wrongName.LastReloadError, StringComparison.Ordinal);
        Assert.Contains("cover.example", wrongName.LastReloadError, StringComparison.Ordinal);

        var dead = await AttemptAsync("expired.pem", expired, "cover.example");
        Assert.False(dead.HasActiveCertificate);
        Assert.Contains("expired", dead.LastReloadError, StringComparison.OrdinalIgnoreCase);

        var early = await AttemptAsync("future.pem", future, "cover.example");
        Assert.False(early.HasActiveCertificate);
        Assert.Contains("not valid yet", early.LastReloadError, StringComparison.OrdinalIgnoreCase);

        var tolerated = await AttemptAsync("skew.pem", skewed, "cover.example");
        Assert.True(tolerated.HasActiveCertificate);
        Assert.Null(tolerated.LastReloadError);
        Assert.Equal(CertificateTrustLevel.UntrustedChain, tolerated.TrustLevel);
        Assert.Contains(tolerated.Warnings, warning => warning.Code == CertificateWarningCode.UntrustedChain);

        var wildcardCovered = await AttemptAsync("wildcard-www.pem", wildcard, "www.cover.example");
        Assert.True(wildcardCovered.HasActiveCertificate);
        var wildcardApex = await AttemptAsync("wildcard-apex.pem", wildcard, "cover.example");
        Assert.False(wildcardApex.HasActiveCertificate);
        Assert.Contains("does not cover", wildcardApex.LastReloadError, StringComparison.Ordinal);
        var wildcardDeep = await AttemptAsync("wildcard-deep.pem", wildcard, "a.b.cover.example");
        Assert.False(wildcardDeep.HasActiveCertificate);
        Assert.True(CertificateInspection.MatchesDnsPattern("*.cover.example", "www.cover.example"));
        Assert.False(CertificateInspection.MatchesDnsPattern("*.cover.example", "cover.example"));
        Assert.False(CertificateInspection.MatchesDnsPattern("*.cover.example", "a.b.cover.example"));

        var noDomains = await AttemptAsync("no-domains.pem", wildcard);
        Assert.False(noDomains.HasActiveCertificate);
        Assert.Contains("No published domain", noDomains.LastReloadError, StringComparison.Ordinal);

        var ipStatus = await AttemptAsync("ip.pem", ipLeaf, "127.0.0.1");
        Assert.True(ipStatus.HasActiveCertificate);
        var ipMismatch = await AttemptAsync("ip-mismatch.pem", ipLeaf, "127.0.0.2");
        Assert.False(ipMismatch.HasActiveCertificate);
        Assert.Contains("127.0.0.2", ipMismatch.LastReloadError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ReloadFailure_KeepsPreviousSnapshot_AndLaterValidReloadRecovers()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var leafA = root.IssueLeaf(["cover.example"]);
        using var leafB = root.IssueLeaf(["cover.example"]);
        using var leafWrong = root.IssueLeaf(["other.example"]);
        using var directory = new TestDirectory();
        var pemPath = directory.WriteText("live.pem", TestPem.Bundle(leafA, root.Certificate));
        var logs = new TestLoggerFactory();
        await using var manager = new CertificateManager(new CoverCertificateOptions
        {
            Source = PemSource(pemPath, pollInterval: TimeSpan.FromMilliseconds(30)),
            Domains = ["cover.example"],
        }, ManagerLogger(logs));
        var initial = await manager.InitializeAsync();
        var original = Assert.IsType<CertificateSnapshot>(manager.Current);
        Assert.True(initial.HasActiveCertificate);

        File.WriteAllText(pemPath, "this is not a certificate");
        var failed = await manager.ReloadAsync();
        Assert.True(failed.HasActiveCertificate);
        Assert.Same(original, manager.Current);
        Assert.Equal(initial.Sha256Fingerprint, failed.Sha256Fingerprint);
        Assert.NotNull(failed.LastReloadError);
        Assert.Contains("CERTIFICATE", failed.LastReloadError, StringComparison.Ordinal);
        Assert.Equal(1, failed.ConsecutiveReloadFailures);
        Assert.Contains(failed.Warnings, warning => warning.Code == CertificateWarningCode.ReloadFailed);
        Assert.Contains(failed.Warnings, warning => warning.Code == CertificateWarningCode.UntrustedChain);
        Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Error && entry.Message.Contains("reload failed; the previous certificate remains active", StringComparison.Ordinal));
        Assert.False(failed.AntiDetectionEligible);
        Assert.False(failed.HighRiskSelfSignedInUse);

        File.WriteAllText(pemPath, TestPem.Bundle(leafWrong, root.Certificate));
        var failedAgain = await manager.ReloadAsync();
        Assert.Same(original, manager.Current);
        Assert.Equal(2, failedAgain.ConsecutiveReloadFailures);
        Assert.Contains("does not cover", failedAgain.LastReloadError, StringComparison.Ordinal);

        File.WriteAllText(pemPath, TestPem.Bundle(leafB, root.Certificate));
        var recovered = await manager.ReloadAsync();
        var replacement = Assert.IsType<CertificateSnapshot>(manager.Current);
        Assert.NotSame(original, replacement);
        Assert.True(recovered.HasActiveCertificate);
        Assert.Null(recovered.LastReloadError);
        Assert.Equal(0, recovered.ConsecutiveReloadFailures);
        Assert.Equal(Fingerprint(leafB.Certificate), recovered.Sha256Fingerprint);
        Assert.DoesNotContain(recovered.Warnings, warning => warning.Code == CertificateWarningCode.ReloadFailed);
        Assert.Equal(new[] { CertificateWarningCode.UntrustedChain }, recovered.Warnings.Select(warning => warning.Code).ToArray());
        Assert.True(original.Certificate.HasPrivateKey);
    }

    [Fact]
    public async Task ManualPem_Watcher_SignalsChange_AndManagerAutoReloads()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var leafA = root.IssueLeaf(["cover.example"]);
        using var leafB = root.IssueLeaf(["cover.example"]);
        using var directory = new TestDirectory();
        var pemPath = directory.WriteText("watch.pem", TestPem.Bundle(leafA, root.Certificate));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        await using (var source = PemSource(pemPath, watch: true))
        {
            var first = await source.LoadAsync(cts.Token);
            Assert.True(first.Succeeded);
            DisposeLoad(first);
            await using var enumerator = source.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token);
            var pending = enumerator.MoveNextAsync().AsTask();
            File.WriteAllText(pemPath, TestPem.Bundle(leafB, root.Certificate));
            Assert.True(await pending.WaitAsync(TimeSpan.FromSeconds(8)));
            Assert.Equal("certificate files changed", enumerator.Current.Reason);
        }

        var logs = new TestLoggerFactory();
        var fingerprintA = Fingerprint(leafA.Certificate);
        var fingerprintB = Fingerprint(leafB.Certificate);
        var manager = new CertificateManager(new CoverCertificateOptions
        {
            Source = PemSource(pemPath, watch: true),
            Domains = ["cover.example"],
        }, ManagerLogger(logs));
        try
        {
            var initial = await manager.InitializeAsync();
            Assert.Equal(fingerprintB, initial.Sha256Fingerprint);
            manager.StartWatching();
            File.WriteAllText(pemPath, TestPem.Bundle(leafA, root.Certificate));
            var deadline = DateTime.UtcNow.AddSeconds(8);
            while (manager.Current?.Sha256Fingerprint != fingerprintA && DateTime.UtcNow < deadline) await Task.Delay(25);
            Assert.Equal(fingerprintA, manager.Current?.Sha256Fingerprint);
            Assert.Null(manager.Status.LastReloadError);
            Assert.Equal(0, manager.Status.ConsecutiveReloadFailures);
        }
        finally
        {
            await manager.DisposeAsync();
        }
        Assert.Null(manager.Current);
    }

    [Fact]
    public async Task AcmeShapedSource_IsPluggable_AndReloadsOnRenewalSignal()
    {
        using var root = TestCertificateAuthority.CreateRoot();
        using var leafA = root.IssueLeaf(["cover.example"]);
        using var leafB = root.IssueLeaf(["cover.example"]);
        var fingerprintA = Fingerprint(leafA.Certificate);
        var fingerprintB = Fingerprint(leafB.Certificate);
        var useSecond = false;
        var source = new TestCertificateSource("acme-test-stub", CertificateSourceKind.Acme, () =>
        {
            var leaf = useSecond ? leafB : leafA;
            var chain = new X509Certificate2Collection { X509CertificateLoader.LoadCertificate(root.Certificate.RawData) };
            return CertificateLoadResult.Success(leaf.Certificate, chain);
        });
        var logs = new TestLoggerFactory();
        var manager = new CertificateManager(new CoverCertificateOptions
        {
            Source = source,
            Domains = ["cover.example"],
        }, ManagerLogger(logs));
        try
        {
            var initial = await manager.InitializeAsync();
            Assert.True(initial.HasActiveCertificate);
            Assert.Equal(CertificateSourceKind.Acme, initial.SourceKind);
            Assert.Equal("acme-test-stub", initial.SourceName);
            Assert.Equal(fingerprintA, initial.Sha256Fingerprint);
            Assert.Equal(1, source.LoadCalls);
            Assert.Equal(CertificateTrustLevel.UntrustedChain, initial.TrustLevel);

            manager.StartWatching();
            useSecond = true;
            source.Signal("renewed");
            var deadline = DateTime.UtcNow.AddSeconds(8);
            while (manager.Current?.Sha256Fingerprint != fingerprintB && DateTime.UtcNow < deadline) await Task.Delay(25);
            Assert.Equal(fingerprintB, manager.Current?.Sha256Fingerprint);
            Assert.Null(manager.Status.LastReloadError);
            Assert.True(source.LoadCalls >= 2);
            Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Debug && entry.Message.Contains("Certificate source signalled a reload", StringComparison.Ordinal));
        }
        finally
        {
            await manager.DisposeAsync();
        }
        Assert.True(source.Disposed);
    }

    [Fact]
    public void ManualCertificateSource_RejectsInvalidOptions()
    {
        Assert.Throws<ArgumentException>(() => ManualCertificateSource.Create(new ManualCertificateOptions()));
        Assert.Throws<ArgumentException>(() => ManualCertificateSource.Create(new ManualCertificateOptions { PemPath = "a.pem", PfxPath = "a.pfx" }));
        Assert.Throws<ArgumentException>(() => ManualCertificateSource.Create(new ManualCertificateOptions { PfxPath = "a.pfx", PemKeyPath = "a.key" }));
        Assert.Throws<ArgumentException>(() => ManualCertificateSource.Create(new ManualCertificateOptions { PemKeyPath = "a.key" }));
        Assert.Throws<ArgumentOutOfRangeException>(() => ManualCertificateSource.Create(new ManualCertificateOptions { PemPath = "a.pem", PollInterval = TimeSpan.FromMilliseconds(1) }));
    }
}
