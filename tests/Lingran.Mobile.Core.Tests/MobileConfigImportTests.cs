using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Lingran.Config;
using Lingran.Mobile.Core.Import;
using Lingran.Mobile.Core.L3;
using Xunit;

namespace Lingran.Mobile.Core.Tests;

public sealed class MobileConfigImportTests
{
    private sealed class TempDirectory : IDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), "lingran-mobile-import-" + Guid.NewGuid().ToString("N"));

        public TempDirectory() => Directory.CreateDirectory(Root);

        public string Combine(string name) => Path.Combine(Root, name.Replace('/', Path.DirectorySeparatorChar));

        public void Dispose()
        {
            try { Directory.Delete(Root, recursive: true); } catch (Exception) { }
        }
    }

    private static string MobileConfig(
        string endpoint = "https://127.0.0.1:4433/lingran",
        string? serverName = "l3.test",
        string kind = "environment",
        string name = "MOBILE_L3_TOKEN",
        bool includeCredential = true,
        bool includeL3 = true,
        string captureJson = "{ \"mode\": \"full\" }",
        string nodeId = "edge-a",
        int port = 4433,
        int requestedMtu = 1400,
        string? extraTopLevel = null)
    {
        string serverNameField = serverName is null ? string.Empty : "\"serverName\": " + JsonSerializer.Serialize(serverName) + ", ";
        string credentialField = includeCredential
            ? "\"credential\": { \"kind\": \"" + kind + "\", \"name\": " + JsonSerializer.Serialize(name) + " }, "
            : string.Empty;
        string l3Field = includeL3
            ? ", " + "\"l3\": { \"nodeId\": " + JsonSerializer.Serialize(nodeId) + ", \"port\": " + port + ", \"capture\": " + captureJson + ", \"requestedMtu\": " + requestedMtu + " }"
            : string.Empty;
        string extraField = string.IsNullOrEmpty(extraTopLevel) ? string.Empty : ", " + extraTopLevel;
        return "{\n" +
               "  \"version\": 1,\n" +
               "  \"nodes\": [{\n" +
               "    \"id\": \"edge-a\",\n" +
               "    \"endpoint\": " + JsonSerializer.Serialize(endpoint) + ",\n" +
               "    " + serverNameField + credentialField + "\n" +
               "    \"name\": \"Edge A\"\n" +
               "  }],\n" +
               "  \"pools\": [{ \"id\": \"primary\", \"members\": [\"edge-a\"], \"selector\": \"auto\" }],\n" +
               "  \"policy\": { \"defaultPool\": \"primary\" }" +
               l3Field + extraField + "\n" +
               "}";
    }

    private static string CertificatePem(X509Certificate2 certificate) =>
        PemEncoding.WriteString("CERTIFICATE", certificate.RawData) + "\n";

    private static string Describe(MobileConfigPreview preview) =>
        string.Join(" | ", preview.Diagnostics.Select(d => d.Code + "@" + d.Path + ": " + d.Message));

    private static string Describe(MobileTrustRootPreview preview) =>
        string.Join(" | ", preview.Diagnostics.Select(d => d.Code + "@" + d.Path + ": " + d.Message));

    [Fact]
    public void Valid_mobile_document_previews_non_secret_summary_and_requires_l3()
    {
        string json = MobileConfig();
        MobileConfigPreview preview = MobileConfigImporter.PreviewConfig(json);

        Assert.True(preview.IsValid, Describe(preview));
        Assert.NotNull(preview.Summary);
        MobileConfigSummary summary = preview.Summary!;
        Assert.Equal(1, summary.NodeCount);
        Assert.Equal(1, summary.PoolCount);
        Assert.Equal("edge-a", summary.L3NodeId);
        Assert.Equal("127.0.0.1", summary.EndpointHost);
        Assert.Equal(4433, summary.Port);
        Assert.Equal(1400, summary.RequestedMtu);
        Assert.Equal(L3ClientCaptureMode.Full, summary.CaptureMode);
        Assert.Equal(0, summary.CaptureRouteCount);
        Assert.Empty(preview.Diagnostics);
        Assert.True(MobileConfigImporter.PreviewConfig("\uFEFF" + json).IsValid);

        MobileConfigPreview missingL3 = MobileConfigImporter.PreviewConfig(MobileConfig(includeL3: false));
        Assert.False(missingL3.IsValid);
        Assert.Equal("mobile.l3.not_configured", Assert.Single(missingL3.Diagnostics).Code);
    }

    [Fact]
    public void Preview_rejects_oversized_non_utf8_unknown_fields_and_never_echoes_values()
    {
        MobileConfigPreview oversized = MobileConfigImporter.PreviewConfig(new string('a', ConfigLimits.MaxDocumentBytes + 1));
        Assert.False(oversized.IsValid);
        Assert.Equal(ConfigErrorCodes.DocumentTooLarge, Assert.Single(oversized.Diagnostics).Code);

        MobileConfigPreview badUtf16 = MobileConfigImporter.PreviewConfig("{\"version\":1,\"note\":\"\uD800\"}");
        Assert.False(badUtf16.IsValid);
        Assert.Equal("mobile.import.error.not_utf8", Assert.Single(badUtf16.Diagnostics).Code);

        MobileConfigPreview badUtf8 = MobileConfigImporter.PreviewConfig(new byte[] { 0x7B, 0xFF, 0x7D });
        Assert.False(badUtf8.IsValid);
        Assert.Equal("mobile.import.error.not_utf8", Assert.Single(badUtf8.Diagnostics).Code);

        // privacy-scan: allow-next-line secret.assignment reason="Synthetic negative-test sentinel used only to prove config import rejects unknown fields and never echoes it"
        const string secretValue = "import-secret-value-must-not-echo";
        string withUnknown = MobileConfig(extraTopLevel: "\"authToken\": \"" + secretValue + "\"");
        MobileConfigPreview unknown = MobileConfigImporter.PreviewConfig(withUnknown);
        Assert.False(unknown.IsValid);
        Assert.Contains(unknown.Diagnostics, d => d.Code == ConfigErrorCodes.UnknownField);
        Assert.DoesNotContain(secretValue, Describe(unknown));
    }

    [Fact]
    public void Preview_rejects_store_and_missing_credentials_and_accepts_valid_split_capture()
    {
        MobileConfigPreview store = MobileConfigImporter.PreviewConfig(MobileConfig(kind: "store"));
        Assert.False(store.IsValid);
        Assert.Equal("mobile.l3.credential_unsupported", Assert.Single(store.Diagnostics).Code);

        MobileConfigPreview missingCredential = MobileConfigImporter.PreviewConfig(MobileConfig(includeCredential: false));
        Assert.False(missingCredential.IsValid);
        Assert.Equal("mobile.l3.credential_missing", Assert.Single(missingCredential.Diagnostics).Code);

        MobileConfigPreview badRoute = MobileConfigImporter.PreviewConfig(
            MobileConfig(captureJson: "{ \"mode\": \"split\", \"routes\": [\"10.0.0.0/33\"] }"));
        Assert.False(badRoute.IsValid);
        Assert.Contains(badRoute.Diagnostics, d => d.Code == ConfigErrorCodes.InvalidCidr);

        MobileConfigPreview split = MobileConfigImporter.PreviewConfig(
            MobileConfig(captureJson: "{ \"mode\": \"split\", \"routes\": [\"10.0.0.0/8\", \"2001:db8::/32\"] }"));
        Assert.True(split.IsValid, Describe(split));
        Assert.Equal(L3ClientCaptureMode.Split, split.Summary!.CaptureMode);
        Assert.Equal(2, split.Summary!.CaptureRouteCount);

        MobileConfigPreview ipv6Only = MobileConfigImporter.PreviewConfig(
            MobileConfig(captureJson: "{ \"mode\": \"split\", \"routes\": [\"2001:db8::/32\"] }"));
        Assert.False(ipv6Only.IsValid);
    }

    [Fact]
    public void Trust_root_preview_requires_only_valid_certificate_blocks_within_limits()
    {
        using MobileSyntheticCertificate certificates = MobileSyntheticCertificate.Create("l3.test");
        string pem = CertificatePem(certificates.Root);

        MobileTrustRootPreview valid = MobileConfigImporter.PreviewTrustRoots(Encoding.UTF8.GetBytes(pem));
        Assert.True(valid.IsValid, Describe(valid));
        Assert.Equal(1, valid.CertificateCount);
        Assert.True(MobileConfigImporter.PreviewTrustRoots(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(pem)).ToArray()).IsValid);
        Assert.True(MobileConfigImporter.PreviewTrustRoots(pem).IsValid);

        MobileTrustRootPreview empty = MobileConfigImporter.PreviewTrustRoots(string.Empty);
        Assert.False(empty.IsValid);
        Assert.Equal("mobile.l3.trust_root_invalid", Assert.Single(empty.Diagnostics).Code);

        string privateKey = PemEncoding.WriteString("PRIVATE KEY", new byte[32]);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(privateKey).IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots("prefix\n" + pem).IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(pem + "suffix").IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(Encoding.UTF8.GetBytes(pem + privateKey)).IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(string.Concat(Enumerable.Repeat(pem, 33))).IsValid);
        Assert.False(MobileConfigImporter.PreviewTrustRoots(new byte[] { 0xFF, 0xFE }).IsValid);

        MobileTrustRootPreview tooLarge = MobileConfigImporter.PreviewTrustRoots(new byte[MobileL3ConfigurationLoader.MaxTrustRootBytes + 1]);
        Assert.False(tooLarge.IsValid);
        Assert.Equal("mobile.l3.trust_root_too_large", Assert.Single(tooLarge.Diagnostics).Code);
    }

    [Fact]
    public async Task Store_atomically_writes_valid_config_and_trust_roots_and_keeps_old_files_on_failure()
    {
        using var temp = new TempDirectory();
        string l3Directory = temp.Combine("files/l3");
        var store = new MobileConfigImportStore(
            Path.Combine(l3Directory, "client.json"),
            Path.Combine(l3Directory, "trust-roots.pem"));
        string config = MobileConfig();

        MobileImportWriteResult first = await store.ImportConfigAsync("\uFEFF" + config);
        Assert.True(first.IsSuccess);
        Assert.Equal(config, await File.ReadAllTextAsync(store.ConfigPath));
        Assert.True(File.Exists(store.ConfigPath));
        Assert.False(Directory.Exists(Path.Combine(l3Directory, "secrets")));

        const string replacement = "{ \"version\": 1, \"broken\": true }";
        MobileImportWriteResult rejected = await store.ImportConfigAsync(replacement);
        Assert.False(rejected.IsSuccess);
        Assert.NotEmpty(rejected.Diagnostics);
        Assert.Equal(config, await File.ReadAllTextAsync(store.ConfigPath));

        using MobileSyntheticCertificate certificates = MobileSyntheticCertificate.Create("l3.test");
        byte[] pemBytes = Encoding.UTF8.GetBytes(CertificatePem(certificates.Root));
        Assert.True((await store.ImportTrustRootsAsync(pemBytes)).IsSuccess);
        Assert.Equal(pemBytes, await File.ReadAllBytesAsync(store.TrustRootPath));
        MobileImportWriteResult badRoots = await store.ImportTrustRootsAsync(Encoding.UTF8.GetBytes("not a pem"));
        Assert.False(badRoots.IsSuccess);
        Assert.Equal(pemBytes, await File.ReadAllBytesAsync(store.TrustRootPath));

        string[] leftovers = Directory.GetFiles(l3Directory, "*.tmp");
        Assert.Empty(leftovers);
        Assert.Equal(2, Directory.GetFiles(l3Directory).Length);
        Assert.False(Directory.Exists(Path.Combine(l3Directory, "secrets")));
    }

    [Fact]
    public async Task Store_write_failure_preserves_previous_content_and_cleans_temporary_files()
    {
        using var temp = new TempDirectory();
        string directory = temp.Combine("l3");
        Directory.CreateDirectory(directory);
        string configPath = Path.Combine(directory, "client.json");
        await File.WriteAllTextAsync(configPath, "old-content");
        var store = new MobileConfigImportStore(configPath, Path.Combine(directory, "trust-roots.pem"));

        Directory.CreateDirectory(Path.Combine(directory, "blocked"));
        var blockedStore = new MobileConfigImportStore(
            Path.Combine(directory, "blocked"), Path.Combine(directory, "blocked-trust.pem"));
        MobileImportWriteResult blocked = await blockedStore.ImportConfigAsync(MobileConfig());
        Assert.False(blocked.IsSuccess);
        Assert.Equal("mobile.import.write_failed", blocked.Diagnostics[0].Code);
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(configPath)!, "*.tmp"));
        Assert.Equal("old-content", await File.ReadAllTextAsync(configPath));

        MobileImportWriteResult ok = await store.ImportConfigAsync(MobileConfig());
        Assert.True(ok.IsSuccess);
        Assert.NotEqual("old-content", await File.ReadAllTextAsync(configPath));
    }

    [Fact]
    public async Task Bounded_file_reader_reports_size_and_read_failures()
    {
        byte[] data = Enumerable.Range(0, 10).Select(i => (byte)i).ToArray();
        MobileImportFileRead exact = await MobileImportFile.ReadBoundedAsync(new MemoryStream(data), 10);
        Assert.True(exact.IsSuccess);
        Assert.Equal(data, exact.Bytes);

        MobileImportFileRead tooLarge = await MobileImportFile.ReadBoundedAsync(new MemoryStream(data), 9);
        Assert.False(tooLarge.IsSuccess);
        Assert.Equal("mobile.import.error.too_large", tooLarge.ErrorCode);

        var disposed = new MemoryStream(data);
        disposed.Dispose();
        MobileImportFileRead failed = await MobileImportFile.ReadBoundedAsync(disposed, 10);
        Assert.False(failed.IsSuccess);
        Assert.Equal("mobile.import.error.read", failed.ErrorCode);
    }

    [Fact]
    public async Task View_model_validates_previews_confirms_and_keeps_the_old_file_when_editing_invalidates_the_draft()
    {
        using var temp = new TempDirectory();
        string l3Directory = temp.Combine("l3");
        var store = new MobileConfigImportStore(
            Path.Combine(l3Directory, "client.json"), Path.Combine(l3Directory, "trust-roots.pem"));
        var changes = new List<string?>();
        var viewModel = new MobileImportViewModel(store,
            key => "T:" + key,
            (key, args) => "F:" + key + ":" + string.Join(",", args));
        viewModel.PropertyChanged += (_, args) => changes.Add(args.PropertyName);

        Assert.Equal("T:mobile.import.title", viewModel.ImportTitle);
        Assert.False(viewModel.ConfirmEnabled);
        Assert.False(await viewModel.ConfirmConfigAsync());
        Assert.Contains(store.ConfigPath, viewModel.DestinationText);
        Assert.Contains(store.TrustRootPath, viewModel.TrustDestinationText);

        string config = MobileConfig();
        viewModel.ImportText = config;
        Assert.True(viewModel.HasConfigPreview);
        Assert.True(viewModel.ConfigPreviewValid);
        Assert.True(viewModel.ConfirmEnabled);
        Assert.StartsWith("F:mobile.import.preview.valid:1,1,edge-a,127.0.0.1,4433", viewModel.ConfigPreviewTitle);
        Assert.Empty(viewModel.ConfigDiagnosticLines);

        Assert.True(await viewModel.ConfirmConfigAsync());
        Assert.True(viewModel.HasSuccessStatus);
        Assert.False(viewModel.HasErrorStatus);
        Assert.Contains("mobile.import.confirmed", viewModel.StatusText);
        Assert.Contains(store.ConfigPath, viewModel.StatusText);
        Assert.Equal(config, await File.ReadAllTextAsync(store.ConfigPath));

        viewModel.ImportText = "{ \"version\": 1 }";
        Assert.True(viewModel.HasConfigPreview);
        Assert.True(viewModel.ConfigPreviewInvalid);
        Assert.False(viewModel.ConfirmEnabled);
        Assert.NotEmpty(viewModel.ConfigDiagnosticLines);
        Assert.False(await viewModel.ConfirmConfigAsync());
        Assert.Equal(config, await File.ReadAllTextAsync(store.ConfigPath));
        Assert.Contains(string.Empty, changes);
    }

    [Fact]
    public async Task View_model_handles_file_bytes_clipboard_and_trust_root_previews()
    {
        using var temp = new TempDirectory();
        string l3Directory = temp.Combine("l3");
        var store = new MobileConfigImportStore(
            Path.Combine(l3Directory, "client.json"), Path.Combine(l3Directory, "trust-roots.pem"));
        var viewModel = new MobileImportViewModel(store, key => key, (key, args) => key + ":" + string.Join(",", args));
        string config = MobileConfig();
        byte[] bomConfig = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(config)).ToArray();

        viewModel.LoadConfigFromBytes(bomConfig);
        Assert.Equal(config, viewModel.ImportText);
        Assert.True(viewModel.ConfigPreviewValid);
        Assert.True(viewModel.ConfirmEnabled);
        Assert.False(viewModel.HasErrorStatus);

        viewModel.LoadConfigFromBytes(new byte[] { 0x7B, 0xFF, 0x7D });
        Assert.Equal(string.Empty, viewModel.ImportText);
        Assert.True(viewModel.ConfigPreviewInvalid);
        Assert.False(viewModel.ConfirmEnabled);
        Assert.True(viewModel.HasErrorStatus);
        Assert.Contains("mobile.import.error.not_utf8", viewModel.StatusText);

        viewModel.ImportText = config;
        viewModel.ApplyClipboardText(null);
        Assert.Equal(config, viewModel.ImportText);
        Assert.True(viewModel.ConfigPreviewValid);
        Assert.True(viewModel.HasErrorStatus);
        Assert.Contains("mobile.import.error.clipboard_empty", viewModel.StatusText);

        viewModel.ApplyClipboardText(config);
        Assert.False(viewModel.HasStatus);
        Assert.True(viewModel.ConfigPreviewValid);

        viewModel.ReportReadError("mobile.import.error.too_large");
        Assert.True(viewModel.HasErrorStatus);
        Assert.Contains("mobile.import.error.too_large", viewModel.StatusText);
        viewModel.ReportUnavailable();
        Assert.Contains("mobile.import.error.unavailable", viewModel.StatusText);

        using MobileSyntheticCertificate certificates = MobileSyntheticCertificate.Create("l3.test");
        byte[] pemBytes = Encoding.UTF8.GetBytes(CertificatePem(certificates.Root));
        viewModel.PreviewTrustRoots(Encoding.UTF8.GetBytes("bad pem"));
        Assert.True(viewModel.HasTrustPreview);
        Assert.True(viewModel.TrustPreviewInvalid);
        Assert.False(viewModel.CanConfirmTrustRoots);
        Assert.False(await viewModel.ConfirmTrustRootsAsync());
        Assert.False(File.Exists(store.TrustRootPath));

        viewModel.PreviewTrustRoots(pemBytes);
        Assert.True(viewModel.TrustPreviewValid);
        Assert.True(viewModel.CanConfirmTrustRoots);
        Assert.Equal("mobile.import.trust.valid:1", viewModel.TrustPreviewTitle);
        Assert.True(await viewModel.ConfirmTrustRootsAsync());
        Assert.Equal(pemBytes, await File.ReadAllBytesAsync(store.TrustRootPath));
        Assert.True(viewModel.HasSuccessStatus);
        Assert.Contains("mobile.import.trust.confirmed", viewModel.StatusText);
        Assert.Contains(store.TrustRootPath, viewModel.StatusText);

        viewModel.RefreshText();
    }

    [Fact]
    public async Task View_model_without_a_store_reports_unavailable_destination_and_cannot_confirm()
    {
        var viewModel = new MobileImportViewModel(null, key => "T:" + key, (key, args) => "F:" + key);
        viewModel.ImportText = MobileConfig();

        Assert.Equal("T:mobile.import.destination.unavailable", viewModel.DestinationText);
        Assert.Equal("T:mobile.import.destination.unavailable", viewModel.TrustDestinationText);
        Assert.True(viewModel.ConfigPreviewValid);
        Assert.False(viewModel.ConfirmEnabled);
        Assert.False(await viewModel.ConfirmConfigAsync());
        Assert.False(viewModel.CanConfirmTrustRoots);
        Assert.False(await viewModel.ConfirmTrustRootsAsync());
    }
}
