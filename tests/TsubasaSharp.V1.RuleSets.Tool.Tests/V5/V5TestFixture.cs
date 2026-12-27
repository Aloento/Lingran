using System.Text;
using TsubasaSharp.V1.RuleSets.Tool.V5;

namespace TsubasaSharp.V1.RuleSets.Tool.Tests.V5;

/// <summary>Synthetic, network-free source used to exercise the production-shaped v5 pipeline.</summary>
internal static class V5TestFixture
{
    public const string ReleaseLabel = "synthetic-v1";
    public const string GeneratedAt = "2026-12-27T06:55:40.484Z";
    public const string LicenseText = "Synthetic license fixture, not the pinned legal text.\n";
    public const string NoticeText = "Synthetic notice fixture.\n";
    public const string ReleaseMetadataText = "{\"synthetic\":true}\n";
    public const string ReleaseMetadataFileName = "release-synthetic.json";

    public static SourceReleasePin Create(string sourceDirectory)
    {
        var manifest = TestBundleFixture.CreateSource(sourceDirectory);
        var license = Encoding.UTF8.GetBytes(LicenseText);
        var notice = Encoding.UTF8.GetBytes(NoticeText);
        var metadata = Encoding.UTF8.GetBytes(ReleaseMetadataText);
        File.WriteAllBytes(Path.Combine(sourceDirectory, "LICENSE"), license);
        File.WriteAllBytes(Path.Combine(sourceDirectory, "NOTICE.md"), notice);
        File.WriteAllBytes(Path.Combine(sourceDirectory, ReleaseMetadataFileName), metadata);
        return new SourceReleasePin(
            ReleaseLabel,
            "tests.invalid/synthetic",
            "https://example.invalid/releases/synthetic-v1",
            TestBundleFixture.Sha256Hex(manifest),
            GeneratedAt,
            ["set-one", "set-two"],
            3,
            TestBundleFixture.Sha256Hex(license),
            TestBundleFixture.Sha256Hex(notice),
            ReleaseMetadataFileName,
            metadata.LongLength,
            TestBundleFixture.Sha256Hex(metadata));
    }
}
