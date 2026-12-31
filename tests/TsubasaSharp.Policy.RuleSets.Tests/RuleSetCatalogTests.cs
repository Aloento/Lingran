using System.Runtime.InteropServices;
using TsubasaSharp.RuleSets;

namespace TsubasaSharp.Policy.RuleSets.Tests;

public sealed class RuleSetCatalogTests
{
    [Fact]
    public void Available_set_resolves_with_declared_identity_for_any_or_equal_required_version()
    {
        RuleSetCatalog catalog = TestRuleSets.Catalog();

        RuleSetResolution first = catalog.Resolve(TestRuleSets.Id, null);
        RuleSetResolution equal = catalog.Resolve(TestRuleSets.Id, TestRuleSets.Version);
        RuleSetResolution whitespace = catalog.Resolve(TestRuleSets.Id, "   ");
        RuleSetResolution repeated = catalog.Resolve(TestRuleSets.Id, null);

        Assert.Equal(RuleSetResolutionStatus.Resolved, first.Status);
        Assert.NotNull(first.Matcher);
        Assert.Equal(TestRuleSets.Id, first.Matcher!.Id);
        Assert.Equal(TestRuleSets.Version, first.Matcher.Version);
        Assert.Equal(TestRuleSets.Version, first.ResolvedVersion);
        Assert.Null(first.Message);
        Assert.Equal(RuleSetResolutionStatus.Resolved, equal.Status);
        Assert.Equal(RuleSetResolutionStatus.Resolved, whitespace.Status);
        Assert.Equal(RuleSetResolutionStatus.Resolved, repeated.Status);
        Assert.Same(first.Matcher, equal.Matcher);
        Assert.Same(first.Matcher, repeated.Matcher);
    }

    [Fact]
    public void Requested_version_mismatch_reports_declared_version_without_a_matcher()
    {
        RuleSetResolution result = TestRuleSets.Catalog().Resolve(TestRuleSets.Id, "2.0.0");

        Assert.Equal(RuleSetResolutionStatus.VersionMismatch, result.Status);
        Assert.Null(result.Matcher);
        Assert.Equal(TestRuleSets.Version, result.ResolvedVersion);
        Assert.Contains("2.0.0", result.Message ?? string.Empty);
        Assert.Contains(TestRuleSets.Version, result.Message ?? string.Empty);
    }

    [Fact]
    public void Unknown_ids_are_not_found_and_lookup_is_case_sensitive()
    {
        RuleSetCatalog catalog = TestRuleSets.Catalog();

        RuleSetResolution missing = catalog.Resolve("missing-rules", TestRuleSets.Version);
        RuleSetResolution wrongCase = catalog.Resolve("Fixture-Rules", null);
        RuleSetResolution empty = RuleSetCatalog.Empty.Resolve(TestRuleSets.Id, null);

        Assert.Equal(RuleSetResolutionStatus.NotFound, missing.Status);
        Assert.Null(missing.Matcher);
        Assert.Null(missing.ResolvedVersion);
        Assert.Contains("missing-rules", missing.Message ?? string.Empty);
        Assert.Equal(RuleSetResolutionStatus.NotFound, wrongCase.Status);
        Assert.Equal(RuleSetResolutionStatus.NotFound, empty.Status);
        Assert.Equal(RuleSetResolutionStatus.NotFound, RuleSetCatalog.Empty.Resolve("missing-rules", null).Status);
    }

    [Theory]
    [InlineData(RuleSetFixture.UnsupportedVersion, RuleSetCatalogEntryStatus.Unsupported, RuleSetResolutionStatus.Unsupported)]
    [InlineData(RuleSetFixture.AdGuard, RuleSetCatalogEntryStatus.Unsupported, RuleSetResolutionStatus.Unsupported)]
    [InlineData(RuleSetFixture.UnsupportedRegex, RuleSetCatalogEntryStatus.Unsupported, RuleSetResolutionStatus.Unsupported)]
    [InlineData(RuleSetFixture.Corrupt, RuleSetCatalogEntryStatus.Unavailable, RuleSetResolutionStatus.Unavailable)]
    public void Load_failures_are_classified_and_never_resolve_to_a_matcher(
        RuleSetFixture fixture,
        RuleSetCatalogEntryStatus expectedEntryStatus,
        RuleSetResolutionStatus expectedResolutionStatus)
    {
        RuleSetCatalog catalog = TestRuleSets.Catalog(fixture);

        RuleSetCatalogEntry entry = Assert.Single(catalog.Entries);
        RuleSetResolution anyVersion = catalog.Resolve(TestRuleSets.Id, null);
        RuleSetResolution equalVersion = catalog.Resolve(TestRuleSets.Id, TestRuleSets.Version);

        Assert.Equal(TestRuleSets.Id, entry.Id);
        Assert.Equal(TestRuleSets.Version, entry.Version);
        Assert.Equal(expectedEntryStatus, entry.Status);
        Assert.False(string.IsNullOrWhiteSpace(entry.Message));
        Assert.Equal(expectedResolutionStatus, anyVersion.Status);
        Assert.Null(anyVersion.Matcher);
        Assert.Null(anyVersion.ResolvedVersion);
        Assert.False(string.IsNullOrWhiteSpace(anyVersion.Message));
        Assert.Contains("fixture-rules", anyVersion.Message ?? string.Empty);
        Assert.Equal(expectedResolutionStatus, equalVersion.Status);
        Assert.Null(equalVersion.Matcher);
    }

    [Theory]
    [InlineData(RuleSetFixture.UnsupportedVersion)]
    [InlineData(RuleSetFixture.AdGuard)]
    [InlineData(RuleSetFixture.UnsupportedRegex)]
    [InlineData(RuleSetFixture.Corrupt)]
    public void Version_mismatch_uses_declared_metadata_even_when_the_payload_cannot_load(RuleSetFixture fixture)
    {
        RuleSetCatalog catalog = TestRuleSets.Catalog(fixture);

        RuleSetResolution result = catalog.Resolve(TestRuleSets.Id, "2.0.0");

        Assert.Equal(RuleSetResolutionStatus.VersionMismatch, result.Status);
        Assert.Null(result.Matcher);
        Assert.Equal(TestRuleSets.Version, result.ResolvedVersion);
        Assert.Contains("2.0.0", result.Message ?? string.Empty);
    }

    [Fact]
    public void Entries_are_ordinal_sorted_and_keep_failure_diagnostics()
    {
        RuleSetCatalog catalog = new([
            new RuleSetAsset("zeta", "2.0.0", TestRuleSets.Payload(RuleSetFixture.Valid)),
            new RuleSetAsset("alpha", "1.0.0", TestRuleSets.Payload(RuleSetFixture.UnsupportedVersion)),
            new RuleSetAsset("Alpha", "3.0.0", TestRuleSets.Payload(RuleSetFixture.AdGuard)),
            new RuleSetAsset("bravo", "4.0.0", TestRuleSets.Payload(RuleSetFixture.Corrupt)),
        ], RuleSetLimits.Default);

        Assert.Equal(["Alpha", "alpha", "bravo", "zeta"], catalog.Entries.Select(e => e.Id).ToArray());
        Assert.Equal(
            [
                RuleSetCatalogEntryStatus.Unsupported,
                RuleSetCatalogEntryStatus.Unsupported,
                RuleSetCatalogEntryStatus.Unavailable,
                RuleSetCatalogEntryStatus.Available,
            ],
            catalog.Entries.Select(e => e.Status).ToArray());
        Assert.All(catalog.Entries.Where(e => e.Status != RuleSetCatalogEntryStatus.Available),
            entry => Assert.False(string.IsNullOrWhiteSpace(entry.Message)));
        Assert.Null(catalog.Entries[^1].Message);
        Assert.Equal(RuleSetResolutionStatus.Resolved, catalog.Resolve("zeta", null).Status);
        Assert.Equal(RuleSetResolutionStatus.Unsupported, catalog.Resolve("alpha", null).Status);
        Assert.Equal(RuleSetResolutionStatus.Unavailable, catalog.Resolve("bravo", null).Status);
    }

    [Fact]
    public void Asset_list_is_snapshotted_and_entries_cannot_be_changed_by_the_caller()
    {
        List<RuleSetAsset> assets = [TestRuleSets.Asset()];
        RuleSetCatalog catalog = new(assets, RuleSetLimits.Default);
        assets.Clear();

        Assert.Single(catalog.Entries);
        Assert.Equal(RuleSetResolutionStatus.Resolved, catalog.Resolve(TestRuleSets.Id, TestRuleSets.Version).Status);
        Assert.False(catalog.Entries is RuleSetCatalogEntry[]);
    }

    [Fact]
    public void Asset_payload_is_a_defensive_copy_in_both_directions()
    {
        byte[] source = TestRuleSets.Payload(RuleSetFixture.Valid);
        RuleSetAsset asset = new(TestRuleSets.Id, TestRuleSets.Version, source);

        source[0] = 0;
        Assert.Equal(TestRuleSets.Payload(RuleSetFixture.Valid), asset.Encoded.ToArray());

        Assert.True(MemoryMarshal.TryGetArray(asset.Encoded, out ArraySegment<byte> exposed));
        Assert.NotNull(exposed.Array);
        exposed.Array![0] = 0;
        Assert.Equal(TestRuleSets.Payload(RuleSetFixture.Valid), asset.Encoded.ToArray());
        Assert.Equal(RuleSetResolutionStatus.Resolved, TestRuleSets.Catalog().Resolve(TestRuleSets.Id, null).Status);
    }

    [Fact]
    public void Duplicate_ids_and_invalid_asset_arguments_are_rejected()
    {
        RuleSetAsset[] duplicate = [TestRuleSets.Asset(), TestRuleSets.Asset(version: "2.0.0")];

        Assert.Throws<ArgumentException>(() => new RuleSetCatalog(duplicate, RuleSetLimits.Default));
        Assert.Throws<ArgumentException>(() => new RuleSetCatalog(new RuleSetAsset[] { null! }, RuleSetLimits.Default));
        Assert.Throws<ArgumentNullException>(() => new RuleSetCatalog((IEnumerable<RuleSetAsset>)null!, RuleSetLimits.Default));
        Assert.Throws<ArgumentException>(() => new RuleSetAsset(" ", "1.0.0", TestRuleSets.Payload(RuleSetFixture.Valid)));
        Assert.Throws<ArgumentException>(() => new RuleSetAsset(TestRuleSets.Id, " ", TestRuleSets.Payload(RuleSetFixture.Valid)));
        Assert.Throws<ArgumentNullException>(() => TestRuleSets.Catalog().Resolve(null!, null));
    }
}
