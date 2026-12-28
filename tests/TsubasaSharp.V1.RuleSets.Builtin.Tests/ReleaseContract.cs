namespace TsubasaSharp.V1.RuleSets.Builtin.Tests;

/// <summary>
/// Independently pinned release facts. These values were copied from the canonical v20261227 manifest
/// and are deliberately not read back from the production loader when testing it.
/// </summary>
internal static class ReleaseContract
{
    internal const string ReleaseId = "v20261227";
    internal const string ManifestSha256 = "2535d7b9accecf5406fa4595d1112da01246f5122e663912f0d61fc6c58f2637";
    internal const int ManifestBytes = 11721;
    internal const int TotalRules = 38;
    internal const int TotalConditions = 66;
    internal const int TotalEntries = 320135;
    internal const int TotalManifestEntries = 320131;
    internal const int TotalDistinctEntries = 312007;
    internal const int TotalOutputBytes = 1950339;
    internal const int TotalDomain = 2109;
    internal const int TotalDomainSuffix = 258614;
    internal const int TotalDomainKeyword = 11;
    internal const int TotalDomainRegex = 17;
    internal const int TotalIpCidr = 59384;
    internal const string EncodingProfile = "tsubasa.rules-v5-canonical/1";
    internal const string UpstreamManifestSha256 = "d71edde080b3de37e237e55cbbd491fc9d6aacdc80569af6314394c0fb49779e";
    internal const string LicenseSha256 = "f3a23f4aaa81b5dacee51088ed3fbe79d7b5d79087ccf650b17571054883b076";
    internal const int LicenseBytes = 1158;
    internal const string NoticeSha256 = "2daccaa06fb9e34ba8f52af6bb3ac70cd02d52ef857388da80c39de50fd0a35b";
    internal const int NoticeBytes = 1188;

    internal static readonly ExpectedSet[] Sets =
    [
        new("airlane-cn", "fb7020c5cd9d70dd2c3cade9b758fc9378916c7b407ffc340983c2d40c653db3", 75696, 2, 4, 15132),
        new("airlane-ads", "f541701eb961ac0126dbc1ad326e2289eaf5c0f2e0fee652d0ec82d5afaf269d", 508995, 3, 6, 62747),
        new("airlane-gfw", "7c2ca86e8769a30ed1f067d68283f81d916e61e4f414fe1e92e360da85ebae44", 280236, 2, 3, 42498),
        new("airlane-google", "1cd6c6867c93a45f666f4eac3a9cfa16243c7ffe24d7596010b77c95f46cce6c", 7189, 1, 3, 945),
        new("airlane-microsoft", "338af4c88e9c7fa7cb76cb6695796c9e846c8b50c35ac87822fd05d83e6008a8", 6770, 1, 2, 713),
        new("airlane-apple", "7aa6a580655bf8968f7e33fc0ad5827928249e2bf863f5efe4b26dc2cb589b5f", 16336, 2, 4, 1971),
        new("airlane-ai", "44c10a5122d1222fa89f824c690c7e3e0a79be4a87848ca81fba8f63fe7671a7", 4093, 1, 4, 497),
        new("airlane-streaming", "407607fb07f5c4be1b6f406c368ac31b22b82df76552ff58e91286fb8ca59d6c", 4066, 4, 9, 458),
        new("airlane-gaming", "69eebfec8dfff6708ecf28c63d7ec4ca69228bac950025ff36a25d7047b99ba4", 1050, 2, 4, 78),
        new("airlane-social", "376afebf4d96a61c30a5884196562a325e8bd08c665b0d27786549c8a9cf7cc7", 1435, 5, 7, 126),
        new("airlane-dev", "c02869999e9f311232ba9e871176bed23e649ec097ef1e93e475b85f56529eaa", 1211, 4, 6, 97),
        new("airlane-private", "36664784005b339700957085069b2bfcbf24d7fe713c52f08960f894c057ac28", 915, 2, 4, 161),
        new("airlane-iran", "f84a1585937cd4dda22590ee0e9416ce0bd3cbc0ba94135a913ed31f5d518359", 295567, 2, 2, 60553),
        new("airlane-iran-blocked", "4fa96d7bf240216962b499dd6cb1438eea43086d0012e0185faee264c62ae302", 53, 1, 1, 2),
        new("airlane-russia", "4229ed4c20c0741ad62070ef1d54473a07a0af7fbda54748c06fe0d66be10268", 116140, 2, 3, 26716),
        new("airlane-ru-blocked", "48f3b4933ab0217f34b1fa36d0f6f67f11a00640d30cd332e542c6ee40e6dee3", 630587, 4, 4, 107441),
    ];

    internal static readonly string[] SetIds = Sets.Select(static set => set.Id).ToArray();
}

internal sealed record ExpectedSet(
    string Id,
    string Sha256,
    int Bytes,
    int Rules,
    int Conditions,
    int Entries);
