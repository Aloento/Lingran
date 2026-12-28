using TsubasaSharp.RuleSets.Feed;
using TsubasaSharp.RuleSets.Update;
using TsubasaSharp.Policy.RuleSets;

namespace TsubasaSharp.Cli;

/// <summary>
/// Clock/transport seam for CLI feed host integration. Production uses system time and the
/// built-in HTTPS transport; tests inject a deterministic clock and an isolated HTTP handler.
/// </summary>
internal sealed class CliRuleSetRuntime
{
    internal static CliRuleSetRuntime Live { get; } = new(TimeProvider.System);

    internal CliRuleSetRuntime(
        TimeProvider timeProvider,
        HttpMessageHandler? httpMessageHandler = null,
        RuleSetFeedOptions? feedOptions = null,
        Random? random = null)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        TimeProvider = timeProvider;
        HttpMessageHandler = httpMessageHandler;
        FeedOptions = feedOptions ?? new RuleSetFeedOptions();
        Random = random;
    }

    internal TimeProvider TimeProvider { get; }
    internal HttpMessageHandler? HttpMessageHandler { get; }
    internal RuleSetFeedOptions FeedOptions { get; }
    internal Random? Random { get; }
}

/// <summary>An explicitly opted-in update store and the compiled snapshot of its Current bundle.</summary>
internal sealed record CliRuleSetActivation(
    RuleSetBundleStore? Store,
    ActiveBundlePolicyRuleSetCatalog Catalog);
