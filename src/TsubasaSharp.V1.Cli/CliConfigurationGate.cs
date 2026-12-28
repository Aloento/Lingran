using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Cli;

/// <summary>
/// The last fail-closed gate between a ClientHost plan and this CLI slice. Everything the
/// client host already rejects stays rejected; this adds the fields the CLI cannot honor yet.
/// </summary>
internal static class CliConfigurationGate
{
    internal const string UnsupportedCode = "cli.unsupported_capability";

    internal static IReadOnlyList<CliDiagnostic> Validate(ClientHostPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var diagnostics = new List<CliDiagnostic>();
        if (plan.RuleSetIds.Count != 0)
        {
            diagnostics.Add(new CliDiagnostic(
                UnsupportedCode,
                "$.policy.ruleSetIds",
                "Rule-set references are not supported by the v1 client CLI. Remove ruleSetIds; the CLI routes all TCP and UDP through the default pool."));
        }

        for (int index = 0; index < plan.Nodes.Count; index++)
        {
            ClientHostNode node = plan.Nodes[index];
            if (node.Credential is null)
            {
                diagnostics.Add(new CliDiagnostic(
                    "client_host.credential_reference_missing",
                    $"$.nodes[{index}].credential",
                    "Every configured node requires a credential reference for the client host."));
            }
            else if (node.Credential.Kind is not (SecretReferenceKind.Environment or SecretReferenceKind.File))
            {
                diagnostics.Add(new CliDiagnostic(
                    UnsupportedCode,
                    $"$.nodes[{index}].credential",
                    "Only environment and file credential references are supported by the v1 client CLI."));
            }
        }

        return diagnostics;
    }
}
