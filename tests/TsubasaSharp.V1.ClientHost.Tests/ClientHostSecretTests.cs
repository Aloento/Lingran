using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Nodes;

namespace TsubasaSharp.V1.ClientHost.Tests;

public sealed class ClientHostSecretTests
{
    [Fact]
    public async Task Resolved_secrets_are_owned_redacted_and_disposed_explicitly()
    {
        ClientHostPlan plan = ClientHostTestData.LoadPlan(ClientHostTestData.ReserveLoopbackPort());
        var resolver = new TestOnlySecretResolver();

        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver);

        Assert.True(result.IsValid, ClientHostTestData.DescribeDiagnostics(result.Diagnostics));
        Assert.Empty(result.Diagnostics);
        Assert.Equal(1, resolver.Calls);
        SecretReference reference = Assert.Single(resolver.References);
        Assert.Equal(SecretReferenceKind.Environment, reference.Kind);
        Assert.Equal(ClientHostTestData.SyntheticReferenceName, reference.Name.Reveal());

        ClientHostSecrets secrets = result.GetSecretsOrThrow();
        Assert.Equal(1, secrets.Count);
        Assert.Equal(ClientHostTestData.NodeId, Assert.Single(secrets.NodeIds));
        Assert.True(secrets.TryGetCredential(ClientHostTestData.NodeId, out Ts1Credential? credential));
        Assert.NotNull(credential);
        Assert.False(credential!.IsDisposed);
        Assert.DoesNotContain(resolver.Token, credential.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(resolver.Token, secrets.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(resolver.Token, result.ToString(), StringComparison.Ordinal);
        Assert.Contains("redacted", secrets.ToString(), StringComparison.OrdinalIgnoreCase);

        secrets.Dispose();
        secrets.Dispose();
        Assert.Equal(0, secrets.Count);
        Assert.True(credential.IsDisposed);
        Assert.False(secrets.TryGetCredential(ClientHostTestData.NodeId, out _));
        Assert.DoesNotContain(resolver.Token, secrets.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_resolved_secret_fails_closed_with_a_safe_diagnostic()
    {
        ClientHostPlan plan = ClientHostTestData.LoadPlan(ClientHostTestData.ReserveLoopbackPort());
        var resolver = new TestOnlySecretResolver { ReturnNull = true };

        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver);

        Assert.False(result.IsValid);
        Assert.Null(result.Secrets);
        ClientHostDiagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal("client_host.secret_missing", diagnostic.Code);
        Assert.Equal("$.nodes[0].credential", diagnostic.Path);
        Assert.DoesNotContain(ClientHostTestData.SyntheticReferenceName, diagnostic.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(resolver.Token, diagnostic.ToString(), StringComparison.Ordinal);
        Assert.Equal(1, resolver.Calls);
        ClientHostConfigException ex = Assert.Throws<ClientHostConfigException>(() => result.GetSecretsOrThrow());
        Assert.Equal(result.Diagnostics, ex.Diagnostics);
        Assert.DoesNotContain(resolver.Token, ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Resolver_exception_is_reported_without_the_exception_message_or_token()
    {
        ClientHostPlan plan = ClientHostTestData.LoadPlan(ClientHostTestData.ReserveLoopbackPort());
        var resolver = new TestOnlySecretResolver
        {
            Failure = new InvalidOperationException("synthetic-private-resolver-detail"),
        };

        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver);

        Assert.False(result.IsValid);
        Assert.Null(result.Secrets);
        ClientHostDiagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal("client_host.secret_resolution_failed", diagnostic.Code);
        Assert.Equal("$.nodes[0].credential", diagnostic.Path);
        Assert.DoesNotContain("synthetic-private-resolver-detail", diagnostic.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(resolver.Token, diagnostic.ToString(), StringComparison.Ordinal);
        Assert.Equal(1, resolver.Calls);
    }

    [Fact]
    public async Task Malformed_resolved_token_fails_closed_without_echoing_the_value()
    {
        ClientHostPlan plan = ClientHostTestData.LoadPlan(ClientHostTestData.ReserveLoopbackPort());
        var resolver = new TestOnlySecretResolver { ReturnInvalidToken = true };

        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver);

        Assert.False(result.IsValid);
        Assert.Null(result.Secrets);
        ClientHostDiagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal("client_host.secret_invalid_format", diagnostic.Code);
        Assert.Equal("$.nodes[0].credential", diagnostic.Path);
        Assert.DoesNotContain("synthetic-invalid-token", diagnostic.ToString(), StringComparison.Ordinal);
        Assert.Equal(1, resolver.Calls);
    }

    [Fact]
    public async Task Cancellation_is_observed_before_the_resolver_is_called()
    {
        ClientHostPlan plan = ClientHostTestData.LoadPlan(ClientHostTestData.ReserveLoopbackPort());
        var resolver = new TestOnlySecretResolver();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await ClientHostSecretLoader.ResolveAsync(plan, resolver, cts.Token));

        Assert.Equal(0, resolver.Calls);
    }

    [Fact]
    public async Task Missing_credential_reference_in_a_hand_built_plan_fails_closed()
    {
        ClientHostPlan loaded = ClientHostTestData.LoadPlan(ClientHostTestData.ReserveLoopbackPort());
        var plan = new ClientHostPlan(
            loaded.LocalProxyEndPoint,
            [new ClientHostNode(ClientHostTestData.NodeId, "Edge A", loaded.Nodes[0].Endpoint, "edge-a.example.com", null)],
            loaded.Pools,
            loaded.DefaultPoolId,
            loaded.RuleSetIds);
        var resolver = new TestOnlySecretResolver();

        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver);

        Assert.False(result.IsValid);
        Assert.Null(result.Secrets);
        ClientHostDiagnostic diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal("client_host.secret_missing", diagnostic.Code);
        Assert.Equal("$.nodes[0].credential", diagnostic.Path);
        Assert.Equal(0, resolver.Calls);
    }
}
