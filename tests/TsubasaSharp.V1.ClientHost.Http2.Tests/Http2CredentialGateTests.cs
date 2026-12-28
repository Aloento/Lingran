using System.Reflection;
using TsubasaSharp.V1.Nodes;

namespace TsubasaSharp.V1.ClientHost.Http2.Tests;

public sealed class Http2CredentialGateTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static ClientHostPlan SingleNodePlan() =>
        Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/ts1", "edge-a.example.com"));

    [Fact]
    public void Missing_credential_for_a_plan_node_fails_closed_without_disposing_caller_secrets()
    {
        string token = Http2TestData.SyntheticToken();
        ClientHostPlan plan = SingleNodePlan();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets((Http2TestData.NodeB, token, null));
        var options = new HttpLaneClientHostOptions { TimeProvider = new ManualTimeProvider(Now) };

        HttpLaneBindingException error = Assert.Throws<HttpLaneBindingException>(
            () => HttpLaneClientHostComposer.Bind(plan, secrets, options));

        Assert.Equal(HttpLaneBindingErrorCodes.CredentialMissing, error.Code);
        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeB, out Ts1Credential? unrelated));
        Assert.NotNull(unrelated);
        Assert.False(unrelated!.IsDisposed);
    }

    [Fact]
    public void Expired_credential_fails_at_bind_without_disposing_it()
    {
        string token = Http2TestData.SyntheticToken();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, token, Now.AddSeconds(-1)));
        var options = new HttpLaneClientHostOptions { TimeProvider = new ManualTimeProvider(Now) };

        HttpLaneBindingException error = Assert.Throws<HttpLaneBindingException>(
            () => HttpLaneClientHostComposer.Bind(SingleNodePlan(), secrets, options));

        Assert.Equal(HttpLaneBindingErrorCodes.CredentialExpired, error.Code);
        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.False(credential!.IsDisposed);
    }

    [Fact]
    public async Task Expiry_changing_between_bind_and_authorize_causes_a_safe_refusal()
    {
        string token = Http2TestData.SyntheticToken();
        var time = new ManualTimeProvider(Now);
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, token, Now.AddSeconds(30)));
        HttpLaneNodeBinding binding = Assert.Single(
            HttpLaneClientHostComposer.Bind(SingleNodePlan(), secrets, new HttpLaneClientHostOptions { TimeProvider = time }));

        await binding.AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext());
        time.Advance(TimeSpan.FromSeconds(29));
        await binding.AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext());
        time.Advance(TimeSpan.FromSeconds(1));

        HttpLaneBindingException error = await Assert.ThrowsAsync<HttpLaneBindingException>(
            () => binding.AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext()).AsTask());

        Assert.Equal(HttpLaneBindingErrorCodes.CredentialExpired, error.Code);
        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.False(credential!.IsDisposed);
    }

    [Fact]
    public async Task Disposed_credential_is_refused_at_authorize_time()
    {
        string token = Http2TestData.SyntheticToken();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, token, null));
        HttpLaneNodeBinding binding = Assert.Single(
            HttpLaneClientHostComposer.Bind(SingleNodePlan(), secrets, new HttpLaneClientHostOptions()));
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        credential!.Dispose();

        HttpLaneBindingException error = await Assert.ThrowsAsync<HttpLaneBindingException>(
            () => binding.AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext()).AsTask());

        Assert.Equal(HttpLaneBindingErrorCodes.CredentialDisposed, error.Code);
        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Disposed_secrets_are_refused_at_authorize_time()
    {
        string token = Http2TestData.SyntheticToken();
        ClientHostSecrets secrets = Http2TestData.CreateSecrets((Http2TestData.NodeA, token, null));
        HttpLaneNodeBinding binding = Assert.Single(
            HttpLaneClientHostComposer.Bind(SingleNodePlan(), secrets, new HttpLaneClientHostOptions()));
        secrets.Dispose();

        HttpLaneBindingException error = await Assert.ThrowsAsync<HttpLaneBindingException>(
            () => binding.AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext()).AsTask());

        Assert.Equal(HttpLaneBindingErrorCodes.CredentialMissing, error.Code);
        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Removed_credential_is_refused_at_authorize_time()
    {
        string token = Http2TestData.SyntheticToken();
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets((Http2TestData.NodeA, token, null));
        HttpLaneNodeBinding binding = Assert.Single(
            HttpLaneClientHostComposer.Bind(SingleNodePlan(), secrets, new HttpLaneClientHostOptions()));
        FieldInfo field = typeof(ClientHostSecrets).GetField("_credentials", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var credentials = Assert.IsType<Dictionary<string, Ts1Credential>>(field.GetValue(secrets));
        Assert.True(credentials.Remove(Http2TestData.NodeA));

        HttpLaneBindingException error = await Assert.ThrowsAsync<HttpLaneBindingException>(
            () => binding.AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext()).AsTask());

        Assert.Equal(HttpLaneBindingErrorCodes.CredentialMissing, error.Code);
        Assert.DoesNotContain(token, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Authorize_observes_cancellation_before_checking_the_credential()
    {
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, Http2TestData.SyntheticToken(), null));
        HttpLaneNodeBinding binding = Assert.Single(
            HttpLaneClientHostComposer.Bind(SingleNodePlan(), secrets, new HttpLaneClientHostOptions()));
        using var source = new CancellationTokenSource();
        source.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => binding.AuthenticationGate.AuthorizeAsync(Http2TestData.AuthenticationContext(), source.Token).AsTask());
    }

    [Fact]
    public void Credential_for_another_node_does_not_satisfy_a_missing_node()
    {
        string token = Http2TestData.SyntheticToken();
        ClientHostNode nodeA = Http2TestData.Node(Http2TestData.NodeA, "https://edge-a.example.com/ts1", "edge-a.example.com");
        ClientHostNode nodeB = Http2TestData.Node(Http2TestData.NodeB, "https://edge-b.example.com/ts1", "edge-b.example.com");
        ClientHostPlan plan = Http2TestData.Plan(nodeA, nodeB);
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets((Http2TestData.NodeA, token, null));

        HttpLaneBindingException error = Assert.Throws<HttpLaneBindingException>(
            () => HttpLaneClientHostComposer.Bind(plan, secrets, new HttpLaneClientHostOptions()));

        Assert.Equal(HttpLaneBindingErrorCodes.CredentialMissing, error.Code);
        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out _));
    }

    [Fact]
    public void Choosing_a_valid_time_provider_does_not_dispose_caller_secrets()
    {
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, Http2TestData.SyntheticToken(), null));
        _ = HttpLaneClientHostComposer.Bind(
            SingleNodePlan(), secrets, new HttpLaneClientHostOptions { TimeProvider = new ManualTimeProvider(Now) });

        Assert.True(secrets.TryGetCredential(Http2TestData.NodeA, out Ts1Credential? credential));
        Assert.NotNull(credential);
        Assert.False(credential!.IsDisposed);
    }
}
