using System.Net;
using System.Text.Json;

namespace TsubasaSharp.V1.Auth.Tests;

using static AdminTestSupport;

public sealed class LocalAdminConcurrencyTests
{
    [Fact]
    public async Task AdminApi_ConcurrentIssueRotateAndRevoke_AreUniqueAndAtomic()
    {
        string adminKeyString = NewKey();
        BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(adminKeyString);
        string authorization = "Bearer " + adminKeyString;
        await using TestHost host = await StartAdminHostAsync(adminKey);

        const int Parallelism = 12;
        HttpResponseMessage[] issueResponses = await Task.WhenAll(
            Enumerable.Range(0, Parallelism).Select(index => SendAsync(
                host.Client,
                HttpMethod.Post,
                "/v1/admin/tokens",
                authorization,
                JsonContent(JsonSerializer.Serialize(new { label = $"concurrent-{index}" })))));
        Issued[] issued = new Issued[Parallelism];
        try
        {
            for (int index = 0; index < Parallelism; index++)
            {
                issued[index] = await ReadIssuedAsync(issueResponses[index], HttpStatusCode.Created);
            }
        }
        finally
        {
            foreach (HttpResponseMessage response in issueResponses)
            {
                response.Dispose();
            }
        }

        Assert.Equal(Parallelism, issued.Select(item => item.Token).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(Parallelism, issued.Select(item => item.TokenId).Distinct().Count());
        Assert.Equal(Parallelism, issued.Select(item => item.DeviceId).Distinct().Count());
        Assert.Equal(
            Enumerable.Range(0, Parallelism).Select(index => $"concurrent-{index}").Order(StringComparer.Ordinal).ToArray(),
            issued.Select(item => item.Label).Order(StringComparer.Ordinal).ToArray());
        foreach (Issued item in issued)
        {
            Assert.True((await host.Tokens.AuthenticateAsync(item.Token)).Succeeded);
        }

        Issued rotating = issued[0];
        HttpResponseMessage[] rotateResponses = await Task.WhenAll(
            Enumerable.Range(0, Parallelism).Select(_ => SendAsync(
                host.Client,
                HttpMethod.Post,
                $"/v1/admin/tokens/{rotating.TokenId:D}/rotate",
                authorization,
                JsonContent("""{"lifetimeSeconds":600}"""))));
        Issued? successor = null;
        int rotateSuccesses = 0;
        int rotateNotFound = 0;
        int rotateConflicts = 0;
        try
        {
            foreach (HttpResponseMessage response in rotateResponses)
            {
                if (response.StatusCode == HttpStatusCode.OK)
                {
                    rotateSuccesses++;
                    successor = await ReadIssuedAsync(response, HttpStatusCode.OK);
                }
                else if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    rotateNotFound++;
                    await AssertErrorAsync(response, HttpStatusCode.NotFound, "not_found");
                }
                else if (response.StatusCode == HttpStatusCode.Conflict)
                {
                    rotateConflicts++;
                    await AssertErrorAsync(response, HttpStatusCode.Conflict, "conflict");
                }
                else
                {
                    Assert.Fail($"Unexpected rotation status {response.StatusCode}.");
                }
            }
        }
        finally
        {
            foreach (HttpResponseMessage response in rotateResponses)
            {
                response.Dispose();
            }
        }

        Assert.Equal(1, rotateSuccesses);
        Assert.Equal(Parallelism - 1, rotateNotFound + rotateConflicts);
        Assert.NotNull(successor);
        Assert.Equal(rotating.DeviceId, successor!.DeviceId);
        Assert.Equal(rotating.Label, successor.Label);
        Assert.Equal(BearerTokenFailureReason.Rotated, (await host.Tokens.AuthenticateAsync(rotating.Token)).FailureReason);
        Assert.True((await host.Tokens.AuthenticateAsync(successor.Token)).Succeeded);

        HttpResponseMessage[] revokeResponses = await Task.WhenAll(
            Enumerable.Range(0, Parallelism).Select(_ => SendAsync(
                host.Client,
                HttpMethod.Delete,
                $"/v1/admin/tokens/{successor.TokenId:D}",
                authorization)));
        int revokedCounts = 0;
        try
        {
            foreach (HttpResponseMessage response in revokeResponses)
            {
                revokedCounts += await ReadRevocationAsync(response);
            }
        }
        finally
        {
            foreach (HttpResponseMessage response in revokeResponses)
            {
                response.Dispose();
            }
        }

        Assert.Equal(1, revokedCounts);
        Assert.Equal(BearerTokenFailureReason.Revoked, (await host.Tokens.AuthenticateAsync(successor.Token)).FailureReason);

        string logs = string.Join('\n', host.Logs.Messages);
        Assert.DoesNotContain(adminKeyString, logs, StringComparison.Ordinal);
        foreach (Issued item in issued)
        {
            Assert.DoesNotContain(item.Token, logs, StringComparison.Ordinal);
        }

        Assert.DoesNotContain(successor.Token, logs, StringComparison.Ordinal);
    }
}
