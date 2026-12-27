using System.Net;

namespace TsubasaSharp.V1.Auth.Tests;

using static AdminTestSupport;

public sealed class LocalAdminLifecycleTests
{
    [Fact]
    public async Task AdminApi_IssueListRotateAndExpiry_HonorsLifetimesAndMarksRotation()
    {
        string adminKeyString = NewKey();
        BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(adminKeyString);
        string authorization = "Bearer " + adminKeyString;
        await using TestHost host = await StartAdminHostAsync(adminKey);

        using (HttpResponseMessage emptyList = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", authorization))
        {
            Assert.Empty(await ReadListAsync(emptyList));
        }

        Issued first;
        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            "/v1/admin/tokens",
            authorization,
            JsonContent("""{"label":"alpha-laptop"}""")))
        {
            first = await ReadIssuedAsync(response, HttpStatusCode.Created);
        }

        Assert.NotEqual(Guid.Empty, first.TokenId);
        Assert.NotEqual(Guid.Empty, first.DeviceId);
        Assert.Equal("alpha-laptop", first.Label);
        Assert.Equal(Start, first.IssuedAt);
        Assert.Equal(Start + DefaultLifetime, first.ExpiresAt);
        Assert.Equal(BearerTokenFailureReason.None, (await host.Tokens.AuthenticateAsync(first.Token)).FailureReason);
        Assert.True((await host.Tokens.AuthenticateAsync(first.Token)).Succeeded);

        using (HttpResponseMessage response = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", authorization))
        {
            Descriptor descriptor = Assert.Single(await ReadListAsync(response));
            Assert.Equal(first.TokenId, descriptor.TokenId);
            Assert.Equal(first.DeviceId, descriptor.DeviceId);
            Assert.Equal(first.Label, descriptor.Label);
            Assert.Equal(first.IssuedAt, descriptor.IssuedAt);
            Assert.Equal(first.ExpiresAt, descriptor.ExpiresAt);
            Assert.Null(descriptor.RevokedAt);
            Assert.Null(descriptor.ReplacedByTokenId);
        }

        Issued second;
        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            $"/v1/admin/tokens/{first.TokenId:D}/rotate",
            authorization))
        {
            second = await ReadIssuedAsync(response, HttpStatusCode.OK);
        }

        Assert.NotEqual(first.TokenId, second.TokenId);
        Assert.NotEqual(first.Token, second.Token);
        Assert.Equal(first.DeviceId, second.DeviceId);
        Assert.Equal(first.Label, second.Label);
        Assert.Equal(Start, second.IssuedAt);
        Assert.Equal(Start + DefaultLifetime, second.ExpiresAt);

        BearerTokenAuthenticationResult oldResult = await host.Tokens.AuthenticateAsync(first.Token);
        Assert.False(oldResult.Succeeded);
        Assert.Equal(BearerTokenFailureReason.Rotated, oldResult.FailureReason);
        Assert.True((await host.Tokens.AuthenticateAsync(second.Token)).Succeeded);

        using (HttpResponseMessage response = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", authorization))
        {
            Descriptor[] descriptors = await ReadListAsync(response);
            Assert.Equal(2, descriptors.Length);
            Descriptor oldDescriptor = Assert.Single(descriptors, descriptor => descriptor.TokenId == first.TokenId);
            Descriptor newDescriptor = Assert.Single(descriptors, descriptor => descriptor.TokenId == second.TokenId);
            Assert.Equal<DateTimeOffset?>(Start, oldDescriptor.RevokedAt);
            Assert.Equal<Guid?>(second.TokenId, oldDescriptor.ReplacedByTokenId);
            Assert.Null(newDescriptor.RevokedAt);
            Assert.Null(newDescriptor.ReplacedByTokenId);
            Assert.Equal(first.DeviceId, newDescriptor.DeviceId);
        }

        host.Time.Advance(TimeSpan.FromMinutes(1));
        DateTimeOffset rotatedAt = host.Time.GetUtcNow();
        Issued third;
        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            $"/v1/admin/tokens/{second.TokenId:D}/rotate",
            authorization,
            JsonContent("""{"lifetimeSeconds":120}""")))
        {
            third = await ReadIssuedAsync(response, HttpStatusCode.OK);
        }

        Assert.Equal(rotatedAt, third.IssuedAt);
        Assert.Equal(rotatedAt + TimeSpan.FromSeconds(120), third.ExpiresAt);
        Assert.Equal(first.DeviceId, third.DeviceId);
        Assert.Equal(first.Label, third.Label);
        Assert.True((await host.Tokens.AuthenticateAsync(third.Token)).Succeeded);
        Assert.Equal(BearerTokenFailureReason.Rotated, (await host.Tokens.AuthenticateAsync(second.Token)).FailureReason);

        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            $"/v1/admin/tokens/{first.TokenId:D}/rotate",
            authorization))
        {
            await AssertErrorAsync(response, HttpStatusCode.NotFound, "not_found");
        }

        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            $"/v1/admin/tokens/{Guid.NewGuid():D}/rotate",
            authorization))
        {
            await AssertErrorAsync(response, HttpStatusCode.NotFound, "not_found");
        }

        host.Time.Advance(TimeSpan.FromSeconds(121));
        Assert.Equal(BearerTokenFailureReason.Expired, (await host.Tokens.AuthenticateAsync(third.Token)).FailureReason);
        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            $"/v1/admin/tokens/{third.TokenId:D}/rotate",
            authorization))
        {
            await AssertErrorAsync(response, HttpStatusCode.NotFound, "not_found");
        }

        string logs = string.Join('\n', host.Logs.Messages);
        Assert.DoesNotContain(adminKeyString, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(first.Token, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(second.Token, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(third.Token, logs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AdminApi_RevokeAndDeviceRevoke_AreImmediateIdempotentAndLoggedWithoutSecrets()
    {
        string adminKeyString = NewKey();
        BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(adminKeyString);
        string authorization = "Bearer " + adminKeyString;
        await using TestHost host = await StartAdminHostAsync(adminKey);

        Issued first;
        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            "/v1/admin/tokens",
            authorization,
            JsonContent("""{"label":"first-device"}""")))
        {
            first = await ReadIssuedAsync(response, HttpStatusCode.Created);
        }

        Issued second;
        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            "/v1/admin/tokens",
            authorization,
            JsonContent("""{"label":"second-device"}""")))
        {
            second = await ReadIssuedAsync(response, HttpStatusCode.Created);
        }

        host.Time.Advance(TimeSpan.FromSeconds(10));
        DateTimeOffset firstRevokedAt = host.Time.GetUtcNow();
        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Delete,
            $"/v1/admin/tokens/{first.TokenId:D}",
            authorization))
        {
            Assert.Equal(1, await ReadRevocationAsync(response));
        }

        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Delete,
            $"/v1/admin/tokens/{first.TokenId:D}",
            authorization))
        {
            Assert.Equal(0, await ReadRevocationAsync(response));
        }

        Assert.Equal(BearerTokenFailureReason.Revoked, (await host.Tokens.AuthenticateAsync(first.Token)).FailureReason);
        Assert.True((await host.Tokens.AuthenticateAsync(second.Token)).Succeeded);

        using (HttpResponseMessage response = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", authorization))
        {
            Descriptor firstDescriptor = Assert.Single(await ReadListAsync(response), descriptor => descriptor.TokenId == first.TokenId);
            Assert.Equal(firstRevokedAt, firstDescriptor.RevokedAt);
            Assert.Null(firstDescriptor.ReplacedByTokenId);
        }

        host.Time.Advance(TimeSpan.FromSeconds(5));
        DateTimeOffset secondRevokedAt = host.Time.GetUtcNow();
        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            $"/v1/admin/devices/{second.DeviceId:D}/revoke",
            authorization))
        {
            Assert.Equal(1, await ReadRevocationAsync(response));
        }

        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            $"/v1/admin/devices/{second.DeviceId:D}/revoke",
            authorization))
        {
            Assert.Equal(0, await ReadRevocationAsync(response));
        }

        Assert.Equal(BearerTokenFailureReason.Revoked, (await host.Tokens.AuthenticateAsync(second.Token)).FailureReason);

        using (HttpResponseMessage response = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", authorization))
        {
            Descriptor secondDescriptor = Assert.Single(await ReadListAsync(response), descriptor => descriptor.TokenId == second.TokenId);
            Assert.Equal(secondRevokedAt, secondDescriptor.RevokedAt);
            Assert.Null(secondDescriptor.ReplacedByTokenId);
        }

        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Delete,
            $"/v1/admin/tokens/{Guid.NewGuid():D}",
            authorization))
        {
            Assert.Equal(0, await ReadRevocationAsync(response));
        }

        using (HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Post,
            $"/v1/admin/devices/{Guid.NewGuid():D}/revoke",
            authorization))
        {
            Assert.Equal(0, await ReadRevocationAsync(response));
        }

        string logs = string.Join('\n', host.Logs.Messages);
        Assert.DoesNotContain(adminKeyString, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(first.Token, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(second.Token, logs, StringComparison.Ordinal);
    }
}
