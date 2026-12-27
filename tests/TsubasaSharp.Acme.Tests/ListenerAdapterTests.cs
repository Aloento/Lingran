using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// The listener adapters are host-agnostic: the future Kestrel integration only reads these
/// interfaces, so the tests exercise lookups, lifetimes and challenge lifecycles without binding sockets.
/// </summary>
public sealed class ListenerAdapterTests
{
    private const string Token = "token-1";
    private const string KeyAuthorization = "token-1.thumbprint-value";

    [Fact]
    public void Http01_LookupServesExactGetPath_UntilHandleIsDisposed()
    {
        using AcmeChallengeRegistry registry = new();
        IDisposable handle = registry.AddHttp01(Token, KeyAuthorization);
        Assert.Equal(1, registry.ActiveHttp01Count);

        Assert.True(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + Token, out Http01ChallengeResponse? response));
        Assert.NotNull(response);
        Assert.Equal(KeyAuthorization, response!.Body);
        Assert.Equal("text/plain; charset=utf-8", response.ContentType);
        Assert.Equal(Http01ChallengeResponse.WellKnownPrefix + Token, response.Path);

        Assert.False(registry.TryGetResponse("POST", Http01ChallengeResponse.WellKnownPrefix + Token, out _));
        Assert.False(registry.TryGetResponse("get", Http01ChallengeResponse.WellKnownPrefix + Token, out _));
        Assert.False(registry.TryGetResponse("GET", "/.well-known/other/" + Token, out _));
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + Token + "/extra", out _));
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix, out _));
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + "unknown", out _));

        handle.Dispose();
        handle.Dispose();
        Assert.Equal(0, registry.ActiveHttp01Count);
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + Token, out _));
    }

    [Fact]
    public void Http01_Expiry_IsTheEarlierOfAuthorizationExpiryAndEntryLifetime()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        FixedTimeProvider clock = new(now);
        using AcmeChallengeRegistry registry = new(clock, TimeSpan.FromMinutes(10));

        registry.AddHttp01("shortxyz", KeyAuthorization, now.AddMinutes(2));
        registry.AddHttp01("long", KeyAuthorization, now.AddHours(1));
        registry.AddHttp01("default", KeyAuthorization);
        Assert.Equal(3, registry.ActiveHttp01Count);

        clock.Advance(TimeSpan.FromMinutes(2));
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + "shortxyz", out _));
        Assert.True(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + "long", out _));
        Assert.True(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + "default", out _));

        clock.Advance(TimeSpan.FromMinutes(8));
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + "long", out _));
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + "default", out _));
        Assert.Equal(0, registry.ActiveHttp01Count);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(8)]
    public void Constructor_RejectsEntryLifetimeOutsideAllowedRange(int days)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new AcmeChallengeRegistry(entryLifetime: TimeSpan.FromDays(days)));
    }

    [Fact]
    public async Task Http01RegistrySolver_IsServedDuringValidation_ThenRemovedAfterSuccess()
    {
        using AcmeHarness harness = new();
        using AcmeChallengeRegistry registry = new();
        harness.Server.ExternalHttp01Response = token =>
            registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + token, out Http01ChallengeResponse? response)
                ? response.Body
                : null;
        AcmeCertificateManager manager = Phase2TestSupport.CreateManager(harness, [new Http01RegistryChallengeSolver(registry)]);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com"], [AcmeChallengeType.Http01]);

        Assert.True(result.Succeeded, result.Failure?.Message);
        Assert.NotNull(result.Certificate);
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(0, registry.ActiveHttp01Count);
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + Token, out _));
        Assert.NotNull(harness.Holder.Current);
    }

    [Fact]
    public async Task TlsAlpnRegistrySolver_IsServedDuringValidation_ThenRemovedAfterSuccess()
    {
        using AcmeHarness harness = new();
        using AcmeChallengeRegistry registry = new();
        int served = 0;
        harness.Server.ExternalTlsAlpnCertificate = domain =>
        {
            if (!registry.TryGetValidationCertificate(domain, out X509Certificate2? certificate))
            {
                return null!;
            }

            served++;
            return certificate!.RawData;
        };
        AcmeCertificateManager manager = Phase2TestSupport.CreateManager(harness, [new TlsAlpn01RegistryChallengeSolver(registry)]);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com"], [AcmeChallengeType.TlsAlpn01]);

        Assert.True(result.Succeeded, result.Failure?.Message);
        Assert.Equal(1, served);
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(0, registry.ActiveTlsAlpn01Count);
        Assert.False(registry.TryGetValidationCertificate("example.com", out _));
        Assert.NotNull(harness.Holder.Current);
    }

    [Fact]
    public void TlsAlpn_RegistryNormalizesNames_ReplacesEntry_AndKeepsRetiredCertificateAlive()
    {
        using AcmeChallengeRegistry registry = new();
        IDisposable first = registry.AddTlsAlpn01("Example.COM.", KeyAuthorization);
        Assert.Equal(1, registry.ActiveTlsAlpn01Count);
        Assert.True(registry.TryGetValidationCertificate("example.com", out X509Certificate2? firstCertificate));
        Assert.False(registry.TryGetResponse("GET", Http01ChallengeResponse.WellKnownPrefix + Token, out _));

        IDisposable second = registry.AddTlsAlpn01("example.com", KeyAuthorization);
        Assert.Equal(1, registry.ActiveTlsAlpn01Count);
        Assert.True(registry.TryGetValidationCertificate("example.com", out X509Certificate2? secondCertificate));
        Assert.NotSame(firstCertificate, secondCertificate);

        // Disposing the superseded handle must not remove the newer registration.
        first.Dispose();
        Assert.True(registry.TryGetValidationCertificate("example.com", out X509Certificate2? stillServed));
        Assert.Same(secondCertificate, stillServed);
        // ... and the retired certificate is still alive for in-flight handshakes.
        Assert.NotEmpty(firstCertificate!.RawData);

        second.Dispose();
        Assert.Equal(0, registry.ActiveTlsAlpn01Count);
        Assert.False(registry.TryGetValidationCertificate("example.com", out _));
        Assert.NotEmpty(secondCertificate!.RawData);

        Assert.False(registry.TryGetValidationCertificate("not a domain", out _));
        Assert.False(registry.TryGetValidationCertificate(null!, out _));
        Assert.False(registry.TryGetValidationCertificate("other.example.com", out _));

        registry.Dispose();
        registry.Dispose();
        Assert.Throws<ObjectDisposedException>(() => registry.AddTlsAlpn01("example.com", KeyAuthorization));
        Assert.Throws<ObjectDisposedException>(() => registry.AddHttp01(Token, KeyAuthorization));
        Assert.False(registry.TryGetValidationCertificate("example.com", out _));
        Assert.Throws<CryptographicException>(() => firstCertificate.RawData);
        Assert.Throws<CryptographicException>(() => secondCertificate.RawData);
    }

    [Fact]
    public void TlsAlpn_ExpiredEntryIsNoLongerServed_AndEntryLifetimeIsBounded()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        FixedTimeProvider clock = new(now);
        using AcmeChallengeRegistry registry = new(clock, TimeSpan.FromMinutes(5));
        registry.AddTlsAlpn01("example.com", KeyAuthorization, now.AddMinutes(30));
        Assert.True(registry.TryGetValidationCertificate("example.com", out _));

        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.False(registry.TryGetValidationCertificate("example.com", out _));
        Assert.Equal(0, registry.ActiveTlsAlpn01Count);
    }

    [Fact]
    public void Solvers_RejectWrongChallengeType_AndWildcardIdentifiers()
    {
        using AcmeChallengeRegistry registry = new();
        Http01RegistryChallengeSolver http = new(registry);
        TlsAlpn01RegistryChallengeSolver tls = new(registry);

        Assert.True(http.CanSolve(AcmeChallengeType.Http01, wildcard: false));
        Assert.False(http.CanSolve(AcmeChallengeType.Http01, wildcard: true));
        Assert.False(http.CanSolve(AcmeChallengeType.TlsAlpn01, wildcard: false));
        Assert.False(http.CanSolve(AcmeChallengeType.Dns01, wildcard: false));
        Assert.True(tls.CanSolve(AcmeChallengeType.TlsAlpn01, wildcard: false));
        Assert.False(tls.CanSolve(AcmeChallengeType.TlsAlpn01, wildcard: true));
        Assert.False(tls.CanSolve(AcmeChallengeType.Http01, wildcard: false));
    }
}
