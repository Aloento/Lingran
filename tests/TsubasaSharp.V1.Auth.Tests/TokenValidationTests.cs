namespace TsubasaSharp.V1.Auth.Tests;

public sealed class TokenValidationTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public async Task Issue_RejectsInvalidLabels_WithoutStoringAnything()
    {
        InMemoryBearerTokenStore store = new();
        BearerTokenService service = new(store, new ManualTimeProvider(Start));
        string longLabel = new('a', 129);

        await Assert.ThrowsAsync<ArgumentException>(() => service.IssueAsync(null!).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => service.IssueAsync(string.Empty).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => service.IssueAsync("   ").AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => service.IssueAsync(longLabel).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => service.IssueAsync("bad\nlabel").AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => service.IssueAsync("bad\0label").AsTask());

        Assert.Empty(await store.ListAsync());

        using IssuedBearerToken maxLength = await service.IssueAsync(new string('设', 128));
        using IssuedBearerToken unicode = await service.IssueAsync("办公室笔记本 (QA)");
        Assert.Equal(128, maxLength.Label.Length);
        Assert.Equal("办公室笔记本 (QA)", unicode.Label);
        Assert.Equal(2, (await store.ListAsync()).Count);
    }

    [Fact]
    public async Task Issue_EnforcesLifetimeBounds()
    {
        ManualTimeProvider clock = new(Start);
        InMemoryBearerTokenStore store = new();
        BearerTokenService service = new(store, clock, new BearerTokenServiceOptions
        {
            DefaultLifetime = TimeSpan.FromHours(1),
            MaximumLifetime = TimeSpan.FromHours(2),
        });

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.IssueAsync("a", TimeSpan.Zero).AsTask());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.IssueAsync("a", TimeSpan.FromSeconds(-1)).AsTask());
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.IssueAsync("a", TimeSpan.FromHours(2) + TimeSpan.FromTicks(1)).AsTask());
        Assert.Empty(await store.ListAsync());

        using IssuedBearerToken byDefault = await service.IssueAsync("default");
        Assert.Equal(Start.AddHours(1), byDefault.ExpiresAt);
        using IssuedBearerToken atMaximum = await service.IssueAsync("max", TimeSpan.FromHours(2));
        Assert.Equal(Start.AddHours(2), atMaximum.ExpiresAt);
    }

    [Fact]
    public async Task Options_RejectInvalidLifetimeConfigurations()
    {
        InMemoryBearerTokenStore store = new();
        ManualTimeProvider clock = new(Start);

        Assert.Throws<ArgumentOutOfRangeException>(() => new BearerTokenService(store, clock, new BearerTokenServiceOptions { DefaultLifetime = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BearerTokenService(store, clock, new BearerTokenServiceOptions { DefaultLifetime = TimeSpan.FromDays(10), MaximumLifetime = TimeSpan.FromDays(9) }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BearerTokenService(store, clock, new BearerTokenServiceOptions { MaximumLifetime = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new BearerTokenService(store, clock, new BearerTokenServiceOptions { MaximumLifetime = TimeSpan.FromDays(3651) }));

        BearerTokenService defaults = new(store, clock);
        Assert.NotNull(defaults);
        using IssuedBearerToken issued = await defaults.IssueAsync("defaults");
        Assert.Equal(Start.AddDays(30), issued.ExpiresAt);
    }

    [Fact]
    public async Task Authenticate_ClassifiesMalformedAndUnknownInputs()
    {
        BearerTokenService service = new(new InMemoryBearerTokenStore(), new ManualTimeProvider(Start));

        BearerTokenAuthenticationResult missing = await service.AuthenticateAsync(null);
        Assert.False(missing.Succeeded);
        Assert.Null(missing.Identity);
        Assert.Equal(BearerTokenFailureReason.Missing, missing.FailureReason);

        string[] malformed =
        [
            string.Empty,
            "short",
            new string('A', 42),
            new string('A', 44),
            new string('A', 42) + "=",
            new string('A', 42) + "+",
            new string('A', 42) + "B",
            " " + new string('A', 43),
            new string('A', 43) + " ",
            "Bearer " + new string('A', 43),
        ];

        foreach (string candidate in malformed)
        {
            BearerTokenAuthenticationResult result = await service.AuthenticateAsync(candidate);
            Assert.False(result.Succeeded);
            Assert.Null(result.Identity);
            Assert.Equal(BearerTokenFailureReason.Malformed, result.FailureReason);
        }

        BearerTokenAuthenticationResult unknown = await service.AuthenticateAsync(new string('A', 43));
        Assert.False(unknown.Succeeded);
        Assert.Equal(BearerTokenFailureReason.NotFound, unknown.FailureReason);
    }

    [Fact]
    public void HandlerOptions_ValidateRealm()
    {
        new BearerTokenAuthenticationOptions().Validate();
        new BearerTokenAuthenticationOptions { Realm = "example" }.Validate();
        new BearerTokenAuthenticationOptions { Realm = "example" }.Validate("Bearer");

        Assert.Throws<ArgumentException>(() => new BearerTokenAuthenticationOptions { Realm = string.Empty }.Validate());
        Assert.Throws<ArgumentException>(() => new BearerTokenAuthenticationOptions { Realm = new string('a', 129) }.Validate());
        Assert.Throws<ArgumentException>(() => new BearerTokenAuthenticationOptions { Realm = "bad\"realm" }.Validate());
        Assert.Throws<ArgumentException>(() => new BearerTokenAuthenticationOptions { Realm = "bad\\realm" }.Validate());
        Assert.Throws<ArgumentException>(() => new BearerTokenAuthenticationOptions { Realm = "bad\nrealm" }.Validate());
    }
}
