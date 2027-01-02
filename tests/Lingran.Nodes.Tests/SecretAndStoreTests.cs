namespace Lingran.Nodes.Tests;

public sealed class SecretAndStoreTests
{
    [Fact]
    public void Secret_RedactsFormatting_AndZeroesOnDispose()
    {
        string raw = TestData.Token(7);
        using var secret = Secret.FromString(raw);
        Assert.Equal(raw, secret.RevealString());
        Assert.Equal(Encoding.UTF8.GetBytes(raw), secret.RevealUtf8().ToArray());
        Assert.Equal(raw.Length, secret.ByteLength);
        Assert.Equal("[redacted]", secret.ToString());
        Assert.DoesNotContain(raw, secret.ToString());

        using Secret clone = secret.Clone();
        Assert.True(secret.FixedTimeEquals(clone));
        Assert.Equal(secret, clone);
        Assert.Equal(0, secret.GetHashCode());
        using Secret different = Secret.FromString("synthetic-different-secret");
        Assert.False(secret.FixedTimeEquals(different));

        secret.Dispose();
        Assert.True(secret.IsDisposed);
        Assert.Equal("[redacted]", secret.ToString());
        Assert.Throws<ObjectDisposedException>(() => secret.RevealString());
        Assert.Throws<ObjectDisposedException>(() => { _ = secret.RevealUtf8(); });
        Assert.Throws<ObjectDisposedException>(() => secret.Clone());
        Assert.Throws<ObjectDisposedException>(() => { _ = secret.ByteLength; });
        secret.Dispose();

        Assert.Equal(raw, clone.RevealString());
        Assert.True(clone.FixedTimeEquals(clone));
    }

    [Fact]
    public void Credential_FormatsWithoutToken_AndOwnsItsSecret()
    {
        DateTimeOffset expiry = DateTimeOffset.Parse("2030-06-01T12:00:00Z", CultureInfo.InvariantCulture);
        using var credential = TestData.Credential("cred-main", 11, "Rotating synthetic credential", expiry);
        string token = credential.RevealToken();
        Assert.Equal(TestData.Token(11), token);
        Assert.Equal("cred-main", credential.Id);
        Assert.Equal("Rotating synthetic credential", credential.Label);
        Assert.Equal(expiry, credential.ExpiresAt);
        Assert.False(credential.IsExpired(expiry.AddTicks(-1)));
        Assert.True(credential.IsExpired(expiry));
        Assert.True(credential.IsExpired(expiry.AddDays(1)));

        string formatted = credential.ToString();
        Assert.DoesNotContain(token, formatted);
        Assert.Contains("[redacted]", formatted);
        Assert.Contains("cred-main", formatted);

        using Secret clone = credential.CloneToken();
        Assert.Equal(token, clone.RevealString());
        credential.Dispose();
        Assert.True(credential.IsDisposed);
        Assert.Equal(formatted, credential.ToString());
        Assert.DoesNotContain(token, credential.ToString());
        ObjectDisposedException error = Assert.Throws<ObjectDisposedException>(() => credential.RevealToken());
        Assert.DoesNotContain(token, error.ToString());
        Assert.Throws<ObjectDisposedException>(() => credential.CloneToken());
        credential.Dispose();
        Assert.Equal(token, clone.RevealString());
    }

    [Fact]
    public void Credential_FromToken_RejectsInvalidInput_WithoutEchoingSecret()
    {
        string token = TestData.Token(12);
        LingranFormatException badId = Assert.Throws<LingranFormatException>(() => LingranCredential.FromToken("Bad-Id", token));
        Assert.Equal("invalid_id", badId.Code);
        Assert.DoesNotContain(token, badId.ToString());

        string invalidToken = token + "=";
        LingranFormatException badToken = Assert.Throws<LingranFormatException>(() => LingranCredential.FromToken("cred-main", invalidToken));
        Assert.Equal("invalid_token", badToken.Code);
        Assert.DoesNotContain(invalidToken, badToken.ToString());

        LingranFormatException badLabel = Assert.Throws<LingranFormatException>(() => LingranCredential.FromToken("cred-main", token, "label\nline"));
        Assert.Equal("invalid_text", badLabel.Code);
        Assert.DoesNotContain(token, badLabel.ToString());
    }

    [Fact]
    public void InMemoryStore_AtomicallyReplacesAndZeroesTheRotatedSecret()
    {
        using var store = new InMemoryCredentialStore();
        var oldCredential = TestData.Credential("cred-main", 20);
        store.Set(oldCredential);
        Assert.Equal(1, store.Count);

        Assert.True(store.TryResolveToken("cred-main", out Secret? before));
        Assert.NotNull(before);
        Assert.Equal(TestData.Token(20), before.RevealString());
        before.Dispose();

        var oldTokenString = oldCredential.RevealToken();
        var replacement = TestData.Credential("cred-main", 21);
        string newTokenString = replacement.RevealToken();
        store.Set(replacement);
        Assert.True(oldCredential.IsDisposed);
        Assert.False(replacement.IsDisposed);
        Assert.Equal(1, store.Count);
        Assert.Throws<ObjectDisposedException>(() => oldCredential.RevealToken());

        Assert.True(store.TryResolveToken("cred-main", out Secret? after));
        Assert.NotNull(after);
        using (after)
        {
            Assert.Equal(newTokenString, after.RevealString());
            Assert.NotEqual(oldTokenString, after.RevealString());
        }

        Assert.DoesNotContain(oldTokenString, replacement.ToString());
        Assert.DoesNotContain(newTokenString, replacement.ToString());
        Assert.DoesNotContain(oldTokenString, store.ToString());

        // Re-adding the same credential object is a no-op, not a self-rotation.
        store.Set(replacement);
        Assert.False(replacement.IsDisposed);
        Assert.Equal(1, store.Count);

        Assert.True(store.TryResolveToken("cred-main", out Secret? survivingClone));
        Assert.NotNull(survivingClone);
        Assert.True(store.Remove("cred-main"));
        Assert.True(replacement.IsDisposed);
        Assert.Equal(newTokenString, survivingClone.RevealString());
        survivingClone.Dispose();
        Assert.False(store.TryResolveToken("cred-main", out Secret? missing));
        Assert.Null(missing);
        Assert.False(store.Remove("cred-main"));
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public void InMemoryStore_ClearAndDisposeZeroCredentials_AndRejectFurtherUse()
    {
        var store = new InMemoryCredentialStore();
        var main = TestData.Credential("cred-main", 30);
        var backup = TestData.Credential("cred-backup", 31);
        store.Set(main);
        store.Set(backup);
        Assert.Equal(2, store.Count);
        store.Clear();
        Assert.Equal(0, store.Count);
        Assert.True(main.IsDisposed);
        Assert.True(backup.IsDisposed);

        var late = TestData.Credential("cred-late", 32);
        store.Set(late);
        store.Dispose();
        Assert.True(late.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => { _ = store.Count; });
        Assert.Throws<ObjectDisposedException>(() => store.Set(TestData.Credential("cred-extra", 33)));
        Assert.Throws<ObjectDisposedException>(() => store.TryResolveToken("cred-late", out _));
        Assert.Throws<ObjectDisposedException>(() => store.Remove("cred-late"));
        Assert.Throws<ObjectDisposedException>(() => store.Clear());
        store.Dispose();
    }
}
