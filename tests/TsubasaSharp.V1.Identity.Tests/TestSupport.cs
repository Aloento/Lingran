using System.Security.Cryptography;
using TsubasaSharp.V1.Identity;

namespace TsubasaSharp.V1.Identity.Tests;

internal sealed class ManualTimeProvider : TimeProvider
{
    private long _utcTicks;

    public ManualTimeProvider(DateTimeOffset start) => _utcTicks = start.UtcTicks;

    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _utcTicks), TimeSpan.Zero);

    public void Advance(TimeSpan delta) => Interlocked.Add(ref _utcTicks, delta.Ticks);

    public void Set(DateTimeOffset value) => Interlocked.Exchange(ref _utcTicks, value.UtcTicks);
}

/// <summary>Test-only synthetic protector using AES-GCM with an ephemeral in-memory key. Never for production use.</summary>
internal sealed class TestKeyProtector : IKeyProtector
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);

    public TestKeyProtector(string scheme = "test-aes-gcm") => Scheme = scheme;

    public string Scheme { get; }

    public ValueTask<byte[]> ProtectAsync(ReadOnlyMemory<byte> plaintext, ReadOnlyMemory<byte> associatedData, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSize];
        using (var aes = new AesGcm(_key, TagSize))
        {
            aes.Encrypt(nonce, plaintext.Span, ciphertext, tag, associatedData.Span);
        }

        byte[] result = new byte[NonceSize + TagSize + ciphertext.Length];
        nonce.CopyTo(result, 0);
        tag.CopyTo(result, NonceSize);
        ciphertext.CopyTo(result, NonceSize + TagSize);
        return ValueTask.FromResult(result);
    }

    public ValueTask<byte[]> UnprotectAsync(ReadOnlyMemory<byte> protectedData, ReadOnlyMemory<byte> associatedData, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (protectedData.Length < NonceSize + TagSize)
        {
            throw new CryptographicException("Protected payload is truncated.");
        }

        ReadOnlySpan<byte> span = protectedData.Span;
        ReadOnlySpan<byte> nonce = span[..NonceSize];
        ReadOnlySpan<byte> tag = span.Slice(NonceSize, TagSize);
        ReadOnlySpan<byte> ciphertext = span[(NonceSize + TagSize)..];
        byte[] plaintext = new byte[ciphertext.Length];
        using (var aes = new AesGcm(_key, TagSize))
        {
            aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData.Span);
        }

        return ValueTask.FromResult(plaintext);
    }
}

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        FullPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "TsubasaSharp.V1.Identity.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(FullPath);
    }

    public string FullPath { get; }

    public string SubPath(string name) => System.IO.Path.Combine(FullPath, name);

    public void Dispose()
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (Directory.Exists(FullPath))
                {
                    Directory.Delete(FullPath, recursive: true);
                }

                return;
            }
            catch (IOException) when (attempt < 2)
            {
                Thread.Sleep(50);
            }
            catch (UnauthorizedAccessException) when (attempt < 2)
            {
                Thread.Sleep(50);
            }
            catch (IOException)
            {
                return;
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }
        }
    }
}

internal sealed class TestMembership : IDisposable
{
    private readonly List<IdentityKeyPair> _keys = [];

    public TestMembership(string founderName = "Founder")
    {
        Founder = Own(IdentityKeyPair.Create());
        Id = MembershipId.New();
        Log = MembershipLog.Create(MembershipRecord.CreateGenesis(Founder, Id, founderName));
    }

    public MembershipId Id { get; }

    public IdentityKeyPair Founder { get; }

    public MembershipLog Log { get; set; }

    public MembershipState State => Log.State;

    public IdentityKeyPair Own(IdentityKeyPair key)
    {
        _keys.Add(key);
        return key;
    }

    public IdentityKeyPair NewMember(MembershipPermissions permissions, string name)
    {
        IdentityKeyPair member = Own(IdentityKeyPair.Create());
        Log = Log.Add(MembershipRecord.CreateAdd(Founder, Id, Log.NextLamport, member.Id, member.PublicKey, permissions, name));
        return member;
    }

    public MembershipLog Append(MembershipRecord record)
    {
        Log = Log.Add(record);
        return Log;
    }

    public MembershipLog Publish(MembershipLog candidate)
    {
        Log = candidate;
        return candidate;
    }

    public void Dispose()
    {
        foreach (IdentityKeyPair key in _keys)
        {
            key.Dispose();
        }
    }
}

internal static class MembershipSnapshotText
{
    public static string Describe(MembershipState state)
        => string.Join("|", state.Members.Select(member
            => $"{member.Id.Value}:{member.DisplayName}:{(uint)member.Permissions}:{member.IsRevoked}"))
            + $"|max={state.MaxLamport}|genesis={state.GenesisRecordId.Value}";
}
