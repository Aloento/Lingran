using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.MsQuic.Hosting;

/// <summary>Validates a server chain only against the caller-supplied roots and one explicit host name.</summary>
internal sealed class MsQuicStrictCertificateValidator
{
    private readonly X509Certificate2[] _roots;
    private readonly string _expectedHost;
    private readonly TimeProvider _timeProvider;
    private int _calls;
    private int _accepted;

    internal MsQuicStrictCertificateValidator(IReadOnlyList<X509Certificate2> roots, string expectedHost, TimeProvider timeProvider)
    {
        _roots = roots.ToArray();
        _expectedHost = expectedHost;
        _timeProvider = timeProvider;
    }

    internal int Calls => Volatile.Read(ref _calls);
    internal int Accepted => Volatile.Read(ref _accepted);

    internal bool Callback(object? sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        Interlocked.Increment(ref _calls);
        bool accepted = Validate(certificate as X509Certificate2, errors, chain, _expectedHost);
        if (accepted) Interlocked.Increment(ref _accepted);
        return accepted;
    }

    /// <summary>Returns true only for a valid serverAuth chain anchored in the supplied roots and the expected host.</summary>
    internal bool Validate(X509Certificate2? leaf, SslPolicyErrors providedErrors, X509Chain? presented, string expectedHost)
    {
        if (leaf is null) return false;
        // The TLS stack reported name mismatch or a missing certificate: never overrule it. A platform
        // chain error is expected because system roots are deliberately bypassed below.
        if ((providedErrors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0) return false;
        if (!leaf.MatchesHostname(expectedHost)) return false;

        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.VerificationTime = _timeProvider.GetUtcNow().UtcDateTime;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // serverAuth
            foreach (X509Certificate2 root in _roots)
            {
                if (root is null) return false;
                chain.ChainPolicy.CustomTrustStore.Add(root);
                chain.ChainPolicy.ExtraStore.Add(root);
            }
            if (presented is not null)
            {
                foreach (X509ChainElement element in presented.ChainElements)
                {
                    if (!ReferenceEquals(element.Certificate, leaf))
                        chain.ChainPolicy.ExtraStore.Add(element.Certificate);
                }
            }
            return chain.Build(leaf);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    internal string Describe() => $"direct MsQuic strict certificate validator for host {_expectedHost}, roots={_roots.Length}";
}