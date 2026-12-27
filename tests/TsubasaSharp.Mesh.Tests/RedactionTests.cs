namespace TsubasaSharp.Mesh.Tests;

public class RedactionTests
{
    [Fact]
    public void LogRedaction_ShowsOnlyTokenKind_AndDescribeNeverLeaksSecrets()
    {
        using var owner = Fixtures.Owner(0x51);
        using var inviter = Fixtures.Node(0x52);
        string ownerToken = MeshOwnerToken.Encode(owner);
        Assert.Equal("tsubasa-owner:<redacted>", MeshLogRedaction.Token(ownerToken));
        Assert.Equal("tsubasa-join:<redacted>", MeshLogRedaction.Token("  tsubasa-join:abcdef  "));
        Assert.Equal("tsubasa-share:<redacted>", MeshLogRedaction.Token("tsubasa-share:abc"));
        Assert.Equal("<redacted>", MeshLogRedaction.Token("some-secret"));
        Assert.Equal("<empty>", MeshLogRedaction.Token(" "));
        Assert.Equal("<empty>", MeshLogRedaction.Token(null));

        var invitation = Fixtures.Invitation(owner, rank: 3, secretFill: 0x6C, node: inviter);
        string invitationText = invitation.EncodeLine();
        byte[] secret = invitation.Secret;
        string desc = MeshLogRedaction.Describe(invitation);
        Assert.DoesNotContain(Convert.ToHexString(secret), desc, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(secret).TrimEnd('='), desc, StringComparison.Ordinal);
        Assert.DoesNotContain(invitationText["tsubasa-join:".Length..], desc, StringComparison.Ordinal);
        Assert.Contains("rank=3", desc);
        Assert.DoesNotContain(Convert.ToHexString(secret), invitation.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(invitationText["tsubasa-join:".Length..], invitation.ToString(), StringComparison.Ordinal);

        var cert = Fixtures.OwnerCert(owner, inviter, serial: 4, name: "alpha");
        string certDesc = MeshLogRedaction.Describe(cert);
        Assert.Contains("name=alpha", certDesc);
        Assert.Contains("serial=4", certDesc);
        Assert.Contains("rank=1", certDesc);
        Assert.Contains(inviter.NodeId.ToString(), certDesc);
        var record = Fixtures.Record(inviter, owner, version: 5);
        string recDesc = MeshLogRedaction.Describe(record);
        Assert.Contains("version=5", recDesc);
        Assert.Contains(inviter.NodeId.ToString(), recDesc);
        Assert.DoesNotContain(Convert.ToHexString(record.Signature), recDesc, StringComparison.OrdinalIgnoreCase);
        var grant = Fixtures.ShareGrant(owner, inviter, inviter, MeshShareTarget.ForPort(8080));
        string grantDesc = MeshLogRedaction.Describe(grant);
        Assert.Contains("port:tcp:8080", grantDesc);
        Assert.DoesNotContain(Convert.ToHexString(grant.Signature), grantDesc, StringComparison.OrdinalIgnoreCase);

        Assert.Throws<ArgumentNullException>(() => MeshLogRedaction.Describe((MeshInvitation)null!));
        Assert.Throws<ArgumentNullException>(() => MeshLogRedaction.Describe((MeshShareLine)null!));
        Assert.Throws<ArgumentNullException>(() => MeshLogRedaction.Describe((MeshShareGrant)null!));
        Assert.Throws<ArgumentNullException>(() => MeshLogRedaction.Describe((MeshCertificate)null!));
        Assert.Throws<ArgumentNullException>(() => MeshLogRedaction.Describe((MeshRecord)null!));
    }
}
