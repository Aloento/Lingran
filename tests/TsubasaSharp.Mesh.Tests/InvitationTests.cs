using System.Text;

namespace TsubasaSharp.Mesh.Tests;

public class InvitationTests
{
    private static string CertHex(MeshCertificate certificate) => Convert.ToHexString(MeshCertificateCodec.Encode(certificate));

    private static MeshCertificate SignInvitationCertificateForGone(MeshNodeIdentity inviter, MeshInvitation invitation, uint rank, uint serial, MeshOwnerKeyPair owner)
    {
        using var id = invitation.DeriveInvitationIdentity();
        var unsigned = new MeshCertificate
        {
            Rank = rank,
            Serial = serial,
            Rights = MeshRights.Invitation | MeshRights.Gone,
            Ed25519PublicKey = id.Ed25519PublicKey,
            X25519PublicKey = id.X25519PublicKey,
            By = inviter.NodeId,
            Name = string.Empty,
        };
        return MeshCertificateCodec.SignWithNode(unsigned, inviter, owner.PublicKey);
    }

    private static MeshCertificate ManualJoin(MeshInvitation invitation, MeshNodeIdentity signer, MeshNodeIdentity target, uint rank, uint serial, MeshRights rights, string name, MeshOwnerKeyPair owner)
    {
        // "signer" is normally the invitation identity; By is always the invitation's node ID.
        using var invitationIdentity = invitation.DeriveInvitationIdentity();
        var unsigned = new MeshCertificate
        {
            Rank = rank,
            Serial = serial,
            Rights = rights,
            Ed25519PublicKey = target.Ed25519PublicKey,
            X25519PublicKey = target.X25519PublicKey,
            By = invitationIdentity.NodeId,
            Name = name,
        };
        return MeshCertificateCodec.SignWithNode(unsigned, signer, owner.PublicKey);
    }

    [Fact]
    public void Invitation_JoinCountsWithInvitationRights_OnlyWhileActive()
    {
        using var owner = Fixtures.Owner(0x80);
        using var inviter = Fixtures.Node(0x81);
        using var invitee = Fixtures.Node(0x82);
        using var other = Fixtures.Node(0x83);
        var inviterCert = Fixtures.OwnerCert(owner, inviter, rank: 1, serial: 1,
            rights: MeshRights.Admit | MeshRights.Open | MeshRights.Relay | MeshRights.Exit, name: "host");
        var invitation = Fixtures.Invitation(owner, rank: 2, secretFill: 0x5A, node: inviter);
        var gives = MeshRights.Open | MeshRights.Manage | MeshRights.Relay; // inviter lacks Manage: attenuated to Open|Relay
        var invitationCert = invitation.CreateInvitationCertificate(inviter, gives, Fixtures.InvitationSerial, "guest-area");
        var joinCert = invitation.CreateJoinCertificate(invitee, name: "phone", serial: Fixtures.InvitationSerial + 50,
            reached: [new MeshReachedAddress(Fixtures.Addr(192, 0, 2, 99), 777)],
            allow: [new MeshAllowedAccess(other.NodeId, "80")]);

        var result = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert], [], Fixtures.AtInvitation);
        var state = Assert.Single(result.Invitations);
        Assert.Equal(invitation.InvitationId, state.InvitationId);
        Assert.Equal(2u, state.Rank);
        Assert.Equal(Fixtures.InvitationSerial, state.Serial);
        Assert.True(state.IsActive);
        Assert.False(state.Expired);
        Assert.False(state.Consumed);
        Assert.False(state.Revoked);
        Assert.Equal((MeshRights.Open | MeshRights.Relay), state.Rights);
        Assert.Equal(MeshRights.Invitation, state.DeclaredRights & MeshRights.Invitation);
        Assert.Equal(invitee.NodeId, state.JoinedNodeId);
        Assert.NotNull(state.JoinCertificate);
        Assert.Equal(joinCert.Signature, state.JoinCertificate!.Signature);

        Assert.True(result.TryGetMember(invitee.NodeId, out var member));
        Assert.NotNull(member);
        Assert.True(member!.IsInvitationDerived);
        Assert.False(member.IsOwner);
        Assert.Equal(invitation.InvitationId, member.InvitationId);
        Assert.Equal(3u, member.Rank);
        Assert.Equal((MeshRights.Open | MeshRights.Relay), member.Rights);
        Assert.Equal("phone", member.Name);
        Assert.Equal(invitee.Ed25519PublicKey, member.Ed25519PublicKey);
        Assert.Equal(invitee.X25519PublicKey, member.X25519PublicKey);
        Assert.Equal(joinCert.Signature, member.HoldingCertificate!.Signature);
        Assert.Equal(invitation.InvitationId, member.HeldBy);
        Assert.Equal(Fixtures.InvitationSerial + 50, member.Serial);
        Assert.Null(member.SelfCertificate);
        var reached = Assert.Single(member.Reached);
        Assert.Equal(777, reached.Port);
        var allow = Assert.Single(member.Allow);
        Assert.Equal(other.NodeId, allow.Node);
        Assert.Equal("80", allow.What);
        Assert.Equal(3, result.MemberList.Count);
        Assert.Equal(3, result.KeptCertificates.Count);
        Assert.Empty(result.KeptRecords);
        Assert.DoesNotContain(result.Members.Keys, id => id == invitation.InvitationId);
        Assert.Equal(new[] { MeshListCodec.EntryFor(inviterCert), MeshListCodec.EntryFor(invitationCert), MeshListCodec.EntryFor(joinCert) }.OrderBy(e => e.Key), result.HeldEntries);

        // The invitation is good for a day after its serial; it is over at exactly serial + 86,400.
        var oneSecondBefore = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert], [], Fixtures.InvitationSerial + 86_399);
        Assert.True(Assert.Single(oneSecondBefore.Invitations).IsActive);
        Assert.True(oneSecondBefore.TryGetMember(invitee.NodeId, out _));

        var atExpiry = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert], [], Fixtures.InvitationSerial + 86_400);
        var expired = Assert.Single(atExpiry.Invitations);
        Assert.True(expired.Expired);
        Assert.False(expired.IsActive);
        Assert.False(expired.Revoked);
        Assert.Null(expired.JoinedNodeId);
        Assert.Null(expired.JoinCertificate);
        Assert.False(atExpiry.TryGetMember(invitee.NodeId, out _));
        Assert.False(atExpiry.TryGetMember(invitation.InvitationId, out _));
        Assert.Equal(2, atExpiry.MemberList.Count);
        Assert.Equal(2, atExpiry.KeptCertificates.Count);
        Assert.Contains(CertHex(invitationCert), atExpiry.KeptCertificates.Select(CertHex));
        Assert.DoesNotContain(CertHex(joinCert), atExpiry.KeptCertificates.Select(CertHex));
        Assert.Empty(atExpiry.KeptRecords);

        // The inviter's regular certificate for the invitee is what makes it a member again.
        var regular = Fixtures.OwnerCert(owner, invitee, rank: 1, serial: 5, rights: MeshRights.Relay | MeshRights.Open, name: "phone");
        var withRegular = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert, regular], [], Fixtures.InvitationSerial + 86_400);
        Assert.True(withRegular.TryGetMember(invitee.NodeId, out var regularMember));
        Assert.False(regularMember!.IsInvitationDerived);
        Assert.Equal(1u, regularMember.Rank);
        Assert.Equal(regular.Signature, regularMember.HoldingCertificate!.Signature);
        Assert.Null(regularMember.InvitationId);
        Assert.Null(Assert.Single(withRegular.Invitations).JoinedNodeId);
    }

    [Fact]
    public void Invitation_AllowListNeedsOpen_JoinCertificateRightsAreIgnored_AndLaterSelfCertSpeaksOnlyNameAndReached()
    {
        using var owner = Fixtures.Owner(0x90);
        using var inviter = Fixtures.Node(0x91);
        using var invitee = Fixtures.Node(0x92);
        using var other = Fixtures.Node(0x93);
        var inviterCert = Fixtures.OwnerCert(owner, inviter, rank: 1, serial: 1, rights: MeshRights.Admit | MeshRights.Manage, name: "host");
        var invitation = Fixtures.Invitation(owner, rank: 2, secretFill: 0x5B, node: inviter);
        var invitationCert = invitation.CreateInvitationCertificate(inviter, MeshRights.Open | MeshRights.Manage | MeshRights.Relay, Fixtures.InvitationSerial);
        var reached1 = new[] { new MeshReachedAddress(Fixtures.Addr(192, 0, 2, 1), 1111) };
        var reached2 = new[] { new MeshReachedAddress(Fixtures.Addr(192, 0, 2, 2), 2222) };
        var joinCert = invitation.CreateJoinCertificate(invitee, name: "joined", serial: Fixtures.InvitationSerial + 50, reached: reached1,
            behind: [new MeshBehindNetwork(Fixtures.Addr(10, 0, 0, 0), 8)],
            allow: [new MeshAllowedAccess(other.NodeId, "443")]);
        var earlySelf = Fixtures.SelfCert(invitee, owner, rank: 9, serial: Fixtures.InvitationSerial + 49, name: "early", reached: reached2);
        var lateSelf = Fixtures.SelfCert(invitee, owner, rank: 9, serial: Fixtures.InvitationSerial + 60, name: "renamed", reached: reached2);

        var result = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert, earlySelf, lateSelf], [], Fixtures.AtInvitation);
        var state = Assert.Single(result.Invitations);
        // Inviter has Admit and Manage but not Open or Leave; Relay is unconditionally grantable.
        Assert.Equal((MeshRights.Relay | MeshRights.Manage), state.Rights);
        Assert.False(state.Rights.Has(MeshRights.Open));
        Assert.True(result.TryGetMember(invitee.NodeId, out var member));
        Assert.NotNull(member);
        Assert.Equal((MeshRights.Relay | MeshRights.Manage), member!.Rights);
        Assert.Equal("renamed", member.Name);
        Assert.Equal(reached2, member.Reached);
        Assert.Equal(joinCert.Behind, member.Behind);
        Assert.Empty(member.Allow); // the invitation's effective rights do not include Open
        Assert.NotNull(member.SelfCertificate);
        Assert.Equal(lateSelf.Signature, member.SelfCertificate!.Signature);
        Assert.Equal(joinCert.Signature, member.HoldingCertificate!.Signature);
        Assert.Equal(invitation.InvitationId, member.HeldBy);
        Assert.Equal(4, result.KeptCertificates.Count);
        Assert.DoesNotContain(CertHex(earlySelf), result.KeptCertificates.Select(CertHex));
    }

    [Fact]
    public void Invitation_Revocation_ByLaterGoneCertificate_RemovesInvitationAndItsJoinedNode()
    {
        using var owner = Fixtures.Owner(0xA0);
        using var inviter = Fixtures.Node(0xA1);
        using var invitee = Fixtures.Node(0xA2);
        var inviterCert = Fixtures.OwnerCert(owner, inviter, rank: 1, serial: 1, rights: MeshRights.All, name: "host");
        var invitation = Fixtures.Invitation(owner, rank: 2, secretFill: 0x5C, node: inviter);
        var invitationCert = invitation.CreateInvitationCertificate(inviter, MeshRights.Open | MeshRights.Relay, Fixtures.InvitationSerial);
        var joinCert = invitation.CreateJoinCertificate(invitee, "guest", Fixtures.InvitationSerial + 10);
        var revocation = SignInvitationCertificateForGone(inviter, invitation, rank: 2, serial: Fixtures.InvitationSerial + 20, owner);

        var live = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert], [], Fixtures.AtInvitation);
        Assert.True(live.TryGetMember(invitee.NodeId, out _));

        var revoked = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert, revocation], [], Fixtures.AtInvitation);
        var state = Assert.Single(revoked.Invitations);
        Assert.True(state.Revoked);
        Assert.False(state.IsActive);
        Assert.Null(state.JoinedNodeId);
        Assert.Null(state.JoinCertificate);
        Assert.Equal(Fixtures.InvitationSerial + 20, state.Serial);
        Assert.False(revoked.TryGetMember(invitee.NodeId, out _));
        Assert.Equal(2, revoked.MemberList.Count);
        Assert.Contains(CertHex(revocation), revoked.KeptCertificates.Select(CertHex));
        Assert.DoesNotContain(CertHex(invitationCert), revoked.KeptCertificates.Select(CertHex));
        Assert.DoesNotContain(CertHex(joinCert), revoked.KeptCertificates.Select(CertHex));

        // An older invitation certificate cannot revive it afterwards.
        var withOld = MeshReducer.Reduce(owner.PublicKey, [revocation, invitationCert, joinCert, inviterCert], [], Fixtures.AtInvitation);
        Assert.True(Assert.Single(withOld.Invitations).Revoked);
        Assert.False(withOld.TryGetMember(invitee.NodeId, out _));
    }

    [Fact]
    public void Invitation_AValidRecordOfTheChosenJoinConsumesIt_EvenWhenThatNodeIsAlsoARegularMember()
    {
        using var owner = Fixtures.Owner(0xB0);
        using var inviter = Fixtures.Node(0xB1);
        using var invitee = Fixtures.Node(0xB2);
        using var other = Fixtures.Node(0xB3);
        var inviterCert = Fixtures.OwnerCert(owner, inviter, rank: 1, serial: 1, rights: MeshRights.All, name: "host");
        var invitation = Fixtures.Invitation(owner, rank: 2, secretFill: 0x5D, node: inviter);
        var invitationCert = invitation.CreateInvitationCertificate(inviter, MeshRights.Open | MeshRights.Relay, Fixtures.InvitationSerial);
        var joinCert = invitation.CreateJoinCertificate(invitee, "new-phone", Fixtures.InvitationSerial + 10);
        var recInvitee = Fixtures.Record(invitee, owner, version: 1);
        var recOther = Fixtures.Record(other, owner, version: 1);

        var withoutRecord = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert], [], Fixtures.AtInvitation);
        Assert.True(Assert.Single(withoutRecord.Invitations).IsActive);
        Assert.True(withoutRecord.TryGetMember(invitee.NodeId, out _));

        // A record of some other node does not consume the invitation.
        var unrelatedRecord = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert], [recOther], Fixtures.AtInvitation);
        Assert.True(Assert.Single(unrelatedRecord.Invitations).IsActive);
        Assert.True(unrelatedRecord.TryGetMember(invitee.NodeId, out _));
        Assert.Empty(unrelatedRecord.KeptRecords);

        // A record of the chosen invitee consumes it. With no regular certificate yet the
        // invitation-derived membership stops, and its record/join certificate are not kept.
        var consumedOnly = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert], [recInvitee], Fixtures.AtInvitation);
        var consumedState = Assert.Single(consumedOnly.Invitations);
        Assert.True(consumedState.Consumed);
        Assert.False(consumedState.IsActive);
        Assert.False(consumedState.Expired);
        Assert.False(consumedState.Revoked);
        Assert.Null(consumedState.JoinedNodeId);
        Assert.False(consumedOnly.TryGetMember(invitee.NodeId, out _));
        Assert.Empty(consumedOnly.KeptRecords);
        Assert.DoesNotContain(CertHex(joinCert), consumedOnly.KeptCertificates.Select(CertHex));
        Assert.Contains(CertHex(invitationCert), consumedOnly.KeptCertificates.Select(CertHex));

        // Once the inviter's regular certificate exists the invitee belongs by it, the record is
        // kept, and the invitation still counts as consumed (its chosen node has a record).
        var regular = Fixtures.OwnerCert(owner, invitee, rank: 1, serial: 2, rights: MeshRights.Relay | MeshRights.Open, name: "new-phone");
        var withRegular = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinCert, regular], [recInvitee], Fixtures.AtInvitation);
        var regularState = Assert.Single(withRegular.Invitations);
        Assert.True(regularState.Consumed);
        Assert.False(regularState.IsActive);
        Assert.Null(regularState.JoinedNodeId);
        Assert.False(regularState.Revoked);
        Assert.False(regularState.Expired);
        Assert.True(withRegular.TryGetMember(invitee.NodeId, out var regularMember));
        Assert.False(regularMember!.IsInvitationDerived);
        Assert.Equal(regular.Signature, regularMember.HoldingCertificate!.Signature);
        Assert.Single(withRegular.KeptRecords);
        Assert.Equal(1u, withRegular.KeptRecords[0].Version);
        Assert.DoesNotContain(CertHex(joinCert), withRegular.KeptCertificates.Select(CertHex));
        Assert.Contains(CertHex(invitationCert), withRegular.KeptCertificates.Select(CertHex));
    }

    [Fact]
    public void Invitation_CountsForOneMachineOnly_LowestSerialThenCheck_AndTheNodeThatBelongsByAnotherLocksIt()
    {
        using var owner = Fixtures.Owner(0xC0);
        using var inviter = Fixtures.Node(0xC1);
        using var x = Fixtures.Node(0xC2);
        using var y = Fixtures.Node(0xC3);
        var inviterCert = Fixtures.OwnerCert(owner, inviter, rank: 1, serial: 1, rights: MeshRights.All, name: "host");
        var invitation = Fixtures.Invitation(owner, rank: 2, secretFill: 0x5E, node: inviter);
        var invitationCert = invitation.CreateInvitationCertificate(inviter, MeshRights.Open | MeshRights.Relay, Fixtures.InvitationSerial);
        var joinX = invitation.CreateJoinCertificate(x, "x", Fixtures.InvitationSerial + 50);
        var joinY = invitation.CreateJoinCertificate(y, "y", Fixtures.InvitationSerial + 40);

        var lowestWins = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinX, joinY], [], Fixtures.AtInvitation);
        var state = Assert.Single(lowestWins.Invitations);
        Assert.Equal(y.NodeId, state.JoinedNodeId);
        Assert.Equal(joinY.Signature, state.JoinCertificate!.Signature);
        Assert.True(lowestWins.TryGetMember(y.NodeId, out var memberY));
        Assert.True(memberY!.IsInvitationDerived);
        Assert.Equal(joinY.Signature, memberY.HoldingCertificate!.Signature);
        Assert.False(lowestWins.TryGetMember(x.NodeId, out _));
        Assert.DoesNotContain(CertHex(joinX), lowestWins.KeptCertificates.Select(CertHex));
        Assert.Contains(CertHex(joinY), lowestWins.KeptCertificates.Select(CertHex));

        // Same serial: the lower check wins ("of several the one with the lowest serial, or check").
        var joinYAlt = invitation.CreateJoinCertificate(y, "y-alt", Fixtures.InvitationSerial + 40);
        uint checkA = MeshCertificateCodec.ComputeCheck(joinY);
        uint checkB = MeshCertificateCodec.ComputeCheck(joinYAlt);
        Assert.NotEqual(checkA, checkB);
        MeshCertificate expectedJoin = checkA < checkB ? joinY : joinYAlt;
        string expectedName = checkA < checkB ? "y" : "y-alt";
        var sameSerial = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinYAlt, joinY, joinX], [], Fixtures.AtInvitation);
        var sameSerialState = Assert.Single(sameSerial.Invitations);
        Assert.Equal(expectedJoin.Signature, sameSerialState.JoinCertificate!.Signature);
        Assert.True(sameSerial.TryGetMember(y.NodeId, out var sameSerialMember));
        Assert.Equal(expectedName, sameSerialMember!.Name);
        Assert.Equal(expectedJoin.Signature, sameSerialMember.HoldingCertificate!.Signature);

        // The lowest join certificate belongs to a regularly admitted node. The invitation has
        // still chosen that one machine, so it cannot give its rights to x as well.
        var regularY = Fixtures.OwnerCert(owner, y, rank: 1, serial: 2, rights: MeshRights.Relay, name: "y");
        var locked = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinX, joinY, regularY], [], Fixtures.AtInvitation);
        var lockedState = Assert.Single(locked.Invitations);
        Assert.True(lockedState.IsActive);
        Assert.Null(lockedState.JoinedNodeId);
        Assert.Null(lockedState.JoinCertificate);
        Assert.True(locked.TryGetMember(y.NodeId, out var regularMember));
        Assert.False(regularMember!.IsInvitationDerived);
        Assert.Equal(regularY.Signature, regularMember.HoldingCertificate!.Signature);
        Assert.False(locked.TryGetMember(x.NodeId, out _));
        Assert.DoesNotContain(CertHex(joinX), locked.KeptCertificates.Select(CertHex));
        Assert.DoesNotContain(CertHex(joinY), locked.KeptCertificates.Select(CertHex));
    }

    [Fact]
    public void Invitation_AcrossInvitations_TheLowestJoinCertificateWinsForOneNode()
    {
        using var owner = Fixtures.Owner(0xD0);
        using var inviter = Fixtures.Node(0xD1);
        using var x = Fixtures.Node(0xD2);
        var inviterCert = Fixtures.OwnerCert(owner, inviter, rank: 1, serial: 1, rights: MeshRights.All, name: "host");
        var invitation1 = Fixtures.Invitation(owner, rank: 2, secretFill: 0x61, node: inviter);
        var invitation2 = Fixtures.Invitation(owner, rank: 2, secretFill: 0x62, node: inviter);
        Assert.NotEqual(invitation1.InvitationId, invitation2.InvitationId);
        var cert1 = invitation1.CreateInvitationCertificate(inviter, MeshRights.Relay | MeshRights.Open, Fixtures.InvitationSerial);
        var cert2 = invitation2.CreateInvitationCertificate(inviter, MeshRights.Exit | MeshRights.Manage, Fixtures.InvitationSerial);
        var join1 = invitation1.CreateJoinCertificate(x, "x-via-1", Fixtures.InvitationSerial + 50);
        var join2 = invitation2.CreateJoinCertificate(x, "x-via-2", Fixtures.InvitationSerial + 45);

        var result = MeshReducer.Reduce(owner.PublicKey, [inviterCert, cert1, cert2, join1, join2], [], Fixtures.AtInvitation);
        Assert.Equal(2, result.Invitations.Count);
        var state1 = Assert.Single(result.Invitations, i => i.InvitationId == invitation1.InvitationId);
        var state2 = Assert.Single(result.Invitations, i => i.InvitationId == invitation2.InvitationId);
        Assert.True(state1.IsActive);
        Assert.True(state2.IsActive);
        Assert.Null(state1.JoinedNodeId);
        Assert.Null(state1.JoinCertificate);
        Assert.Equal(x.NodeId, state2.JoinedNodeId);
        Assert.Equal(join2.Signature, state2.JoinCertificate!.Signature);
        Assert.Equal((MeshRights.Relay | MeshRights.Open), state1.Rights);
        Assert.Equal((MeshRights.Exit | MeshRights.Manage), state2.Rights);

        Assert.True(result.TryGetMember(x.NodeId, out var member));
        Assert.NotNull(member);
        Assert.True(member!.IsInvitationDerived);
        Assert.Equal(invitation2.InvitationId, member.InvitationId);
        Assert.Equal((MeshRights.Exit | MeshRights.Manage), member.Rights);
        Assert.Equal("x-via-2", member.Name);
        Assert.Equal(join2.Signature, member.HoldingCertificate!.Signature);
        Assert.DoesNotContain(CertHex(join1), result.KeptCertificates.Select(CertHex));
        Assert.Contains(CertHex(join2), result.KeptCertificates.Select(CertHex));
        Assert.Contains(CertHex(cert1), result.KeptCertificates.Select(CertHex));
        Assert.Contains(CertHex(cert2), result.KeptCertificates.Select(CertHex));
        Assert.Equal(3, result.MemberList.Count);

        // Reversing the inputs changes nothing.
        var reversed = MeshReducer.Reduce(owner.PublicKey, new[] { join2, cert2, join1, cert1, inviterCert }.Reverse().ToArray(), [], Fixtures.AtInvitation);
        Assert.Equal(join2.Signature, Assert.Single(reversed.Invitations, i => i.InvitationId == invitation2.InvitationId).JoinCertificate!.Signature);
        Assert.Equal(invitation2.InvitationId, Assert.Single(reversed.MemberList, m => m.NodeId == x.NodeId).InvitationId);
    }

    [Fact]
    public void Invitation_JoinCertificate_MustBeSignedByTheInvitation_MustBeHigherRank_AndJoinRightsAreIgnored()
    {
        using var owner = Fixtures.Owner(0xE0);
        using var inviter = Fixtures.Node(0xE1);
        using var invitee = Fixtures.Node(0xE2);
        using var tooLow = Fixtures.Node(0xE3);
        using var forged = Fixtures.Node(0xE4);
        using var stranger = Fixtures.Node(0xE5);
        var inviterCert = Fixtures.OwnerCert(owner, inviter, rank: 1, serial: 1, rights: MeshRights.All, name: "host");
        var invitation = Fixtures.Invitation(owner, rank: 2, secretFill: 0x63, node: inviter);
        var invitationCert = invitation.CreateInvitationCertificate(inviter, MeshRights.Open | MeshRights.Relay, Fixtures.InvitationSerial);
        using var invitationIdentity = invitation.DeriveInvitationIdentity();

        // Valid shape/signature but its own rights field says All: the invitation's rights win.
        var joinWithAllRights = ManualJoin(invitation, invitationIdentity, invitee, rank: 3, serial: Fixtures.InvitationSerial + 10, MeshRights.All, "all-rights", owner);
        var joinAtEqualRank = ManualJoin(invitation, invitationIdentity, tooLow, rank: 2, serial: Fixtures.InvitationSerial + 1, MeshRights.All, "too-low", owner);
        // Same By field (invitation ID) but signed by a different key: never counts.
        var forgedSigned = Fixtures.NodeCert(forged, owner, forged, rank: 3, serial: Fixtures.InvitationSerial + 1, rights: MeshRights.All, name: "forged");
        var forgedJoin = forgedSigned with { By = invitationIdentity.NodeId };

        var result = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, joinWithAllRights, joinAtEqualRank, forgedJoin], [], Fixtures.AtInvitation);
        var state = Assert.Single(result.Invitations);
        Assert.True(state.IsActive);
        Assert.Equal(invitee.NodeId, state.JoinedNodeId);
        Assert.Equal(joinWithAllRights.Signature, state.JoinCertificate!.Signature);
        Assert.True(result.TryGetMember(invitee.NodeId, out var member));
        Assert.NotNull(member);
        Assert.Equal((MeshRights.Open | MeshRights.Relay), member!.Rights);
        Assert.Equal("all-rights", member.Name);
        Assert.Equal(joinWithAllRights.Signature, member.HoldingCertificate!.Signature);
        Assert.False(result.TryGetMember(tooLow.NodeId, out _));
        Assert.False(result.TryGetMember(forged.NodeId, out _));
        Assert.Equal(3, result.MemberList.Count);
        Assert.DoesNotContain(CertHex(joinAtEqualRank), result.KeptCertificates.Select(CertHex));
        Assert.DoesNotContain(CertHex(forgedJoin), result.KeptCertificates.Select(CertHex));

        // A certificate of the invitation signed by a member without Admit does not count either.
        var inviterWithoutAdmit = Fixtures.OwnerCert(owner, stranger, rank: 1, serial: 1, rights: MeshRights.Open | MeshRights.Relay, name: "no-admit");
        using var invitationIdentity2 = invitation.DeriveInvitationIdentity();
        var unsignedInvitationCert = new MeshCertificate
        {
            Rank = 2,
            Serial = Fixtures.InvitationSerial,
            Rights = MeshRights.Invitation | MeshRights.Open,
            Ed25519PublicKey = invitationIdentity2.Ed25519PublicKey,
            X25519PublicKey = invitationIdentity2.X25519PublicKey,
            By = stranger.NodeId,
            Name = string.Empty,
        };
        var invitationCertFromNonAdmit = MeshCertificateCodec.SignWithNode(unsignedInvitationCert, stranger, owner.PublicKey);
        var withoutAdmit = MeshReducer.Reduce(owner.PublicKey, [inviterWithoutAdmit, invitationCertFromNonAdmit, joinWithAllRights], [], Fixtures.AtInvitation);
        Assert.Empty(withoutAdmit.Invitations);
        Assert.False(withoutAdmit.TryGetMember(invitee.NodeId, out _));
        Assert.Equal(2, withoutAdmit.MemberList.Count);
    }
    [Fact]
    public void InvitationHelpers_CreateSignedInvitationAndFreshInviteeJoin_ThatTheReducerAccepts()
    {
        using var owner = Fixtures.Owner(0x2E);
        using var otherOwner = Fixtures.Owner(0x2D);
        using var inviter = Fixtures.Node(0x2F);
        using var invitee = Fixtures.Node(0x30);
        uint serial = Fixtures.InvitationSerial;
        var invitation = Fixtures.Invitation(owner, rank: 2, secretFill: 0x4C, node: inviter);
        var inviterCert = Fixtures.OwnerCert(owner, inviter, rank: 1, serial: 5, rights: MeshRights.All, name: "inviter");

        MeshCertificate invitationCert = invitation.CreateInvitationCertificate(inviter, MeshRights.All, serial, "inv");
        Assert.True(invitationCert.IsInvitation);
        Assert.False(invitationCert.IsGone);
        Assert.Equal(MeshRights.All | MeshRights.Invitation, invitationCert.Rights);
        Assert.Equal(inviter.NodeId, invitationCert.By);
        Assert.Equal(invitation.InvitationId, invitationCert.Node);
        Assert.Equal(2u, invitationCert.Rank);
        Assert.Equal(serial, invitationCert.Serial);
        Assert.Equal("inv", invitationCert.Name);
        Assert.True(MeshCertificateCodec.VerifyNodeSignature(invitationCert, inviter.Ed25519PublicKey, owner.PublicKey));
        Assert.False(MeshCertificateCodec.VerifyOwnerSignature(invitationCert, owner.PublicKey));

        var reached = new[] { new MeshReachedAddress(Fixtures.Addr(198, 51, 100, 7), 443) };
        var behind = new[] { new MeshBehindNetwork(Fixtures.Addr(10, 0, 1, 0), 24) };
        MeshCertificate join = invitation.CreateJoinCertificate(invitee, "joined", serial + 50, behind: behind, reached: reached);
        using (var invitationIdentity = invitation.DeriveInvitationIdentity())
        {
            Assert.True(MeshCertificateCodec.VerifyNodeSignature(join, invitationIdentity.Ed25519PublicKey, owner.PublicKey));
        }
        Assert.False(MeshCertificateCodec.VerifyNodeSignature(join, invitee.Ed25519PublicKey, owner.PublicKey));
        Assert.False(join.IsInvitation);
        Assert.Equal(invitation.InvitationId, join.By);
        Assert.Equal(invitee.NodeId, join.Node);
        Assert.Equal(3u, join.Rank);
        Assert.Equal(serial + 50, join.Serial);
        Assert.Equal(MeshRights.None, join.Rights);
        Assert.Equal(invitee.Ed25519PublicKey, join.Ed25519PublicKey);
        Assert.Equal(invitee.X25519PublicKey, join.X25519PublicKey);
        Assert.Equal("joined", join.Name);
        Assert.Equal(behind, join.Behind);
        Assert.Equal(reached, join.Reached);

        var result = MeshReducer.Reduce(owner.PublicKey, [inviterCert, invitationCert, join], [], serial + 60);
        Assert.True(result.TryGetMember(invitee.NodeId, out var member));
        Assert.NotNull(member);
        Assert.True(member!.IsInvitationDerived);
        Assert.Equal(invitation.InvitationId, member.InvitationId);
        Assert.Equal(3u, member.Rank);
        Assert.Equal(MeshRights.All, member.Rights);
        Assert.Equal("joined", member.Name);
        Assert.Equal(reached.ToList(), member.Reached.ToList());
        Assert.Equal(behind.ToList(), member.Behind.ToList());
        var invitationState = Assert.Single(result.Invitations);
        Assert.True(invitationState.IsActive);
        Assert.Equal(invitee.NodeId, invitationState.JoinedNodeId);
        Assert.Equal(3, result.KeptCertificates.Count);

        var second = Fixtures.Invitation(owner, rank: 2, secretFill: 0x4D, node: inviter);
        MeshCertificate ownerInvitationCert = second.CreateOwnerInvitationCertificate(owner, MeshRights.Open, serial);
        Assert.True(ownerInvitationCert.IsInvitation);
        Assert.Equal(NodeId.Zero, ownerInvitationCert.By);
        Assert.Equal(MeshRights.Open | MeshRights.Invitation, ownerInvitationCert.Rights);
        Assert.Equal(second.InvitationId, ownerInvitationCert.Node);
        Assert.True(MeshCertificateCodec.VerifyOwnerSignature(ownerInvitationCert, owner.PublicKey));
        Assert.Throws<ArgumentException>(() => second.CreateOwnerInvitationCertificate(otherOwner, MeshRights.Open, serial));
        var join2 = second.CreateJoinCertificate(invitee, string.Empty, serial + 5);
        var result2 = MeshReducer.Reduce(owner.PublicKey, [ownerInvitationCert, join2], [], serial + 10);
        Assert.True(result2.TryGetMember(invitee.NodeId, out var member2));
        Assert.True(member2!.IsInvitationDerived);
        Assert.Equal(MeshRights.Open, member2.Rights);
        Assert.Equal(second.InvitationId, member2.InvitationId);
        Assert.Equal(invitee.NodeId, Assert.Single(result2.Invitations).JoinedNodeId);
    }
}
