namespace TsubasaSharp.V1.Identity.Tests;

public sealed class MembershipTests
{
    [Fact]
    public void Genesis_creates_a_signed_founder_with_all_permissions()
    {
        using var membership = new TestMembership();
        MembershipRecord genesis = membership.Log.Records[0];
        MembershipMember founder = Assert.Single(membership.State.Members);

        Assert.True(genesis.IsGenesis);
        Assert.True(genesis.VerifySignature());
        Assert.Equal(0UL, genesis.Lamport);
        Assert.Equal(MembershipPermissions.All, genesis.Permissions);
        Assert.Equal(membership.Id, membership.State.MembershipId);
        Assert.Equal(genesis.Id, membership.State.GenesisRecordId);
        Assert.Equal(membership.Founder.Id, founder.Id);
        Assert.Equal(membership.Founder.PublicKey, founder.PublicKey);
        Assert.False(founder.IsRevoked);
        Assert.True(founder.HasPermission(MembershipPermissions.ManageMembers));
        Assert.Equal(1UL, membership.Log.NextLamport);
    }

    [Fact]
    public void Signed_add_update_and_revoke_drive_member_state()
    {
        using var membership = new TestMembership();
        IdentityKeyPair bob = membership.NewMember(
            MembershipPermissions.UseSharedResources | MembershipPermissions.ManageInvitations, "Bob");
        MembershipRecord addRecord = membership.Log.Records.Single(record => record.SubjectId == bob.Id);
        MembershipRecord decodedAdd = MembershipRecord.Decode(addRecord.Encode());
        Assert.Equal(addRecord.Id, decodedAdd.Id);
        Assert.True(decodedAdd.VerifySignature());
        Assert.Equal(addRecord.SubjectKey, decodedAdd.SubjectKey);
        Assert.True(membership.State.HasPermission(bob.Id, MembershipPermissions.ManageInvitations));
        Assert.False(membership.State.HasPermission(bob.Id, MembershipPermissions.ManageMembers));

        MembershipRecord update = MembershipRecord.CreateUpdate(membership.Founder, membership.Id,
            membership.Log.NextLamport, bob.Id, MembershipPermissions.ManageMembers | MembershipPermissions.ManageShares, "Bobby");
        membership.Append(update);
        MembershipMember updated = membership.State.FindMember(bob.Id)!;
        Assert.Equal("Bobby", updated.DisplayName);
        Assert.True(updated.HasPermission(MembershipPermissions.ManageMembers));
        Assert.False(updated.HasPermission(MembershipPermissions.UseSharedResources));
        Assert.Equal(update.Id, MembershipRecord.Decode(update.Encode()).Id);

        MembershipRecord revoke = MembershipRecord.CreateRevoke(membership.Founder, membership.Id,
            membership.Log.NextLamport, bob.Id);
        membership.Append(revoke);
        MembershipMember revoked = membership.State.FindMember(bob.Id)!;
        Assert.True(revoked.IsRevoked);
        Assert.False(revoked.IsActive);
        Assert.Equal(MembershipPermissions.None, revoked.Permissions);
        Assert.Equal("Bobby", revoked.DisplayName);
        Assert.False(membership.State.HasPermission(bob.Id, MembershipPermissions.ManageMembers));
        Assert.Equal(revoke.Id, MembershipRecord.Decode(revoke.Encode()).Id);
        Assert.True(MembershipRecord.Decode(revoke.Encode()).VerifySignature());
    }

    [Fact]
    public void Tampered_or_non_canonical_records_are_rejected()
    {
        using var membership = new TestMembership();
        IdentityKeyPair bob = membership.Own(IdentityKeyPair.Create());
        MembershipRecord update = MembershipRecord.CreateUpdate(membership.Founder, membership.Id, membership.Log.NextLamport,
            bob.Id, MembershipPermissions.UseSharedResources, "Bob");
        byte[] encoded = update.Encode();
        Assert.True(update.VerifySignature());

        byte[] tampered = (byte[])encoded.Clone();
        tampered[^1] ^= 0x01;
        MembershipRecord forged = MembershipRecord.Decode(tampered);
        Assert.False(forged.VerifySignature());
        Assert.Throws<IdentityValidationException>(() => membership.Log.Add(forged));

        Assert.Throws<IdentityFormatException>(() => MembershipRecord.Decode(encoded.Concat(new byte[] { 0 }).ToArray()));
        Assert.Throws<IdentityFormatException>(() => MembershipRecord.Decode(encoded.AsSpan(0, encoded.Length - 1)));
        Assert.Throws<IdentityFormatException>(() => MembershipRecord.Decode([]));
    }

    [Fact]
    public void Invalid_factory_arguments_are_rejected()
    {
        using var membership = new TestMembership();
        using IdentityKeyPair other = IdentityKeyPair.Create();

        Assert.Throws<IdentityValidationException>(() => MembershipRecord.CreateAdd(
            membership.Founder, membership.Id, membership.Log.NextLamport, other.Id, membership.Founder.PublicKey,
            MembershipPermissions.None, "Mismatch"));
        Assert.Throws<IdentityValidationException>(() => MembershipRecord.CreateAdd(
            membership.Founder, membership.Id, 0, other.Id, other.PublicKey, MembershipPermissions.None, "Zero"));
        Assert.Throws<IdentityValidationException>(() => MembershipRecord.CreateGenesis(membership.Founder, membership.Id, " "));

        MembershipRecord add = MembershipRecord.CreateAdd(membership.Founder, membership.Id, 1, other.Id, other.PublicKey,
            MembershipPermissions.None, "Other");
        Assert.Throws<IdentityValidationException>(() => MembershipLog.Create(add));
        Assert.Throws<IdentityValidationException>(() => MembershipLog.FromRecords([]));
    }

    [Fact]
    public void Signed_records_from_unauthorized_issuers_are_retained_but_ignored()
    {
        using var membership = new TestMembership();
        IdentityKeyPair bob = membership.NewMember(MembershipPermissions.UseSharedResources, "Bob");
        IdentityKeyPair mallory = membership.Own(IdentityKeyPair.Create());
        ulong before = membership.State.MaxLamport;
        MembershipRecord unauthorized = MembershipRecord.CreateAdd(bob, membership.Id, membership.Log.NextLamport,
            mallory.Id, mallory.PublicKey, MembershipPermissions.ManageMembers, "Mallory");
        membership.Append(unauthorized);

        Assert.Contains(unauthorized, membership.Log.Records);
        Assert.Null(membership.State.FindMember(mallory.Id));
        Assert.True(membership.State.MaxLamport > before);
        Assert.Equal(unauthorized.Lamport, membership.Log.MaxLamport);
        MembershipRecord secondUnauthorized = MembershipRecord.CreateAdd(bob, membership.Id,
            membership.Log.NextLamport, mallory.Id, mallory.PublicKey, MembershipPermissions.None, "Still ignored");
        membership.Append(secondUnauthorized);
        Assert.Contains(secondUnauthorized, membership.Log.Records);
        Assert.Null(membership.State.FindMember(mallory.Id));
        Assert.Equal(MembershipPermissions.None, membership.State.FindMember(bob.Id)!.Permissions & MembershipPermissions.ManageMembers);
    }

    [Fact]
    public void Last_active_manager_cannot_be_demoted_or_revoked()
    {
        using var membership = new TestMembership();
        MembershipRecord selfDemote = MembershipRecord.CreateUpdate(membership.Founder, membership.Id,
            membership.Log.NextLamport, membership.Founder.Id, MembershipPermissions.UseSharedResources, "Founder");
        membership.Append(selfDemote);
        Assert.True(membership.State.FindMember(membership.Founder.Id)!.HasPermission(MembershipPermissions.ManageMembers));

        MembershipRecord selfRevoke = MembershipRecord.CreateRevoke(membership.Founder, membership.Id,
            membership.Log.NextLamport, membership.Founder.Id);
        membership.Append(selfRevoke);
        Assert.True(membership.State.IsActive(membership.Founder.Id));

        IdentityKeyPair alice = membership.NewMember(
            MembershipPermissions.ManageMembers | MembershipPermissions.UseSharedResources, "Alice");
        MembershipRecord demoteFounder = MembershipRecord.CreateUpdate(membership.Founder, membership.Id,
            membership.Log.NextLamport, membership.Founder.Id, MembershipPermissions.UseSharedResources, "Founder");
        membership.Append(demoteFounder);
        Assert.False(membership.State.HasPermission(membership.Founder.Id, MembershipPermissions.ManageMembers));

        MembershipRecord revokeAlice = MembershipRecord.CreateRevoke(membership.Founder, membership.Id,
            membership.Log.NextLamport, alice.Id);
        membership.Append(revokeAlice);
        Assert.True(membership.State.IsActive(alice.Id));

        MembershipRecord demoteAlice = MembershipRecord.CreateUpdate(alice, membership.Id, membership.Log.NextLamport,
            alice.Id, MembershipPermissions.UseSharedResources, "Alice");
        membership.Append(demoteAlice);
        Assert.True(membership.State.HasPermission(alice.Id, MembershipPermissions.ManageMembers));

        MembershipRecord revokeFounder = MembershipRecord.CreateRevoke(alice, membership.Id, membership.Log.NextLamport,
            membership.Founder.Id);
        membership.Append(revokeFounder);
        Assert.True(membership.State.FindMember(membership.Founder.Id)!.IsRevoked);
        Assert.True(membership.State.HasPermission(alice.Id, MembershipPermissions.ManageMembers));
        Assert.Single(membership.State.Members, member => member.IsActive && member.HasPermission(MembershipPermissions.ManageMembers));
    }

    [Fact]
    public void Revoked_members_cannot_be_readded_updated_or_revoked_again()
    {
        using var membership = new TestMembership();
        IdentityKeyPair bob = membership.NewMember(MembershipPermissions.UseSharedResources, "Bob");
        MembershipRecord revoke = MembershipRecord.CreateRevoke(membership.Founder, membership.Id, membership.Log.NextLamport, bob.Id);
        membership.Append(revoke);
        int countAfterRevoke = membership.State.Members.Count;

        MembershipRecord readd = MembershipRecord.CreateAdd(membership.Founder, membership.Id, membership.Log.NextLamport,
            bob.Id, bob.PublicKey, MembershipPermissions.ManageShares, "Readded");
        membership.Append(readd);
        MembershipRecord update = MembershipRecord.CreateUpdate(membership.Founder, membership.Id, membership.Log.NextLamport,
            bob.Id, MembershipPermissions.ManageShares, "Updated");
        membership.Append(update);
        MembershipRecord secondRevoke = MembershipRecord.CreateRevoke(membership.Founder, membership.Id,
            membership.Log.NextLamport, bob.Id);
        membership.Append(secondRevoke);

        MembershipMember member = membership.State.FindMember(bob.Id)!;
        Assert.Equal(countAfterRevoke, membership.State.Members.Count);
        Assert.True(member.IsRevoked);
        Assert.Equal("Bob", member.DisplayName);
        Assert.Equal(MembershipPermissions.None, member.Permissions);
    }

    [Fact]
    public void Logs_merge_only_with_identical_membership_and_genesis()
    {
        using var membership = new TestMembership();
        using var other = new TestMembership("Other");
        Assert.Throws<IdentityValidationException>(() => membership.Log.Merge(other.Log));
        Assert.Throws<IdentityValidationException>(() => membership.Log.Add(other.Log.Records[0]));

        MembershipRecord conflictingGenesis = MembershipRecord.CreateGenesis(membership.Founder, membership.Id, "Different founder");
        MembershipLog otherGenesisLog = MembershipLog.Create(conflictingGenesis);
        Assert.NotEqual(membership.Log.GenesisRecordId, otherGenesisLog.GenesisRecordId);
        Assert.Throws<IdentityValidationException>(() => membership.Log.Merge(otherGenesisLog));
        Assert.Throws<IdentityValidationException>(() => MembershipLog.FromRecords([membership.Log.Records[0], conflictingGenesis]));
    }

    [Fact]
    public void Concurrent_same_lamport_updates_resolve_deterministically()
    {
        using var membership = new TestMembership();
        IdentityKeyPair alice = membership.NewMember(MembershipPermissions.UseSharedResources, "Alice");
        MembershipLog baseLog = membership.Log;
        ulong lamport = baseLog.NextLamport;
        MembershipRecord first = MembershipRecord.CreateUpdate(membership.Founder, membership.Id, lamport, alice.Id,
            MembershipPermissions.UseSharedResources, "Alice first");
        MembershipRecord second = MembershipRecord.CreateUpdate(membership.Founder, membership.Id, lamport, alice.Id,
            MembershipPermissions.UseSharedResources | MembershipPermissions.ManageInvitations, "Alice second");
        Assert.NotEqual(first.Id, second.Id);
        MembershipRecord[] ordered = [first, second];
        Array.Sort(ordered, static (left, right) => string.CompareOrdinal(left.Id.Value, right.Id.Value));
        MembershipRecord winner = ordered[1];

        MembershipLog branchOne = baseLog.Add(first);
        MembershipLog branchTwo = baseLog.Add(second);
        MembershipLog mergedForward = branchOne.Merge(branchTwo);
        MembershipLog mergedReverse = branchTwo.Merge(branchOne);

        Assert.Equal(MembershipSnapshotText.Describe(mergedForward.State), MembershipSnapshotText.Describe(mergedReverse.State));
        Assert.Equal(mergedForward.Records.Select(record => record.Id.Value), mergedReverse.Records.Select(record => record.Id.Value));
        MembershipMember resolved = mergedForward.State.FindMember(alice.Id)!;
        Assert.Equal(winner.DisplayName, resolved.DisplayName);
        Assert.Equal(winner.Permissions, resolved.Permissions);
        Assert.Same(mergedForward, mergedForward.Merge(branchOne));
        Assert.Equal(2, mergedForward.Records.Count(record => record.SubjectId == alice.Id && record.Operation == MembershipOperation.Update));
        Assert.Equal(lamport + 1, mergedForward.NextLamport);
    }

    [Fact]
    public void Merge_is_commutative_associative_and_idempotent_for_states()
    {
        using var membership = new TestMembership();
        IdentityKeyPair alice = membership.NewMember(MembershipPermissions.UseSharedResources, "Alice");
        MembershipLog baseLog = membership.Log;
        IdentityKeyPair charlie = membership.Own(IdentityKeyPair.Create());
        IdentityKeyPair dana = membership.Own(IdentityKeyPair.Create());
        MembershipLog first = baseLog.Add(MembershipRecord.CreateUpdate(membership.Founder, membership.Id, baseLog.NextLamport,
            alice.Id, MembershipPermissions.UseSharedResources | MembershipPermissions.ManageShares, "Alice A"));
        MembershipLog second = baseLog.Add(MembershipRecord.CreateAdd(membership.Founder, membership.Id, baseLog.NextLamport,
            charlie.Id, charlie.PublicKey, MembershipPermissions.UseSharedResources, "Charlie"));
        MembershipLog third = baseLog.Add(MembershipRecord.CreateAdd(membership.Founder, membership.Id, baseLog.NextLamport,
            dana.Id, dana.PublicKey, MembershipPermissions.ManageInvitations, "Dana"));

        MembershipLog left = first.Merge(second).Merge(third);
        MembershipLog right = first.Merge(second.Merge(third));
        MembershipLog reversed = third.Merge(second).Merge(first);
        string expected = MembershipSnapshotText.Describe(left.State);
        Assert.Equal(expected, MembershipSnapshotText.Describe(right.State));
        Assert.Equal(expected, MembershipSnapshotText.Describe(reversed.State));
        Assert.Equal(expected, MembershipSnapshotText.Describe(left.Merge(left).State));
        Assert.Equal(MembershipSnapshotText.Describe(first.State), MembershipSnapshotText.Describe(first.Merge(first).State));
        Assert.Same(first, first.Merge(first));
        Assert.Same(left, left.Merge(second).Merge(first));
        Assert.Equal(5, left.Records.Count);
    }

    [Fact]
    public void Randomized_records_and_shards_converge_to_the_same_state()
    {
        using var membership = new TestMembership();
        IdentityKeyPair alice = membership.NewMember(MembershipPermissions.UseSharedResources, "Alice");
        IdentityKeyPair bob = membership.NewMember(MembershipPermissions.ManageInvitations, "Bob");
        IdentityKeyPair[] candidates = [alice, bob, membership.Own(IdentityKeyPair.Create()), membership.Own(IdentityKeyPair.Create()), membership.Own(IdentityKeyPair.Create())];
        IdentityId[] subjects = [membership.Founder.Id, alice.Id, bob.Id, candidates[2].Id, candidates[3].Id];
        var random = new Random(20261228);
        var all = membership.Log;
        int lamportBound = 7;
        for (int index = 0; index < 28; index++)
        {
            ulong lamport = (ulong)random.Next(1, lamportBound + 1);
            int operation = random.Next(4);
            MembershipRecord record;
            if (operation == 0)
            {
                IdentityKeyPair candidate = candidates[random.Next(candidates.Length)];
                record = MembershipRecord.CreateAdd(membership.Founder, membership.Id, lamport, candidate.Id, candidate.PublicKey,
                    (MembershipPermissions)random.Next(0, 16), $"Added {index}");
            }
            else if (operation is 1 or 2)
            {
                IdentityId subject = subjects[random.Next(subjects.Length)];
                record = MembershipRecord.CreateUpdate(membership.Founder, membership.Id, lamport, subject,
                    (MembershipPermissions)random.Next(0, 16), $"Named {index}");
            }
            else
            {
                IdentityId subject = subjects[random.Next(subjects.Length)];
                record = MembershipRecord.CreateRevoke(membership.Founder, membership.Id, lamport, subject);
            }

            all = all.Add(record);
        }

        string canonical = MembershipSnapshotText.Describe(all.State);
        Assert.True(all.State.Members.Count > 1);
        MembershipRecord[] records = all.Records.ToArray();
        for (int round = 0; round < 16; round++)
        {
            MembershipRecord[] shuffled = records.Concat([records[random.Next(1, records.Length)]]).OrderBy(_ => random.Next()).ToArray();
            MembershipLog rebuilt = MembershipLog.FromRecords(shuffled);
            Assert.Equal(canonical, MembershipSnapshotText.Describe(rebuilt.State));
            Assert.Equal(records.Select(record => record.Id.Value), rebuilt.Records.Select(record => record.Id.Value));
        }

        for (int round = 0; round < 8; round++)
        {
            MembershipRecord genesis = records[0];
            MembershipRecord[] remaining = records[1..];
            var perShard = new List<MembershipRecord>[3];
            for (int shardIndex = 0; shardIndex < perShard.Length; shardIndex++)
            {
                perShard[shardIndex] = [genesis];
            }

            foreach (MembershipRecord record in remaining)
            {
                perShard[random.Next(perShard.Length)].Add(record);
            }

            MembershipLog[] shards = perShard.Select(shardRecords => MembershipLog.FromRecords(shardRecords)).ToArray();

            MembershipLog merged = shards[0].Merge(shards[1]).Merge(shards[2]);
            MembershipLog mergedOpposite = shards[2].Merge(shards[1]).Merge(shards[0]);
            Assert.Equal(records.Length, merged.Records.Count);
            Assert.Equal(canonical, MembershipSnapshotText.Describe(merged.State));
            Assert.Equal(canonical, MembershipSnapshotText.Describe(mergedOpposite.State));
        }
    }
}
