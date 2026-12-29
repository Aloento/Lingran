namespace TsubasaSharp.HttpLane.Tests;

public sealed class HttpLaneGroupAdmissionTests
{
    [Fact]
    public void ToString_RevealsOnlyLaneCoordinatesAndNeverTheCapabilityOrGroupIdentifier()
    {
        string groupId = HttpLaneGroupAdmission.NewGroupId();
        string capability = HttpLaneGroupAdmission.NewCapability();
        var admission = HttpLaneGroupAdmission.Create(groupId, capability, laneIndex: 1, laneCount: 4);

        string text = admission.ToString();

        Assert.Contains("LaneIndex = 1", text, StringComparison.Ordinal);
        Assert.Contains("LaneCount = 4", text, StringComparison.Ordinal);
        Assert.DoesNotContain(groupId, text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(capability, text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(groupId, $"{admission}", StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(capability, $"{admission}", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Generated_presentations_are_lowercase_hex_with_independent_group_and_capability_material()
    {
        string firstId = HttpLaneGroupAdmission.NewGroupId();
        string secondId = HttpLaneGroupAdmission.NewGroupId();
        string firstCapability = HttpLaneGroupAdmission.NewCapability();
        string secondCapability = HttpLaneGroupAdmission.NewCapability();
        Assert.Equal(32, firstId.Length);
        Assert.Equal(32, secondId.Length);
        Assert.Equal(64, firstCapability.Length);
        Assert.Equal(64, secondCapability.Length);
        Assert.NotEqual(firstId, secondId);
        Assert.NotEqual(firstCapability, secondCapability);
        Assert.All(firstId, character => Assert.Contains(character, "0123456789abcdef"));
        Assert.All(firstCapability, character => Assert.Contains(character, "0123456789abcdef"));

        var upper = HttpLaneGroupAdmission.Create(firstId.ToUpperInvariant(), firstCapability.ToUpperInvariant(), 0, 2);
        Assert.Equal(firstId, upper.GroupId);
        Assert.Equal(firstCapability, upper.Capability);
        Assert.True(upper.MatchesCapability(HttpLaneGroupAdmission.Create(firstId, firstCapability, 1, 2)));
        Assert.False(upper.MatchesCapability(HttpLaneGroupAdmission.Create(firstId, secondCapability, 1, 2)));
    }
}
