namespace TsubasaSharp.V1.Identity;

/// <summary>
/// Permission bits carried by signed membership records. These permissions govern this library's control
/// operations only; they do not grant any transport, proxy or operating-system permission.
/// </summary>
[Flags]
public enum MembershipPermissions : uint
{
    /// <summary>No permission.</summary>
    None = 0,

    /// <summary>May be granted a share and may invoke <see cref="ShareGrantLedger.Authorize"/> for that grant.</summary>
    UseSharedResources = 1 << 0,

    /// <summary>May issue, list and revoke invitations for this membership.</summary>
    ManageInvitations = 1 << 1,

    /// <summary>May issue and revoke share grants for this membership.</summary>
    ManageShares = 1 << 2,

    /// <summary>May add, update and revoke other members.</summary>
    ManageMembers = 1 << 3,

    /// <summary>All currently defined membership permissions.</summary>
    All = UseSharedResources | ManageInvitations | ManageShares | ManageMembers,
}

internal static class MembershipPermissionRules
{
    public static bool IsDefined(MembershipPermissions permissions)
        => (permissions & ~MembershipPermissions.All) == 0;

    public static bool Includes(MembershipPermissions set, MembershipPermissions required)
        => (set & required) == required;

    public static MembershipPermissions RequireDefined(MembershipPermissions permissions)
    {
        if (!IsDefined(permissions))
        {
            throw new IdentityValidationException("The permission set contains undefined bits.");
        }

        return permissions;
    }
}
