using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>Rejects certificate/key files that other local users can read or modify.</summary>
internal static class FilePermissionInspector
{
    public static bool HasSafePermissions(string path, out string? error)
    {
        error = null;
        try
        {
            if (OperatingSystem.IsWindows()) return HasSafeWindowsAcl(path, out error);
            var mode = File.GetUnixFileMode(path);
            var unsafeBits = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
            if ((mode & unsafeBits) != 0)
            {
                error = "The private-key file '" + Path.GetFileName(path) + "' is accessible to group or other users; restrict it to its owner (for example chmod 600).";
                return false;
            }
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or PlatformNotSupportedException or NotSupportedException)
        {
            error = "The permissions of '" + Path.GetFileName(path) + "' could not be checked (" + exception.GetType().Name + ").";
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool HasSafeWindowsAcl(string path, out string? error)
    {
        error = null;
        try
        {
            var fileInfo = new FileInfo(path);
            var security = fileInfo.GetAccessControl(AccessControlSections.Access);
            var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
            var currentUser = WindowsIdentity.GetCurrent().User;
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var ownerRights = new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null);
            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                if (rule.IdentityReference is not SecurityIdentifier sid) continue;
                if (currentUser is not null && sid.Equals(currentUser)) continue;
                if (sid.Equals(system) || sid.Equals(administrators) || sid.Equals(ownerRights)) continue;
                error = "The private-key file '" + Path.GetFileName(path) + "' grants access to another Windows account or group. Restrict its ACL to the current user, SYSTEM, and Administrators.";
                return false;
            }
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or PlatformNotSupportedException or NotSupportedException or PrivilegeNotHeldException)
        {
            error = "The permissions of '" + Path.GetFileName(path) + "' could not be checked (" + exception.GetType().Name + ").";
            return false;
        }
    }
}
