using System.Security.AccessControl;
using System.Security.Principal;

namespace TsubasaSharp.V1.ServerHost.Tests;

internal static class TestFilePermissions
{
    /// <summary>Grants a broad principal read access so permission enforcement can be exercised.</summary>
    public static void MakeWorldReadable(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var info = new FileInfo(path);
            var security = info.GetAccessControl(AccessControlSections.Access);
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.Read,
                AccessControlType.Allow));
            info.SetAccessControl(security);
            return;
        }
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
    }
}
