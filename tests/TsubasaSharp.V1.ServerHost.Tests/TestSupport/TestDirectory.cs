namespace TsubasaSharp.V1.ServerHost.Tests;

/// <summary>Self-cleaning temporary directory used for synthesized static-site fixtures.</summary>
internal sealed class TestDirectory : IDisposable
{
    public string Root { get; }

    public TestDirectory()
    {
        Root = Path.Combine(Path.GetTempPath(), "tsubasa-cover-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
    }

    public string PathOf(string relativePath)
    {
        var segments = relativePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return Path.Combine([Root, .. segments]);
    }

    public string DirectoryOf(string relativePath)
    {
        var path = PathOf(relativePath);
        Directory.CreateDirectory(path);
        return path;
    }

    public string WriteText(string relativePath, string content)
    {
        var path = PathOf(relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        RestrictToOwner(path);
        return path;
    }

    public string WriteBytes(string relativePath, byte[] content)
    {
        var path = PathOf(relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);
        RestrictToOwner(path);
        return path;
    }

    // Test fixtures can contain synthetic private keys and PFX bundles. On Unix the default
    // file mode is typically 0644, which the certificate loader rightly rejects. Reproduce the
    // owner-only permissions a real operator must apply, on every platform's test run.
    private static void RestrictToOwner(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    public void Dispose()
    {
        try
        {
            if (!Directory.Exists(Root)) return;
            foreach (var file in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories))
            {
                try { File.SetAttributes(file, FileAttributes.Normal); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            Directory.Delete(Root, recursive: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
