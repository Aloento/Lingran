using System.IO;

namespace TsubasaSharp.V1.SystemTuning;

/// <summary>Direct .NET file API backend. It never starts a process and never interpolates a shell command.</summary>
internal sealed class PhysicalTcpAutotuneFileSystem : ITcpAutotuneFileSystem
{
    internal static PhysicalTcpAutotuneFileSystem Instance { get; } = new();

    public TcpAutotuneFileRead Read(string path, int maximumBytes)
    {
        if (maximumBytes < 1 || maximumBytes > 4 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(maximumBytes));
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.SequentialScan);
            using var buffer = new MemoryStream(Math.Min(maximumBytes, 16384));
            byte[] chunk = new byte[Math.Min(4096, maximumBytes)];
            while (true)
            {
                int read = stream.Read(chunk, 0, chunk.Length);
                if (read == 0)
                    break;
                if (buffer.Length + read > maximumBytes)
                    return new TcpAutotuneFileRead(TcpAutotuneIoStatus.TooLarge, null);
                buffer.Write(chunk, 0, read);
            }
            return new TcpAutotuneFileRead(TcpAutotuneIoStatus.Success, buffer.ToArray());
        }
        catch (FileNotFoundException)
        {
            return new TcpAutotuneFileRead(TcpAutotuneIoStatus.Missing, null);
        }
        catch (DirectoryNotFoundException)
        {
            return new TcpAutotuneFileRead(TcpAutotuneIoStatus.Missing, null);
        }
        catch (UnauthorizedAccessException)
        {
            return new TcpAutotuneFileRead(TcpAutotuneIoStatus.AccessDenied, null);
        }
        catch (IOException exception)
        {
            return new TcpAutotuneFileRead(Classify(exception), null);
        }
    }

    public TcpAutotuneIoStatus WriteAtomic(string path, ReadOnlySpan<byte> content)
    {
        string temporary = path + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite: true);
            return TcpAutotuneIoStatus.Success;
        }
        catch (UnauthorizedAccessException)
        {
            TryDelete(temporary);
            return TcpAutotuneIoStatus.AccessDenied;
        }
        catch (IOException exception)
        {
            TryDelete(temporary);
            return Classify(exception);
        }
    }

    public TcpAutotuneIoStatus WriteInPlace(string path, ReadOnlySpan<byte> content)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite, 4096, FileOptions.None);
            stream.Write(content);
            stream.Flush();
            return TcpAutotuneIoStatus.Success;
        }
        catch (UnauthorizedAccessException)
        {
            return TcpAutotuneIoStatus.AccessDenied;
        }
        catch (IOException exception)
        {
            return Classify(exception);
        }
    }

    public TcpAutotuneIoStatus Delete(string path)
    {
        try
        {
            File.Delete(path);
            return TcpAutotuneIoStatus.Success;
        }
        catch (UnauthorizedAccessException)
        {
            return TcpAutotuneIoStatus.AccessDenied;
        }
        catch (IOException exception)
        {
            return Classify(exception);
        }
    }

    public TcpAutotuneIoStatus CreateDirectory(string path)
    {
        try
        {
            Directory.CreateDirectory(path);
            return TcpAutotuneIoStatus.Success;
        }
        catch (UnauthorizedAccessException)
        {
            return TcpAutotuneIoStatus.AccessDenied;
        }
        catch (IOException exception)
        {
            return Classify(exception);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static TcpAutotuneIoStatus Classify(IOException exception) =>
        exception.HResult == 30 ? TcpAutotuneIoStatus.ReadOnly : TcpAutotuneIoStatus.IoFailure;
}