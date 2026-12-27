using System.Text;

namespace TsubasaSharp.SelfUpdate;

/// <summary>Durable state and journal I/O plus the cross-process lock file for one layout.</summary>
internal sealed class SelfUpdateStore
{
    private const int MaxDocumentBytes = 1024 * 1024;
    private readonly SelfUpdateLayout _layout;

    public SelfUpdateStore(SelfUpdateLayout layout)
    {
        _layout = layout;
    }

    public SelfUpdateState? ReadState() => ReadStateFile(_layout.StatePath);

    public SelfUpdateJournal? ReadJournal() => ReadJournalFile(_layout.JournalPath);

    private static SelfUpdateState? ReadStateFile(string path)
    {
        if (!SelfUpdateFiles.IsRegularFile(path))
        {
            if (SelfUpdateFiles.DirectoryEntryExists(path)) throw new FormatException("The self-update state path is not a regular file.");
            return null;
        }
        byte[] bytes = ReadBounded(path);
        return SelfUpdateJson.ParseState(bytes);
    }

    private static SelfUpdateJournal? ReadJournalFile(string path)
    {
        if (!SelfUpdateFiles.IsRegularFile(path))
        {
            if (SelfUpdateFiles.DirectoryEntryExists(path)) throw new FormatException("The self-update journal path is not a regular file.");
            return null;
        }
        byte[] bytes = ReadBounded(path);
        return SelfUpdateJson.ParseJournal(bytes);
    }

    private static byte[] ReadBounded(string path)
    {
        var info = new FileInfo(path);
        if (info.Length > MaxDocumentBytes) throw new FormatException("The self-update document exceeds the allowed size.");
        return File.ReadAllBytes(path);
    }

    public void WriteState(SelfUpdateState state)
    {
        SelfUpdateFiles.WriteBytesAtomic(_layout.StatePath, SelfUpdateJson.SerializeState(state), SelfUpdateFiles.PrivateFileMode);
    }

    public void WriteJournal(SelfUpdateJournal journal)
    {
        SelfUpdateFiles.WriteBytesAtomic(_layout.JournalPath, SelfUpdateJson.SerializeJournal(journal), SelfUpdateFiles.PrivateFileMode);
    }

    public void DeleteJournal()
    {
        File.Delete(_layout.JournalPath);
    }

    public SelfUpdateState? TryReadStateForDiagnostics()
    {
        try
        {
            return ReadState();
        }
        catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public SelfUpdateJournal? TryReadJournalForDiagnostics()
    {
        try
        {
            return ReadJournal();
        }
        catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Non-blocking exclusive lock; null means another operation currently holds the layout lock.</summary>
    public FileStream? TryAcquireLock()
    {
        Directory.CreateDirectory(_layout.StateDirectory);
        try
        {
            return new FileStream(_layout.LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None);
        }
        catch (IOException)
        {
            return null;
        }
    }
}
