namespace Warden.Core.Storage.Scan;

/// <summary>What Warden can do with a file once the user has decided. Implemented per platform.</summary>
public interface IFileActions
{
    /// <summary>Opens the containing folder with the file selected.</summary>
    void OpenLocation(string path);

    /// <summary>Opens the file with its default program.</summary>
    void OpenFile(string path);

    /// <summary>
    /// Moves paths to the Recycle Bin. Returns what actually happened per path so the caller
    /// can report partial failure instead of pretending the whole batch worked.
    /// </summary>
    IReadOnlyList<FileActionResult> Recycle(IReadOnlyList<string> paths);

    /// <summary>Deletes paths outright. Unrecoverable.</summary>
    IReadOnlyList<FileActionResult> DeletePermanently(IReadOnlyList<string> paths);
}

public sealed record FileActionResult(string Path, bool Succeeded, string? Error = null);
