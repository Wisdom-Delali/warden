using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Warden.Core.Storage.Scan;

namespace Warden.Windows.FileSystem;

/// <summary>
/// File actions through the Windows shell.
///
/// Deleting goes through SHFileOperation rather than File.Delete because only the shell can
/// put something in the Recycle Bin: the bin is a per-volume folder plus an index, and a
/// managed move would corrupt it. The same call handles directories, long paths and the
/// "too big for the bin" case.
///
/// Every flag here is chosen to keep an elevated process from showing the user a dialog it
/// cannot explain: no confirmation prompts (Warden asks first, in its own words), no progress
/// UI, and no "are you sure" for read-only files.
/// </summary>
public sealed class WindowsFileActions : IFileActions
{
    public void OpenLocation(string path)
    {
        var full = Path.GetFullPath(path);
        // /select, needs the path quoted; Explorer is started without a shell so a path
        // containing quotes cannot inject further arguments.
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{full}\"") { UseShellExecute = false })?.Dispose();
    }

    public void OpenFile(string path)
        => Process.Start(new ProcessStartInfo(Path.GetFullPath(path)) { UseShellExecute = true })?.Dispose();

    public IReadOnlyList<FileActionResult> Recycle(IReadOnlyList<string> paths)
        => Run(paths, FileOperationFlags.AllowUndo);

    public IReadOnlyList<FileActionResult> DeletePermanently(IReadOnlyList<string> paths)
        => Run(paths, FileOperationFlags.None);

    private static IReadOnlyList<FileActionResult> Run(IReadOnlyList<string> paths, FileOperationFlags extra)
    {
        var results = new List<FileActionResult>(paths.Count);

        // One call per path: a batch that fails reports a single error for the whole set,
        // and the user needs to know which file survived.
        foreach (var path in paths)
        {
            string full;
            try { full = Path.GetFullPath(path); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                results.Add(new FileActionResult(path, false, "Not a usable path."));
                continue;
            }

            if (!File.Exists(full) && !Directory.Exists(full))
            {
                results.Add(new FileActionResult(path, true, null)); // already gone: the user's goal is met
                continue;
            }

            var op = new SHFILEOPSTRUCT
            {
                wFunc = FO_DELETE,
                // SHFileOperation takes a double-null-terminated list of null-terminated paths.
                pFrom = full + '\0' + '\0',
                fFlags = (ushort)(FileOperationFlags.NoConfirmation | FileOperationFlags.Silent
                                  | FileOperationFlags.NoErrorUI | FileOperationFlags.NoConfirmMkDir | extra),
            };

            int code;
            try { code = SHFileOperation(ref op); }
            catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
            {
                results.Add(new FileActionResult(path, false, ex.Message));
                continue;
            }

            if (code == 0 && !op.fAnyOperationsAborted)
                results.Add(new FileActionResult(path, true, null));
            else
                results.Add(new FileActionResult(path, false, Describe(code, op.fAnyOperationsAborted)));
        }

        return results;
    }

    /// <summary>
    /// SHFileOperation returns its own pre-Win32 error codes, documented as "not meaningful"
    /// but in practice the only clue available. The common ones are translated; the rest fall
    /// back to the Win32 text, which is right often enough to help.
    /// </summary>
    private static string Describe(int code, bool aborted) => code switch
    {
        0 when aborted => "Windows cancelled the delete, usually because the file is in the Recycle Bin's way or is too large for it.",
        0x71 => "The file and destination are the same.",
        0x74 => "The file is too large for the Recycle Bin. Use Delete permanently instead.",
        0x75 => "The delete was cancelled.",
        0x78 => "Access denied by the file's permissions.",
        0x79 => "The path is too long for the shell to handle.",
        0x7C => "The path is not valid.",
        0x80 => "A file with that name already exists in the Recycle Bin.",
        0x402 => "Windows could not find the file.",
        0x10000 => "The operation failed inside the shell.",
        _ => new Win32Exception(code).Message,
    };

    private const uint FO_DELETE = 0x0003;

    [Flags]
    private enum FileOperationFlags : ushort
    {
        None = 0,
        Silent = 0x0004,
        NoConfirmation = 0x0010,
        AllowUndo = 0x0040,
        NoErrorUI = 0x0400,
        NoConfirmMkDir = 0x0200,
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEOPSTRUCT
    {
        public IntPtr hwnd;
        public uint wFunc;
        [MarshalAs(UnmanagedType.LPWStr)] public string pFrom;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)] public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        [MarshalAs(UnmanagedType.LPWStr)] public string? lpszProgressTitle;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
    private static extern int SHFileOperation(ref SHFILEOPSTRUCT lpFileOp);
}
