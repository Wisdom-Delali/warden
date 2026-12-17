namespace Warden.Core.Storage;

/// <summary>
/// File I/O for an ELEVATED process writing into a user-writable directory.
/// Threat: unprivileged malware running as the same user plants a junction/symlink at our
/// data path so that our admin-level write lands somewhere it couldn't write itself
/// (e.g. C:\Windows\System32). We refuse to follow reparse points anywhere on the path we own.
/// </summary>
public static class SafeFile
{
    public static string EnsureDirectory(string path)
    {
        var full = Path.GetFullPath(path);
        Directory.CreateDirectory(full);
        AssertNoReparsePoints(full);
        return full;
    }

    public static void WriteAllTextAtomic(string path, string contents)
    {
        var dir = EnsureDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var target = Path.Combine(dir, Path.GetFileName(path));
        AssertNotReparsePoint(target);
        var tmp = Path.Combine(dir, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var w = new StreamWriter(fs))
        {
            w.Write(contents);
        }
        File.Move(tmp, target, overwrite: true);
    }

    public static void AppendLine(string path, string line)
    {
        var dir = EnsureDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var target = Path.Combine(dir, Path.GetFileName(path));
        AssertNotReparsePoint(target);
        using var fs = new FileStream(target, FileMode.Append, FileAccess.Write, FileShare.Read);
        using var w = new StreamWriter(fs);
        w.WriteLine(line);
    }

    private static void AssertNoReparsePoints(string directory)
    {
        // Check the managed subtree (our folder and its parents up to the profile).
        var d = new DirectoryInfo(directory);
        for (int depth = 0; d is not null && depth < 3; depth++, d = d.Parent)
        {
            if (d.Exists && d.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new IOException($"Refusing to use '{d.FullName}': it is a junction or symbolic link.");
        }
    }

    private static void AssertNotReparsePoint(string file)
    {
        if (File.Exists(file) && File.GetAttributes(file).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException($"Refusing to write '{file}': it is a symbolic link.");
    }
}
