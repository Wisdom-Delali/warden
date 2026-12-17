using System.Diagnostics;
using System.IO.Compression;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Warden.Windows.Update;

/// <summary>
/// Applies a verified update. Flow:
///   1. the running app downloads and verifies the package into an admin-only folder
///   2. it extracts the package to a staging folder there and starts the NEW Warden.exe with
///      --apply-update, then exits
///   3. the new exe waits for the old process to exit, backs up the install folder, copies itself
///      over it (restoring the backup on failure) and relaunches the installed copy.
/// No scripts and no shell: one less thing to inject into, and errors stay inside .NET.
/// </summary>
public static class UpdateInstaller
{
    public const string ApplyFlag = "--apply-update";
    public const string UpdatedFlag = "--updated";

    /// <summary>
    /// %ProgramData%\Warden\updates with an ACL allowing only SYSTEM and Administrators.
    /// Why it matters: we verify the package, then execute it as admin. If a normal user could
    /// write here, they could swap files between verification and execution (TOCTOU) and get
    /// admin code execution. ProgramData lets any user create folders, so we also take over
    /// (re-ACL and re-own) a pre-created parent instead of trusting it.
    /// </summary>
    public static string GetSecureUpdateRoot()
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Warden");
        var updates = Path.Combine(root, "updates");
        Secure(root);
        Secure(updates);
        return updates;
    }

    private static void Secure(string dir)
    {
        var info = new DirectoryInfo(dir);
        if (info.Exists && info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException($"'{dir}' is a junction or symlink. Refusing to use it for updates.");

        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { admins, system })
        {
            acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }
        acl.SetOwner(admins);

        if (!info.Exists) info.Create(acl);
        else info.SetAccessControl(acl);
    }

    /// <summary>Extracts a verified package to a fresh staging folder and returns it.</summary>
    public static string Stage(string verifiedZip, string updateRoot, string version)
    {
        var staging = Path.Combine(updateRoot, $"staging-{version}");
        if (Directory.Exists(staging)) Directory.Delete(staging, recursive: true);
        // ExtractToDirectory rejects entries that would escape the target folder (zip-slip).
        ZipFile.ExtractToDirectory(verifiedZip, staging);
        if (!File.Exists(Path.Combine(staging, "Warden.exe")))
            throw new InvalidDataException("Package does not contain Warden.exe.");
        return staging;
    }

    /// <summary>Starts the staged exe in apply mode. The caller must exit right after.</summary>
    public static void LaunchApply(string staging, string installDir)
    {
        var psi = new ProcessStartInfo(Path.Combine(staging, "Warden.exe")) { UseShellExecute = false, WorkingDirectory = staging };
        psi.ArgumentList.Add(ApplyFlag);
        psi.ArgumentList.Add(installDir);
        psi.ArgumentList.Add(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Process.Start(psi);
    }

    /// <summary>Runs inside the NEW exe (from staging). Returns a process exit code.</summary>
    public static int Apply(string installDir, int oldPid, Action<string> log)
    {
        var source = AppContext.BaseDirectory;
        installDir = Path.GetFullPath(installDir);

        // Only ever overwrite a folder that already holds Warden.
        if (!File.Exists(Path.Combine(installDir, "Warden.exe")) || !File.Exists(Path.Combine(installDir, "Warden.dll")))
        {
            log($"Target '{installDir}' is not a Warden installation.");
            return 2;
        }
        if (string.Equals(Path.GetFullPath(source).TrimEnd('\\'), installDir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            log("Refusing to apply an update onto itself.");
            return 2;
        }

        WaitForExit(oldPid, TimeSpan.FromSeconds(60));

        var backup = Path.Combine(Path.GetDirectoryName(source.TrimEnd('\\'))!, $"backup-{DateTime.UtcNow:yyyyMMddHHmmss}");
        try
        {
            CopyTree(installDir, backup);
            CopyTree(source, installDir);
            log($"Updated {installDir}");
        }
        catch (Exception ex)
        {
            log($"Update failed, restoring previous version: {ex}");
            try { CopyTree(backup, installDir); }
            catch (Exception restoreEx) { log($"RESTORE FAILED: {restoreEx}"); }
            Relaunch(installDir, updated: false);
            return 1;
        }

        Relaunch(installDir, updated: true);
        return 0;
    }

    /// <summary>Called on normal startup: removes staging folders and old backups.</summary>
    public static void Cleanup(string updateRoot)
    {
        foreach (var dir in Directory.EnumerateDirectories(updateRoot))
        {
            var name = Path.GetFileName(dir);
            if (!name.StartsWith("staging-", StringComparison.Ordinal) && !name.StartsWith("backup-", StringComparison.Ordinal)) continue;
            try { Directory.Delete(dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        foreach (var zip in Directory.EnumerateFiles(updateRoot, "Warden-*.zip"))
        {
            try { File.Delete(zip); } catch (IOException) { }
        }
    }

    /// <summary>True when ordinary users could replace the files of this admin-run program.</summary>
    public static bool IsInstallLocationUserWritable(string installDir)
    {
        var pf = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        };
        return !pf.Any(p => !string.IsNullOrEmpty(p) && installDir.StartsWith(p + "\\", StringComparison.OrdinalIgnoreCase));
    }

    private static void WaitForExit(int pid, TimeSpan timeout)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            if (!p.WaitForExit(timeout)) throw new TimeoutException("Previous Warden instance did not exit.");
        }
        catch (ArgumentException)
        {
            // already exited
        }
    }

    private static void CopyTree(string from, string to)
    {
        Directory.CreateDirectory(to);
        foreach (var dir in Directory.EnumerateDirectories(from, "*", SearchOption.AllDirectories))
            Directory.CreateDirectory(Path.Combine(to, Path.GetRelativePath(from, dir)));
        foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
        {
            var dest = Path.Combine(to, Path.GetRelativePath(from, file));
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    File.Copy(file, dest, overwrite: true);
                    break;
                }
                catch (IOException) when (attempt < 10)
                {
                    Thread.Sleep(500); // antivirus scanners briefly lock freshly written files
                }
            }
        }
    }

    private static void Relaunch(string installDir, bool updated)
    {
        var psi = new ProcessStartInfo(Path.Combine(installDir, "Warden.exe")) { UseShellExecute = false, WorkingDirectory = installDir };
        if (updated) psi.ArgumentList.Add(UpdatedFlag);
        Process.Start(psi);
    }
}
