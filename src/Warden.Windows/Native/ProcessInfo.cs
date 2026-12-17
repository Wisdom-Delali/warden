using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Warden.Windows.Native;

internal static class ProcessInfo
{
    private const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, int flags, [Out] char[] buffer, ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out long creation, out long exit, out long kernel, out long user);

    /// <summary>
    /// Path and creation time. Creation time disambiguates PID reuse: the same PID with a
    /// different start time is a different process and must not inherit the old verdict.
    /// </summary>
    public static (string? Path, long CreationTime) Query(int pid)
    {
        using var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h.IsInvalid) return (null, 0);

        string? path = null;
        var buf = new char[1024];
        int size = buf.Length;
        if (QueryFullProcessImageName(h, 0, buf, ref size)) path = new string(buf, 0, size);

        GetProcessTimes(h, out long created, out _, out _, out _);
        return (path, created);
    }
}
