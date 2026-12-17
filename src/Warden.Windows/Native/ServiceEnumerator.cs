using System.ComponentModel;
using System.Runtime.InteropServices;
using Warden.Core.Models;

namespace Warden.Windows.Native;

/// <summary>
/// Enumerates Win32 services with their hosting PID. This is what turns "svchost.exe is talking
/// to the internet" into "DiagTrack is talking to the internet".
/// </summary>
internal static class ServiceEnumerator
{
    private const int SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    private const int SC_ENUM_PROCESS_INFO = 0;
    private const int SERVICE_WIN32 = 0x30;
    private const int SERVICE_WIN32_AND_USER = 0x30 | 0x40; // include per-user services (CDPUserSvc_xxxx)
    private const int SERVICE_STATE_ALL = 3;
    private const int SERVICE_RUNNING = 4;
    private const int ERROR_MORE_DATA = 234;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public int dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode,
                   dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint, dwProcessId, dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ENUM_SERVICE_STATUS_PROCESS
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public SERVICE_STATUS_PROCESS Status;
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, int access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumServicesStatusEx(IntPtr scm, int infoLevel, int serviceType, int serviceState,
        IntPtr services, int bufSize, out int bytesNeeded, out int servicesReturned, ref int resumeHandle, string? group);

    public static IReadOnlyList<ServiceInfo> Enumerate()
    {
        var scm = OpenSCManager(null, null, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            try { return EnumerateType(scm, SERVICE_WIN32_AND_USER); }
            catch (Win32Exception) { return EnumerateType(scm, SERVICE_WIN32); } // older builds reject the user flag
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private static List<ServiceInfo> EnumerateType(IntPtr scm, int type)
    {
        var result = new List<ServiceInfo>(400);
        int resume = 0;
        int structSize = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESS>();

        while (true)
        {
            EnumServicesStatusEx(scm, SC_ENUM_PROCESS_INFO, type, SERVICE_STATE_ALL, IntPtr.Zero, 0, out int needed, out _, ref resume, null);
            int err = Marshal.GetLastWin32Error();
            if (err != ERROR_MORE_DATA) throw new Win32Exception(err);

            var buffer = Marshal.AllocHGlobal(needed);
            try
            {
                bool ok = EnumServicesStatusEx(scm, SC_ENUM_PROCESS_INFO, type, SERVICE_STATE_ALL, buffer, needed, out _, out int count, ref resume, null);
                int err2 = ok ? 0 : Marshal.GetLastWin32Error();
                if (!ok && err2 != ERROR_MORE_DATA) throw new Win32Exception(err2);

                for (int i = 0; i < count; i++)
                {
                    var s = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESS>(buffer + i * structSize);
                    result.Add(new ServiceInfo(
                        Marshal.PtrToStringUni(s.lpServiceName) ?? "",
                        Marshal.PtrToStringUni(s.lpDisplayName) ?? "",
                        s.Status.dwProcessId,
                        s.Status.dwCurrentState == SERVICE_RUNNING));
                }
                if (ok) return result;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}
