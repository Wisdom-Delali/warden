using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using Warden.Core.Models;

namespace Warden.Windows.Native;

/// <summary>
/// Authenticode verification via WinVerifyTrust: embedded signature first, then Windows security
/// catalogs. Revocation checks are disabled and URL retrieval is cache-only on purpose: a privacy
/// tool must not phone home to CAs every time it sees a new binary.
/// </summary>
public sealed class SignatureVerifier
{
    private readonly ConcurrentDictionary<(string, DateTime, long), (SignatureStatus, string?)> _cache = new();

    public (SignatureStatus Status, string? Signer) Verify(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists) return (SignatureStatus.Unknown, null);
            var key = (path.ToLowerInvariant(), fi.LastWriteTimeUtc, fi.Length);
            return _cache.GetOrAdd(key, _ => VerifyUncached(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (SignatureStatus.Unknown, null);
        }
    }

    private static (SignatureStatus, string?) VerifyUncached(string path)
    {
        uint rc = VerifyEmbedded(path);
        switch (rc)
        {
            case 0:
                return (SignatureStatus.Signed, EmbeddedSigner(path));
            case TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN:
                return VerifyCatalog(path) ? (SignatureStatus.CatalogSigned, "Windows catalog") : (SignatureStatus.Unsigned, null);
            case TRUST_E_BAD_DIGEST or TRUST_E_EXPLICIT_DISTRUST or CERT_E_REVOKED or CERT_E_UNTRUSTEDROOT or TRUST_E_CERT_SIGNATURE:
                return (SignatureStatus.Invalid, EmbeddedSigner(path));
            default:
                // Chain-building failures with cache-only retrieval are expected offline; don't call them hostile.
                return (SignatureStatus.Unknown, EmbeddedSigner(path));
        }
    }

    private static string? EmbeddedSigner(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            using var c2 = new X509Certificate2(cert);
            return c2.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch
        {
            return null;
        }
    }

    // ----------------------------------------------------------------- WinVerifyTrust plumbing

    private const uint TRUST_E_NOSIGNATURE = 0x800B0100;
    private const uint TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003;
    private const uint TRUST_E_PROVIDER_UNKNOWN = 0x800B0001;
    private const uint TRUST_E_BAD_DIGEST = 0x80096010;
    private const uint TRUST_E_EXPLICIT_DISTRUST = 0x800B0111;
    private const uint TRUST_E_CERT_SIGNATURE = 0x80096004;
    private const uint CERT_E_REVOKED = 0x800B010C;
    private const uint CERT_E_UNTRUSTEDROOT = 0x800B0109;

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x10;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pUnion;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, IntPtr subsystem, string hashAlgorithm, IntPtr strongHashPolicy, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, SafeFileHandle file, ref uint hashSize, [Out] byte[]? hash, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] hash, uint hashSize, uint flags, IntPtr prevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO info, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint flags);

    private static uint VerifyEmbedded(string path)
    {
        var pathPtr = Marshal.StringToHGlobalUni(path);
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pathPtr };
        var unionPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, unionPtr, false);
            return RunWinVerifyTrust(WTD_CHOICE_FILE, unionPtr);
        }
        finally
        {
            Marshal.FreeHGlobal(unionPtr);
            Marshal.FreeHGlobal(pathPtr);
        }
    }

    private static uint RunWinVerifyTrust(uint choice, IntPtr union)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = WTD_REVOKE_NONE,
            dwUnionChoice = choice,
            pUnion = union,
            dwStateAction = WTD_STATEACTION_VERIFY,
            dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        };
        var action = GenericVerifyV2;
        uint rc = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(IntPtr.Zero, ref action, ref data);
        return rc;
    }

    private static bool VerifyCatalog(string path)
    {
        foreach (var algorithm in new[] { "SHA256", "SHA1" })
        {
            if (VerifyCatalog(path, algorithm)) return true;
        }
        return false;
    }

    private static bool VerifyCatalog(string path, string algorithm)
    {
        if (!CryptCATAdminAcquireContext2(out var catAdmin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) return false;
        IntPtr catInfo = IntPtr.Zero;
        try
        {
            using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            uint hashSize = 0;
            CryptCATAdminCalcHashFromFileHandle2(catAdmin, file, ref hashSize, null, 0);
            if (hashSize == 0) return false;
            var hash = new byte[hashSize];
            if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, file, ref hashSize, hash, 0)) return false;

            catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, hash, hashSize, 0, IntPtr.Zero);
            if (catInfo == IntPtr.Zero) return false;

            var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFile = "" };
            if (!CryptCATCatalogInfoFromContext(catInfo, ref info, 0)) return false;

            var catalogPtr = Marshal.StringToHGlobalUni(info.wszCatalogFile);
            var tagPtr = Marshal.StringToHGlobalUni(Convert.ToHexString(hash));
            var memberPtr = Marshal.StringToHGlobalUni(path);
            var hashPtr = Marshal.AllocHGlobal(hash.Length);
            var unionPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
            try
            {
                Marshal.Copy(hash, 0, hashPtr, hash.Length);
                var cat = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                    pcwszCatalogFilePath = catalogPtr,
                    pcwszMemberTag = tagPtr,
                    pcwszMemberFilePath = memberPtr,
                    pbCalculatedFileHash = hashPtr,
                    cbCalculatedFileHash = hashSize,
                    hCatAdmin = catAdmin,
                };
                Marshal.StructureToPtr(cat, unionPtr, false);
                return RunWinVerifyTrust(WTD_CHOICE_CATALOG, unionPtr) == 0;
            }
            finally
            {
                Marshal.FreeHGlobal(unionPtr);
                Marshal.FreeHGlobal(hashPtr);
                Marshal.FreeHGlobal(memberPtr);
                Marshal.FreeHGlobal(tagPtr);
                Marshal.FreeHGlobal(catalogPtr);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            if (catInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
            CryptCATAdminReleaseContext(catAdmin, 0);
        }
    }
}
