using System.Collections.Concurrent;
using System.Security.Cryptography;
using Warden.Core.Export;

namespace Warden.Windows;

public sealed class FileHasher : IFileHasher
{
    private const long MaxBytes = 512L * 1024 * 1024; // don't stall an export hashing a multi-GB binary
    private readonly ConcurrentDictionary<(string, DateTime, long), string?> _cache = new();

    public string? Sha256(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length > MaxBytes) return null;
            return _cache.GetOrAdd((path.ToLowerInvariant(), fi.LastWriteTimeUtc, fi.Length), _ =>
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
                return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
