using System.Security.Cryptography;

namespace Warden.Core.Storage.Scan;

/// <summary>
/// Finds byte-identical files among scan candidates.
///
/// Hashing every candidate in full would read the whole drive, so this narrows in three
/// passes, each more expensive than the last and each run on a smaller set:
///   1. Size. Files of different lengths cannot be identical, and most sizes are unique.
///   2. Edges. The first and last 64 KB. Two files that differ at all almost always differ
///      here, which rules out near-misses (same-size videos, same-size installers) for the
///      price of two seeks.
///   3. SHA-256 of the whole file, only for what survives.
///
/// Equal hashes are reported as equal content. SHA-256 collisions are not a practical
/// concern, and the deletion itself is still a per-file decision the user makes.
/// </summary>
public sealed class DuplicateFinder
{
    private const int EdgeBytes = 64 * 1024;

    /// <summary>Files above this are compared by edges and size only: reading both copies in full costs more than the answer is worth.</summary>
    private const long FullHashCeiling = 4L * 1024 * 1024 * 1024;

    public IReadOnlyList<DuplicateGroup> Find(
        IReadOnlyList<FileFinding> candidates,
        IProgress<ScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var bySize = candidates
            .Where(f => f.Bytes > 0)
            .GroupBy(f => f.Bytes)
            .Where(g => g.Count() > 1)
            .ToList();

        if (bySize.Count == 0) return Array.Empty<DuplicateGroup>();

        var groups = new List<DuplicateGroup>();
        var done = 0;

        foreach (var sizeGroup in bySize)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report(new ScanProgress(sizeGroup.First().Path, done, 0, "Comparing possible duplicates"));
            done += sizeGroup.Count();

            foreach (var edgeGroup in GroupBy(sizeGroup, f => EdgeHash(f.Path, f.Bytes), ct))
            {
                if (sizeGroup.Key > FullHashCeiling)
                {
                    // Too large to read twice: edge-identical and same size is the verdict.
                    Emit(groups, edgeGroup.Value, "edges:" + edgeGroup.Key);
                    continue;
                }
                foreach (var exact in GroupBy(edgeGroup.Value, f => FullHash(f.Path), ct))
                    Emit(groups, exact.Value, exact.Key);
            }
        }

        return groups.OrderByDescending(g => g.Reclaimable).ToList();
    }

    private static void Emit(List<DuplicateGroup> groups, List<FileFinding> files, string hash)
    {
        if (files.Count < 2) return;
        groups.Add(new DuplicateGroup
        {
            Hash = hash,
            BytesEach = files[0].Bytes,
            Files = files.OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList(),
        });
    }

    /// <summary>Buckets by a key, dropping anything whose key could not be computed (unreadable file).</summary>
    private static IEnumerable<KeyValuePair<string, List<FileFinding>>> GroupBy(
        IEnumerable<FileFinding> files, Func<FileFinding, string?> key, CancellationToken ct)
    {
        var buckets = new Dictionary<string, List<FileFinding>>(StringComparer.Ordinal);
        foreach (var f in files)
        {
            ct.ThrowIfCancellationRequested();
            var k = key(f);
            if (k is null) continue;
            if (!buckets.TryGetValue(k, out var list)) buckets[k] = list = new List<FileFinding>();
            list.Add(f);
        }
        return buckets.Where(b => b.Value.Count > 1);
    }

    /// <summary>SHA-256 over the first and last 64 KB plus the length. Null when the file cannot be read.</summary>
    private static string? EdgeHash(string path, long length)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
            using var sha = SHA256.Create();

            var buffer = new byte[EdgeBytes];
            var head = fs.ReadAtLeast(buffer, (int)Math.Min(EdgeBytes, length), throwOnEndOfStream: false);
            sha.TransformBlock(buffer, 0, head, null, 0);

            if (length > EdgeBytes * 2L)
            {
                fs.Seek(-EdgeBytes, SeekOrigin.End);
                var tail = fs.ReadAtLeast(buffer, EdgeBytes, throwOnEndOfStream: false);
                sha.TransformBlock(buffer, 0, tail, null, 0);
            }

            var lengthBytes = BitConverter.GetBytes(length);
            sha.TransformFinalBlock(lengthBytes, 0, lengthBytes.Length);
            return Convert.ToHexString(sha.Hash!);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    private static string? FullHash(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.SequentialScan);
            return Convert.ToHexString(SHA256.HashData(fs));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
