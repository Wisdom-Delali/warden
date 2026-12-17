using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Warden.Core.Update;

/// <summary>
/// Semantic version (major.minor.patch[-prerelease]). Builds with a prerelease tag such as
/// "0.0.0-dev" are developer builds and never take part in required updates.
/// </summary>
public sealed record SemVersion(int Major, int Minor, int Patch, string? Prerelease = null) : IComparable<SemVersion>
{
    public bool IsPrerelease => !string.IsNullOrEmpty(Prerelease);

    public static bool TryParse(string? text, out SemVersion version)
    {
        version = new SemVersion(0, 0, 0);
        if (string.IsNullOrWhiteSpace(text)) return false;
        var s = text.Trim();
        if (s.StartsWith('v') || s.StartsWith('V')) s = s[1..];
        var plus = s.IndexOf('+');
        if (plus >= 0) s = s[..plus]; // build metadata is ignored for ordering
        string? pre = null;
        var dash = s.IndexOf('-');
        if (dash >= 0)
        {
            pre = s[(dash + 1)..];
            s = s[..dash];
            if (pre.Length == 0) return false;
        }
        var parts = s.Split('.');
        if (parts.Length != 3) return false;
        var nums = new int[3];
        for (int i = 0; i < 3; i++)
        {
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out nums[i])) return false;
        }
        version = new SemVersion(nums[0], nums[1], nums[2], pre);
        return true;
    }

    public static SemVersion Parse(string text) =>
        TryParse(text, out var v) ? v : throw new FormatException($"'{text}' is not a semantic version.");

    public int CompareTo(SemVersion? other)
    {
        if (other is null) return 1;
        int c = Major.CompareTo(other.Major);
        if (c == 0) c = Minor.CompareTo(other.Minor);
        if (c == 0) c = Patch.CompareTo(other.Patch);
        if (c != 0) return c;
        // A release sorts above any prerelease of the same version.
        if (IsPrerelease != other.IsPrerelease) return IsPrerelease ? -1 : 1;
        return string.CompareOrdinal(Prerelease, other.Prerelease);
    }

    public static bool operator >(SemVersion a, SemVersion b) => a.CompareTo(b) > 0;
    public static bool operator <(SemVersion a, SemVersion b) => a.CompareTo(b) < 0;
    public static bool operator >=(SemVersion a, SemVersion b) => a.CompareTo(b) >= 0;
    public static bool operator <=(SemVersion a, SemVersion b) => a.CompareTo(b) <= 0;

    public override string ToString() => IsPrerelease ? $"{Major}.{Minor}.{Patch}-{Prerelease}" : $"{Major}.{Minor}.{Patch}";
}

/// <summary>
/// The signed statement for one release: "version X is the file named F, whose SHA-256 is H".
/// Signing this (and not only the zip) prevents mix-and-match and downgrade attacks: an attacker
/// can't pass off an older, genuinely signed release as the newest version.
/// </summary>
public sealed record ReleaseManifest(string Product, SemVersion Version, string FileName, string Sha256, long Size)
{
    public const string ProductId = "warden-win-x64";
    public const string FormatHeader = "warden-release-manifest/v1";

    public string Serialize() => string.Join('\n',
        FormatHeader,
        $"product={Product}",
        $"version={Version}",
        $"file={FileName}",
        $"sha256={Sha256}",
        $"size={Size.ToString(CultureInfo.InvariantCulture)}",
        "");

    public static ReleaseManifest Parse(string text)
    {
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        if (lines.Length == 0 || lines[0] != FormatHeader) throw new FormatException("Unknown manifest format.");
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in lines.Skip(1).Where(l => l.Length > 0))
        {
            var eq = line.IndexOf('=');
            if (eq <= 0) throw new FormatException($"Bad manifest line '{line}'.");
            if (!fields.TryAdd(line[..eq], line[(eq + 1)..])) throw new FormatException($"Duplicate field '{line[..eq]}'.");
        }
        string Get(string k) => fields.TryGetValue(k, out var v) ? v : throw new FormatException($"Manifest is missing '{k}'.");

        var sha = Get("sha256").ToLowerInvariant();
        if (sha.Length != 64 || !sha.All(char.IsAsciiHexDigit)) throw new FormatException("Manifest sha256 is invalid.");
        var file = Get("file");
        if (file.Length == 0 || file.IndexOfAny(new[] { '/', '\\', ':' }) >= 0 || file.Contains("..", StringComparison.Ordinal))
            throw new FormatException("Manifest file name is invalid.");
        if (!long.TryParse(Get("size"), NumberStyles.None, CultureInfo.InvariantCulture, out var size) || size <= 0)
            throw new FormatException("Manifest size is invalid.");

        return new ReleaseManifest(Get("product"), SemVersion.Parse(Get("version")), file, sha, size);
    }

    public static ReleaseManifest ForFile(string path, SemVersion version)
    {
        using var fs = File.OpenRead(path);
        var hash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        return new ReleaseManifest(ProductId, version, Path.GetFileName(path), hash, new FileInfo(path).Length);
    }
}

/// <summary>ECDSA P-256 / SHA-256 signatures over the manifest bytes (IEEE P1363 format, base64).</summary>
public static class ReleaseSignature
{
    public static string Sign(string manifestText, string privateKeyPem)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(privateKeyPem);
        RequireP256(key);
        var sig = key.SignData(Encoding.UTF8.GetBytes(manifestText), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return Convert.ToBase64String(sig);
    }

    public static bool Verify(string manifestText, string signatureBase64, string publicKeyPem)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(publicKeyPem);
            RequireP256(key);
            var sig = Convert.FromBase64String(signatureBase64.Trim());
            return key.VerifyData(Encoding.UTF8.GetBytes(manifestText), sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    public static (string PrivateKeyPem, string PublicKeyPem) GenerateKeyPair()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key.ExportPkcs8PrivateKeyPem(), key.ExportSubjectPublicKeyInfoPem());
    }

    private static void RequireP256(ECDsa key)
    {
        if (key.KeySize != 256) throw new CryptographicException("Release keys must be ECDSA P-256.");
    }
}
