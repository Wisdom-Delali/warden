using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

namespace Warden.Core.Update;

public enum UpdateStatus
{
    UpToDate,
    UpdateRequired,
    /// <summary>Developer build (prerelease version). Never forced to update.</summary>
    DevelopmentBuild,
    /// <summary>No release-signing public key is compiled in, so no update can be trusted.</summary>
    NotConfigured,
    /// <summary>Check failed (offline, rate-limited...). Fail open: the app keeps running.</summary>
    CheckFailed,
}

public sealed record ReleaseAsset(string Name, Uri Url, long Size);

public sealed record ReleaseInfo(SemVersion Version, string Tag, Uri? PageUrl, string? Notes, IReadOnlyList<ReleaseAsset> Assets)
{
    public ReleaseAsset? Asset(string name) => Assets.FirstOrDefault(a => a.Name == name);
}

public sealed record UpdateCheckResult(UpdateStatus Status, SemVersion Current, ReleaseInfo? Latest, string? Error)
{
    public bool MustUpdate => Status == UpdateStatus.UpdateRequired;
}

public sealed class UpdateVerificationException(string message) : Exception(message);

public sealed class UpdateOptions
{
    public const string ZipAsset = "Warden-win-x64.zip";
    public const string ManifestAsset = "release-manifest.txt";
    public const string SignatureAsset = "release-manifest.sig";

    public required string Repository { get; init; }          // "owner/name"
    public required SemVersion CurrentVersion { get; init; }
    public string? PublicKeyPem { get; init; }
    public long MaxDownloadBytes { get; init; } = 600L * 1024 * 1024;
    public Uri ApiBase { get; init; } = new("https://api.github.com/");
}

/// <summary>
/// Checks GitHub Releases for a newer version and downloads/verifies it.
/// Trust model: GitHub is only a transport. A release is installed only if its manifest is signed
/// by the release key whose public half is compiled into this build, names this product, is newer
/// than what's running, and the zip matches the manifest's size and SHA-256.
/// </summary>
public sealed class UpdateService
{
    private readonly HttpClient _http;
    private readonly UpdateOptions _options;

    public UpdateService(HttpClient http, UpdateOptions options)
    {
        _http = http;
        _options = options;
    }

    public SemVersion CurrentVersion => _options.CurrentVersion;

    public async Task<UpdateCheckResult> CheckAsync(CancellationToken ct = default)
    {
        var current = _options.CurrentVersion;
        if (current.IsPrerelease) return new(UpdateStatus.DevelopmentBuild, current, null, null);
        if (string.IsNullOrWhiteSpace(_options.PublicKeyPem)) return new(UpdateStatus.NotConfigured, current, null, null);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(_options.ApiBase, $"repos/{_options.Repository}/releases/latest"));
            req.Headers.Accept.ParseAdd("application/vnd.github+json");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
                return new(UpdateStatus.UpToDate, current, null, null); // no releases published yet
            resp.EnsureSuccessStatusCode();
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var latest = ParseRelease(json);
            if (latest is null) return new(UpdateStatus.CheckFailed, current, null, "Latest release has an unrecognised version tag.");

            return latest.Version > current
                ? new(UpdateStatus.UpdateRequired, current, latest, null)
                : new(UpdateStatus.UpToDate, current, latest, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new(UpdateStatus.CheckFailed, current, null, ex.Message);
        }
    }

    public static ReleaseInfo? ParseRelease(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var tag = root.GetProperty("tag_name").GetString();
        if (!SemVersion.TryParse(tag, out var version) || version.IsPrerelease) return null;
        if (root.TryGetProperty("draft", out var draft) && draft.GetBoolean()) return null;

        var assets = new List<ReleaseAsset>();
        if (root.TryGetProperty("assets", out var arr))
        {
            foreach (var a in arr.EnumerateArray())
            {
                var name = a.GetProperty("name").GetString();
                var url = a.GetProperty("browser_download_url").GetString();
                if (name is null || url is null || !Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) continue;
                assets.Add(new ReleaseAsset(name, uri, a.TryGetProperty("size", out var s) ? s.GetInt64() : 0));
            }
        }
        Uri.TryCreate(root.TryGetProperty("html_url", out var h) ? h.GetString() : null, UriKind.Absolute, out var page);
        var notes = root.TryGetProperty("body", out var b) ? b.GetString() : null;
        return new ReleaseInfo(version, tag!, page, notes, assets);
    }

    /// <summary>
    /// Downloads the release into <paramref name="directory"/> (which must be writable only by
    /// administrators) and verifies it. Returns the verified zip path; throws on any mismatch.
    /// </summary>
    public async Task<string> DownloadVerifiedAsync(ReleaseInfo release, string directory, IProgress<double>? progress = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(_options.PublicKeyPem)) throw new UpdateVerificationException("No release key configured.");

        var manifestAsset = release.Asset(UpdateOptions.ManifestAsset) ?? throw new UpdateVerificationException("Release has no manifest.");
        var sigAsset = release.Asset(UpdateOptions.SignatureAsset) ?? throw new UpdateVerificationException("Release has no signature.");
        var zipAsset = release.Asset(UpdateOptions.ZipAsset) ?? throw new UpdateVerificationException("Release has no package.");

        var manifestText = await GetSmallTextAsync(manifestAsset.Url, ct).ConfigureAwait(false);
        var signature = await GetSmallTextAsync(sigAsset.Url, ct).ConfigureAwait(false);
        var manifest = VerifyManifest(manifestText, signature, release.Version);

        if (manifest.Size > _options.MaxDownloadBytes) throw new UpdateVerificationException("Package is larger than allowed.");

        var zipPath = Path.Combine(directory, $"Warden-{manifest.Version}.zip");
        await DownloadAsync(zipAsset.Url, zipPath, manifest.Size, progress, ct).ConfigureAwait(false);

        await using (var fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var hash = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false)).ToLowerInvariant();
            if (fs.Length != manifest.Size || hash != manifest.Sha256)
            {
                fs.Close();
                File.Delete(zipPath);
                throw new UpdateVerificationException("Downloaded package does not match the signed manifest.");
            }
        }
        return zipPath;
    }

    /// <summary>All checks that don't need the network: signature, product, version, anti-downgrade.</summary>
    public ReleaseManifest VerifyManifest(string manifestText, string signatureBase64, SemVersion expectedVersion)
    {
        if (!ReleaseSignature.Verify(manifestText, signatureBase64, _options.PublicKeyPem!))
            throw new UpdateVerificationException("Release signature is invalid. Refusing to install.");
        var manifest = ReleaseManifest.Parse(manifestText);
        if (manifest.Product != ReleaseManifest.ProductId)
            throw new UpdateVerificationException($"Manifest is for '{manifest.Product}', not this product.");
        if (manifest.Version.CompareTo(expectedVersion) != 0)
            throw new UpdateVerificationException($"Manifest version {manifest.Version} doesn't match release {expectedVersion}.");
        if (manifest.Version <= _options.CurrentVersion)
            throw new UpdateVerificationException("Refusing to install an older or identical version.");
        if (manifest.FileName != UpdateOptions.ZipAsset)
            throw new UpdateVerificationException("Manifest names an unexpected file.");
        return manifest;
    }

    private async Task<string> GetSmallTextAsync(Uri url, CancellationToken ct)
    {
        using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        if (resp.Content.Headers.ContentLength is > 64 * 1024) throw new UpdateVerificationException("Manifest is unexpectedly large.");
        return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
    }

    private async Task DownloadAsync(Uri url, string path, long expectedSize, IProgress<double>? progress, CancellationToken ct)
    {
        using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var input = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var output = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16);
        var buffer = new byte[1 << 16];
        long total = 0;
        int read;
        while ((read = await input.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > expectedSize) throw new UpdateVerificationException("Download is larger than the signed size.");
            await output.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            progress?.Report((double)total / expectedSize);
        }
    }

    /// <summary>The running build's version, from the assembly's informational version.</summary>
    public static SemVersion VersionOf(Assembly assembly)
    {
        var info = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return SemVersion.TryParse(info, out var v) ? v : new SemVersion(0, 0, 0, "unknown");
    }
}
