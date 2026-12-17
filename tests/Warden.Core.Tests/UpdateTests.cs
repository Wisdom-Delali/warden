using System.Net;
using System.Text;
using Warden.Core.Update;
using Xunit;

namespace Warden.Core.Tests;

public class SemVersionTests
{
    [Theory]
    [InlineData("v1.2.3", "1.2.2", 1)]
    [InlineData("1.10.0", "1.9.9", 1)]
    [InlineData("2.0.0", "2.0.0", 0)]
    [InlineData("1.0.0-dev", "1.0.0", -1)]
    [InlineData("1.0.0+abc123", "1.0.0", 0)]
    public void Compares(string a, string b, int sign) => Assert.Equal(sign, Math.Sign(SemVersion.Parse(a).CompareTo(SemVersion.Parse(b))));

    [Theory]
    [InlineData("1.2")]
    [InlineData("1.2.3.4")]
    [InlineData("x.1.2")]
    [InlineData("1.2.3-")]
    [InlineData("")]
    public void Rejects(string s) => Assert.False(SemVersion.TryParse(s, out _));
}

public class ReleaseVerificationTests
{
    private static readonly (string Priv, string Pub) Keys = ReleaseSignature.GenerateKeyPair();
    private static readonly SemVersion Current = SemVersion.Parse("1.0.0");

    private static UpdateService Service(HttpMessageHandler? handler = null, string? pub = null, string current = "1.0.0") =>
        new(new HttpClient(handler ?? new StubHandler()), new UpdateOptions
        {
            Repository = "o/r",
            CurrentVersion = SemVersion.Parse(current),
            PublicKeyPem = pub ?? Keys.Pub,
        });

    private static string Manifest(string version, string file = UpdateOptions.ZipAsset, string product = ReleaseManifest.ProductId) =>
        new ReleaseManifest(product, SemVersion.Parse(version), file, new string('a', 64), 10).Serialize();

    [Fact]
    public void Valid_signed_newer_manifest_passes()
    {
        var m = Manifest("1.1.0");
        var parsed = Service().VerifyManifest(m, ReleaseSignature.Sign(m, Keys.Priv), SemVersion.Parse("1.1.0"));
        Assert.Equal("1.1.0", parsed.Version.ToString());
    }

    [Fact]
    public void Tampered_manifest_fails()
    {
        var m = Manifest("1.1.0");
        var sig = ReleaseSignature.Sign(m, Keys.Priv);
        Assert.Throws<UpdateVerificationException>(() => Service().VerifyManifest(m.Replace(new string('a', 64), new string('b', 64)), sig, SemVersion.Parse("1.1.0")));
    }

    [Fact]
    public void Signature_from_other_key_fails()
    {
        var other = ReleaseSignature.GenerateKeyPair();
        var otherPriv = other.PrivateKeyPem;
        var m = Manifest("1.1.0");
        Assert.Throws<UpdateVerificationException>(() => Service().VerifyManifest(m, ReleaseSignature.Sign(m, otherPriv), SemVersion.Parse("1.1.0")));
    }

    [Fact]
    public void Downgrade_with_genuinely_signed_old_release_fails()
    {
        var m = Manifest("0.9.0");
        Assert.Throws<UpdateVerificationException>(() => Service().VerifyManifest(m, ReleaseSignature.Sign(m, Keys.Priv), SemVersion.Parse("0.9.0")));
    }

    [Fact]
    public void Manifest_must_match_release_tag()
    {
        // A signed 1.1.0 manifest attached to a release tagged 2.0.0 (mix-and-match) is rejected.
        var m = Manifest("1.1.0");
        Assert.Throws<UpdateVerificationException>(() => Service().VerifyManifest(m, ReleaseSignature.Sign(m, Keys.Priv), SemVersion.Parse("2.0.0")));
    }

    [Fact]
    public void Wrong_product_or_file_fails()
    {
        var p = Manifest("1.1.0", product: "other");
        var f = Manifest("1.1.0", file: "evil.zip");
        Assert.Throws<UpdateVerificationException>(() => Service().VerifyManifest(p, ReleaseSignature.Sign(p, Keys.Priv), SemVersion.Parse("1.1.0")));
        Assert.Throws<UpdateVerificationException>(() => Service().VerifyManifest(f, ReleaseSignature.Sign(f, Keys.Priv), SemVersion.Parse("1.1.0")));
    }

    [Theory]
    [InlineData("file=../x.zip")]
    [InlineData("sha256=zz")]
    [InlineData("size=-1")]
    public void Malformed_manifest_fields_rejected(string bad)
    {
        var m = Manifest("1.1.0");
        var key = bad[..bad.IndexOf('=')];
        var lines = m.Split('\n').Select(l => l.StartsWith(key + "=", StringComparison.Ordinal) ? bad : l);
        Assert.Throws<FormatException>(() => ReleaseManifest.Parse(string.Join('\n', lines)));
    }

    [Fact]
    public async Task Check_reports_required_update()
    {
        var svc = Service(new StubHandler(("releases/latest", ReleaseJson("v1.2.0"))));
        var r = await svc.CheckAsync();
        Assert.Equal(UpdateStatus.UpdateRequired, r.Status);
        Assert.True(r.MustUpdate);
        Assert.Equal("1.2.0", r.Latest!.Version.ToString());
    }

    [Fact]
    public async Task Check_up_to_date_and_no_releases()
    {
        Assert.Equal(UpdateStatus.UpToDate, (await Service(new StubHandler(("releases/latest", ReleaseJson("v1.0.0"))), current: "1.0.0").CheckAsync()).Status);
        Assert.Equal(UpdateStatus.UpToDate, (await Service(new StubHandler()).CheckAsync()).Status); // 404 = nothing published yet
    }

    [Fact]
    public async Task Dev_builds_and_unconfigured_builds_are_never_forced()
    {
        Assert.Equal(UpdateStatus.DevelopmentBuild, (await Service(current: "0.0.0-dev").CheckAsync()).Status);
        Assert.Equal(UpdateStatus.NotConfigured, (await Service(pub: "").CheckAsync()).Status);
    }

    [Fact]
    public async Task Network_failure_fails_open()
    {
        var r = await Service(new ThrowingHandler()).CheckAsync();
        Assert.Equal(UpdateStatus.CheckFailed, r.Status);
        Assert.False(r.MustUpdate);
    }

    [Fact]
    public async Task Full_download_verifies_hash_and_rejects_tampered_zip()
    {
        var zip = Encoding.UTF8.GetBytes("pretend this is a zip");
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(zip)).ToLowerInvariant();
        var manifest = new ReleaseManifest(ReleaseManifest.ProductId, SemVersion.Parse("1.2.0"), UpdateOptions.ZipAsset, hash, zip.Length).Serialize();
        var sig = ReleaseSignature.Sign(manifest, Keys.Priv);
        var dir = Directory.CreateTempSubdirectory("warden-upd").FullName;
        try
        {
            var good = new StubHandler(("releases/latest", ReleaseJson("v1.2.0")), ("manifest", manifest), ("sig", sig), ("pkg", Encoding.UTF8.GetString(zip)));
            var svc = Service(good);
            var release = (await svc.CheckAsync()).Latest!;
            var path = await svc.DownloadVerifiedAsync(release, dir);
            Assert.Equal(zip, File.ReadAllBytes(path));

            var bad = new StubHandler(("releases/latest", ReleaseJson("v1.2.0")), ("manifest", manifest), ("sig", sig), ("pkg", "tampered!!!tampered!!"));
            var svc2 = Service(bad);
            await Assert.ThrowsAsync<UpdateVerificationException>(async () => await svc2.DownloadVerifiedAsync((await svc2.CheckAsync()).Latest!, dir));
            Assert.False(File.Exists(Path.Combine(dir, "Warden-1.2.0.zip")));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static string ReleaseJson(string tag) => $$"""
        {"tag_name":"{{tag}}","draft":false,"html_url":"https://github.com/o/r/releases/{{tag}}","body":"notes",
         "assets":[
           {"name":"{{UpdateOptions.ZipAsset}}","browser_download_url":"https://dl.test/pkg","size":1},
           {"name":"{{UpdateOptions.ManifestAsset}}","browser_download_url":"https://dl.test/manifest","size":1},
           {"name":"{{UpdateOptions.SignatureAsset}}","browser_download_url":"https://dl.test/sig","size":1},
           {"name":"insecure.zip","browser_download_url":"http://dl.test/insecure","size":1}]}
        """;

    private sealed class StubHandler(params (string UrlEndsWith, string Body)[] routes) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            foreach (var (suffix, body) in routes)
            {
                if (request.RequestUri!.AbsoluteUri.EndsWith(suffix, StringComparison.Ordinal))
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            throw new HttpRequestException("offline");
    }
}

public class ReleaseKeyTests
{
    [Fact]
    public void Embedded_key_matches_repository_key_file()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Warden.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var keyFile = Path.Combine(dir!.FullName, "keys", "release-public-key.pem");

        if (File.Exists(keyFile))
            Assert.Equal(File.ReadAllText(keyFile), ReleaseKey.Load());
        else
            Assert.Null(ReleaseKey.Load()); // updates disabled until keygen is run
    }
}
