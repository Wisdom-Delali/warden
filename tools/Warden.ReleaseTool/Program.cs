using Warden.Core.Update;

// Warden release tool.
//   keygen                         create the release-signing key pair (run ONCE, on your own machine)
//   sign <zip> <version>           write release-manifest.txt + .sig next to the zip (key from env WARDEN_SIGNING_KEY)
//   verify <dir> <public-key.pem>  verify a signed release directory (CI runs this before publishing)

return args.FirstOrDefault() switch
{
    "keygen" => KeyGen(args.Skip(1).ToArray()),
    "sign" when args.Length == 3 => Sign(args[1], args[2]),
    "verify" when args.Length == 3 => Verify(args[1], args[2]),
    _ => Usage(),
};

static int Usage()
{
    Console.Error.WriteLine("usage: keygen [--private <path>] [--public <path>] | sign <zip> <version> | verify <dir> <public-key.pem>");
    return 2;
}

static int KeyGen(string[] a)
{
    string Opt(string name, string fallback)
    {
        var i = Array.IndexOf(a, name);
        return i >= 0 && i + 1 < a.Length ? a[i + 1] : fallback;
    }
    var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    var privPath = Path.GetFullPath(Opt("--private", Path.Combine(home, ".warden", "release-signing-key.pem")));
    var pubPath = Path.GetFullPath(Opt("--public", Path.Combine("keys", "release-public-key.pem")));

    if (File.Exists(privPath))
    {
        Console.Error.WriteLine($"Refusing to overwrite existing private key: {privPath}");
        return 1;
    }
    var repoRoot = Path.GetFullPath(".");
    if (privPath.StartsWith(repoRoot, StringComparison.OrdinalIgnoreCase))
    {
        Console.Error.WriteLine("Refusing to write the PRIVATE key inside the repository. Use a path outside it.");
        return 1;
    }

    var (priv, pub) = ReleaseSignature.GenerateKeyPair();
    Directory.CreateDirectory(Path.GetDirectoryName(privPath)!);
    var opts = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
    if (!OperatingSystem.IsWindows()) opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    using (var w = new StreamWriter(privPath, opts)) w.Write(priv);
    Directory.CreateDirectory(Path.GetDirectoryName(pubPath)!);
    File.WriteAllText(pubPath, pub);

    Console.WriteLine($"""
        Private key (SECRET, keep it out of git, back it up offline): {privPath}
        Public key  (commit this):                                   {pubPath}

        Next steps:
          1. Add the private key as a GitHub Actions secret named WARDEN_SIGNING_KEY:
               {(OperatingSystem.IsWindows()
                   ? $"Get-Content -Raw \"{privPath}\" | gh secret set WARDEN_SIGNING_KEY --repo <owner>/<repo>     (PowerShell)"
                   : $"gh secret set WARDEN_SIGNING_KEY --repo <owner>/<repo> < \"{privPath}\"")}
             (or: repo Settings > Secrets and variables > Actions > New repository secret)
          2. Commit and push keys/release-public-key.pem.
          3. Tag a release: git tag v0.1.0 && git push origin v0.1.0
        """);
    return 0;
}

static int Sign(string zip, string versionText)
{
    var key = Environment.GetEnvironmentVariable("WARDEN_SIGNING_KEY");
    if (string.IsNullOrWhiteSpace(key))
    {
        Console.Error.WriteLine("WARDEN_SIGNING_KEY is not set. Run 'keygen' and add the secret (see README > Releases).");
        return 1;
    }
    var version = SemVersion.Parse(versionText);
    if (version.IsPrerelease)
    {
        Console.Error.WriteLine("Refusing to sign a prerelease version.");
        return 1;
    }
    var manifest = ReleaseManifest.ForFile(zip, version).Serialize();
    var dir = Path.GetDirectoryName(Path.GetFullPath(zip))!;
    File.WriteAllText(Path.Combine(dir, UpdateOptions.ManifestAsset), manifest);
    File.WriteAllText(Path.Combine(dir, UpdateOptions.SignatureAsset), ReleaseSignature.Sign(manifest, key));
    Console.WriteLine(manifest);
    return 0;
}

static int Verify(string dir, string publicKeyPath)
{
    var manifest = File.ReadAllText(Path.Combine(dir, UpdateOptions.ManifestAsset));
    var sig = File.ReadAllText(Path.Combine(dir, UpdateOptions.SignatureAsset));
    if (!ReleaseSignature.Verify(manifest, sig, File.ReadAllText(publicKeyPath)))
    {
        Console.Error.WriteLine("Signature does NOT verify against the committed public key. The secret and the public key don't match.");
        return 1;
    }
    var m = ReleaseManifest.Parse(manifest);
    var actual = ReleaseManifest.ForFile(Path.Combine(dir, m.FileName), m.Version);
    if (actual.Sha256 != m.Sha256 || actual.Size != m.Size)
    {
        Console.Error.WriteLine("Package does not match manifest.");
        return 1;
    }
    Console.WriteLine($"OK: {m.FileName} {m.Version} {m.Sha256}");
    return 0;
}
