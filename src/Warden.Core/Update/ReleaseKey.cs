namespace Warden.Core.Update;

public static class ReleaseKey
{
    /// <summary>The compiled-in release public key, or null when this build has none.</summary>
    public static string? Load()
    {
        using var s = typeof(ReleaseKey).Assembly.GetManifestResourceStream("release-public-key.pem");
        if (s is null) return null;
        using var r = new StreamReader(s);
        var pem = r.ReadToEnd();
        return pem.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal) ? pem : null;
    }
}
