using System.Text.Json;

namespace Warden.Core.Storage.Scan;

/// <summary>
/// Which folders the storage scanner looks at, persisted between runs.
///
/// The default is the user's own profile, not every drive: that is where files a person can
/// actually delete live, and it keeps an elevated scanner away from Windows and Program Files
/// unless the user deliberately adds them.
/// </summary>
public sealed class StorageSettings
{
    public List<string> Roots { get; set; } = new();
    public List<string> Excluded { get; set; } = new();
    public long MinimumFileBytes { get; set; } = 100L * 1024 * 1024;
    public int StaleAfterDays { get; set; } = 180;
    public bool FindDuplicates { get; set; } = true;

    public ScanOptions ToOptions() => new()
    {
        Roots = Roots.ToList(),
        Excluded = Excluded.ToList(),
        MinimumFileBytes = MinimumFileBytes,
        StaleAfter = TimeSpan.FromDays(Math.Max(1, StaleAfterDays)),
        FindDuplicates = FindDuplicates,
    };

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static StorageSettings Load(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var loaded = JsonSerializer.Deserialize<StorageSettings>(File.ReadAllText(path), Json);
                if (loaded is { Roots.Count: > 0 }) return loaded;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // A corrupt or unreadable settings file falls back to defaults rather than failing the app.
        }
        return Default();
    }

    public void Save(string path) => SafeFile.WriteAllTextAtomic(path, JsonSerializer.Serialize(this, Json));

    /// <summary>The user profile, with the folders that are never worth reporting already excluded.</summary>
    public static StorageSettings Default()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var s = new StorageSettings();
        if (!string.IsNullOrWhiteSpace(profile)) s.Roots.Add(profile);
        foreach (var skip in new[] { "AppData\\Local\\Microsoft\\OneDrive\\setup", ".git" })
            s.Excluded.Add(Path.Combine(profile, skip));
        return s;
    }
}
