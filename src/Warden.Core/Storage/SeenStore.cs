using System.Text.Json;

namespace Warden.Core.Storage;

public interface ISeenStore
{
    /// <summary>Returns when this executable was first seen on the network, recording now if new.</summary>
    DateTimeOffset GetOrAddFirstSeen(string executablePath, DateTimeOffset now);
    void Flush();
}

/// <summary>Persists "first time this program touched the network" so new programs stand out.</summary>
public sealed class JsonSeenStore : ISeenStore
{
    private readonly string _file;
    private readonly Dictionary<string, DateTimeOffset> _seen;
    private readonly object _gate = new();
    private bool _dirty;

    public JsonSeenStore(string file)
    {
        _file = file;
        _seen = Load(file);
    }

    public DateTimeOffset GetOrAddFirstSeen(string executablePath, DateTimeOffset now)
    {
        lock (_gate)
        {
            if (_seen.TryGetValue(executablePath, out var t)) return t;
            _seen[executablePath] = now;
            _dirty = true;
            return now;
        }
    }

    public void Flush()
    {
        string json;
        lock (_gate)
        {
            if (!_dirty) return;
            json = JsonSerializer.Serialize(_seen);
            _dirty = false;
        }
        SafeFile.WriteAllTextAtomic(_file, json);
    }

    private static Dictionary<string, DateTimeOffset> Load(string file)
    {
        try
        {
            if (!File.Exists(file)) return new(StringComparer.OrdinalIgnoreCase);
            var data = JsonSerializer.Deserialize<Dictionary<string, DateTimeOffset>>(File.ReadAllText(file));
            return data is null ? new(StringComparer.OrdinalIgnoreCase) : new(data, StringComparer.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            // Corrupt file: start fresh rather than crash. Worst case: some programs show as "new" for a day.
            return new(StringComparer.OrdinalIgnoreCase);
        }
    }
}

public sealed class InMemorySeenStore : ISeenStore
{
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.OrdinalIgnoreCase);
    public DateTimeOffset GetOrAddFirstSeen(string executablePath, DateTimeOffset now)
    {
        if (!_seen.TryGetValue(executablePath, out var t)) _seen[executablePath] = t = now;
        return t;
    }
    public void Flush() { }
}
