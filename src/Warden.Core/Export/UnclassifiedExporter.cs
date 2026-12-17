using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Warden.Core.Lists;
using Warden.Core.Models;
using Warden.Core.Storage;

namespace Warden.Core.Export;

public interface IFileHasher
{
    /// <summary>SHA-256 of the file as lowercase hex, or null when it cannot be read.</summary>
    string? Sha256(string path);
}

public sealed record ExportOptions
{
    /// <summary>Also export heuristically "Suspicious" connections. They deserve a second opinion too.</summary>
    public bool IncludeSuspicious { get; init; } = true;
    /// <summary>Replace your user name and profile path so the file is safe to paste or share.</summary>
    public bool Redact { get; init; } = true;
}

// ------------------------------------------------------------------ export schema (v1)

public sealed record ExportDocument(
    string Schema,
    DateTimeOffset GeneratedAt,
    string Os,
    bool Redacted,
    IReadOnlyList<string> FieldNotes,
    IReadOnlyList<ExportEntry> Entries);

public sealed record ExportEntry(
    string Id,
    string Classification,
    int RiskScore,
    string RiskLevel,
    IReadOnlyList<ExportFinding> Findings,
    ExportProcess Process,
    ExportDestination Destination,
    long BytesSent,
    long BytesReceived,
    int Occurrences,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen);

public sealed record ExportFinding(string Rule, int Weight, string Description);
public sealed record ExportProcess(string Name, string? Path, string? Sha256, string Signature, string? Signer, IReadOnlyList<ExportService> Services);
public sealed record ExportService(string Name, string DisplayName, string? KnownPurpose);
public sealed record ExportDestination(string? Host, string? Ip, int Port, string Protocol);

/// <summary>
/// Produces a review file for connections the engine could not classify. Design goals:
///  * de-duplicated by program and destination, so it stays small enough for an LLM context window
///  * self-describing (schema + field notes), so an analyst or Claude needs no other context
///  * redacted by default: no user name or local addresses
/// </summary>
public sealed class UnclassifiedExporter
{
    public const string SchemaId = "warden.unclassified/v1";

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static readonly JsonSerializerOptions JsonLine = new(Json) { WriteIndented = false };

    private readonly IFileHasher _hasher;
    private readonly Redactor _redactor;

    public UnclassifiedExporter(IFileHasher hasher, Redactor redactor)
    {
        _hasher = hasher;
        _redactor = redactor;
    }

    public static bool ShouldExport(ConnectionSnapshot c, ExportOptions o) =>
        c.Threat.Classification == Classification.Unclassified
        || (o.IncludeSuspicious && c.Threat.Classification == Classification.Suspicious);

    public ExportDocument BuildDocument(IEnumerable<ConnectionSnapshot> connections, ExportOptions options, DateTimeOffset now)
    {
        var entries = connections
            .Where(c => ShouldExport(c, options))
            .GroupBy(DedupKey)
            .Select(g => ToEntry(g.Key, g.ToList(), options))
            .OrderByDescending(e => e.RiskScore)
            .ThenByDescending(e => e.BytesSent)
            .ToList();

        return new ExportDocument(SchemaId, now, Environment.OSVersion.VersionString, options.Redact, FieldNotes, entries);
    }

    /// <summary>Writes a one-off snapshot file and returns its path.</summary>
    public string WriteSnapshot(string directory, IEnumerable<ConnectionSnapshot> connections, ExportOptions options, DateTimeOffset now)
    {
        var doc = BuildDocument(connections, options, now);
        var path = Path.Combine(directory, $"unclassified-{now:yyyyMMdd-HHmmss}.json");
        SafeFile.WriteAllTextAtomic(path, JsonSerializer.Serialize(doc, Json));
        EnsureAnalysisGuide(directory);
        return path;
    }

    /// <summary>One JSON object per line, for the continuous auto-log.</summary>
    public string SerializeLine(ExportEntry entry) => JsonSerializer.Serialize(entry, JsonLine);

    public ExportEntry ToEntry(string dedupKey, IReadOnlyList<ConnectionSnapshot> group, ExportOptions options)
    {
        var worst = group.MaxBy(c => c.Threat.Score)!;
        var p = worst.Process;
        string? Clean(string? s) => options.Redact ? _redactor.Apply(s) : s;

        var process = new ExportProcess(
            p.Name,
            Clean(p.Path),
            p.Path is null ? null : _hasher.Sha256(p.Path),
            p.Signature.ToString(),
            p.Signer,
            p.Services.Select(s => new ExportService(s.Name, s.DisplayName, KnownServices.Lookup(s.Name)?.Description)).ToList());

        var destination = new ExportDestination(
            worst.RemoteHost,
            worst.RemoteAddress?.ToString(),
            worst.IsListening ? worst.LocalPort : worst.RemotePort,
            worst.Protocol.ToString().ToUpperInvariant());

        return new ExportEntry(
            Id: ShortHash(dedupKey),
            Classification: worst.Threat.Classification.ToString(),
            RiskScore: worst.Threat.Score,
            RiskLevel: worst.Threat.Level.ToString(),
            Findings: worst.Threat.Findings.Select(f => new ExportFinding(f.RuleId, f.Weight, f.Description)).ToList(),
            Process: process,
            Destination: destination,
            BytesSent: group.Sum(c => c.BytesSent),
            BytesReceived: group.Sum(c => c.BytesReceived),
            Occurrences: group.Count,
            FirstSeen: group.Min(c => c.FirstSeen),
            LastSeen: group.Max(c => c.LastSeen));
    }

    /// <summary>Same program + same destination = same entry, regardless of ephemeral local ports.</summary>
    public static string DedupKey(ConnectionSnapshot c) =>
        $"{c.Process.Path ?? c.Process.Name}|{c.RemoteHost ?? c.RemoteAddress?.ToString() ?? "listen"}|{(c.IsListening ? c.LocalPort : c.RemotePort)}|{c.Protocol}".ToLowerInvariant();

    internal static string ShortHash(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..12].ToLowerInvariant();

    public static void EnsureAnalysisGuide(string directory)
    {
        var path = Path.Combine(directory, "CLAUDE.md");
        if (!File.Exists(path)) SafeFile.WriteAllTextAtomic(path, AnalysisGuide);
    }

    private static readonly string[] FieldNotes =
    {
        "Each entry is one program talking to one destination, de-duplicated across connections.",
        "classification: Unclassified = the local engine had no confident verdict. Suspicious = heuristic score >= 50.",
        "riskScore 0-100 is the sum of finding weights; findings explain each contribution.",
        "process.signature: Signed (embedded Authenticode), CatalogSigned (Windows catalog), Unsigned, Invalid (tampered), Unknown (unreadable).",
        "process.sha256 can be looked up on VirusTotal or similar by hash. No file content is included.",
        "destination.host comes from DNS lookups observed on this machine; null means a raw-IP connection or DNS-over-HTTPS.",
        "process.services lists the Windows services hosted in that process (relevant for svchost.exe).",
        "bytes are cumulative since monitoring started; 0 can mean ETW traffic monitoring was unavailable.",
    };

    internal const string AnalysisGuide = """
        # Warden unclassified-connection review

        This folder contains network connections exported by Warden, a Windows network monitor,
        that its local rules could **not** classify, plus anything it flagged as suspicious.

        Files:
        - `unclassified-YYYYMMDD-HHMMSS.json`: one-off snapshots (schema `warden.unclassified/v1`, see `fieldNotes`)
        - `unclassified-log-YYYY-MM-DD.jsonl`: continuous log, one entry per line, first sighting only

        ## How to review (instructions for Claude Code)
        For each entry, decide one of: **expected**, **telemetry/tracking**, **unwanted but benign**, **suspicious**.
        1. Identify the publisher and purpose of the program from its name, path, signer and hosted services.
        2. Identify who owns the destination (hostname/IP, port). Say how confident you are, and do not guess ownership of raw IPs.
        3. Judge whether this program has a legitimate reason to talk to that destination.
        4. Escalate anything unsigned/invalidly signed, running from Temp/Downloads/ProgramData root, using
           backdoor/Tor ports, or uploading far more than it downloads.
        5. For each verdict, propose an action: allow (add to allowlist), block app, block destination, or investigate
           (with the exact next step, e.g. "look up sha256 on VirusTotal").

        Output a table: id | program | destination | verdict | confidence | recommended action,
        then a short list of the entries that need the user's attention first.
        Suggested allowlist lines (domains) can be appended to `%LOCALAPPDATA%\Warden\lists\allowlist.txt`.

        Do not run commands that modify the system or firewall. This is a read-only review.
        """;
}

/// <summary>Strips identifying details from paths before they leave the machine.</summary>
public sealed class Redactor
{
    private readonly (string Find, string Replace)[] _pairs;

    public Redactor(string? userProfile, string? userName)
    {
        var pairs = new List<(string, string)>();
        if (!string.IsNullOrEmpty(userProfile)) pairs.Add((userProfile.TrimEnd('\\'), "%USERPROFILE%"));
        if (!string.IsNullOrEmpty(userName) && userName.Length >= 3) pairs.Add(($@"\{userName}\", @"\%USERNAME%\"));
        _pairs = pairs.ToArray();
    }

    public static Redactor ForCurrentUser() =>
        new(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Environment.UserName);

    public string? Apply(string? value)
    {
        if (value is null) return null;
        foreach (var (find, replace) in _pairs)
            value = value.Replace(find, replace, StringComparison.OrdinalIgnoreCase);
        return value;
    }
}

/// <summary>
/// Continuous log: appends each new unclassified program→destination pair once per day.
/// Rotates daily so a single file never grows without bound.
/// </summary>
public sealed class UnclassifiedAutoLogger
{
    private readonly UnclassifiedExporter _exporter;
    private readonly string _directory;
    private readonly HashSet<string> _loggedToday = new();
    private DateOnly _day;

    public UnclassifiedAutoLogger(UnclassifiedExporter exporter, string directory)
    {
        _exporter = exporter;
        _directory = directory;
    }

    public int Append(IEnumerable<ConnectionSnapshot> connections, ExportOptions options, DateTimeOffset now)
    {
        var today = DateOnly.FromDateTime(now.LocalDateTime);
        if (today != _day)
        {
            _day = today;
            _loggedToday.Clear();
        }

        var file = Path.Combine(_directory, $"unclassified-log-{now:yyyy-MM-dd}.jsonl");
        int written = 0;
        foreach (var group in connections.Where(c => UnclassifiedExporter.ShouldExport(c, options)).GroupBy(UnclassifiedExporter.DedupKey))
        {
            if (!_loggedToday.Add(group.Key)) continue;
            var entry = _exporter.ToEntry(group.Key, group.ToList(), options);
            SafeFile.AppendLine(file, _exporter.SerializeLine(entry));
            written++;
        }
        if (written > 0) UnclassifiedExporter.EnsureAnalysisGuide(_directory);
        return written;
    }
}
