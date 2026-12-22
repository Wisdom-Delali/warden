using Warden.Core.Storage.Scan;
using Xunit;

namespace Warden.Core.Tests;

public class PathRulesTests
{
    [Theory]
    [InlineData(@"C:\Users\a\file.txt", "Users", true)]
    [InlineData(@"C:\Users\a\file.txt", @"Users\a", true)]
    [InlineData(@"C:\Users\a\file.txt", @"a\Users", false)]
    [InlineData(@"C:\MyWindows\x", "Windows", false)]      // substring, not a segment
    [InlineData(@"C:\Windows\System32\x", @"Windows\System32", true)]
    [InlineData(@"C:/Windows/System32/x", @"Windows\System32", true)]
    [InlineData(@"C:\windows\system32\x", @"Windows\System32", true)]
    public void ContainsSegments_matches_whole_segments_only(string path, string segments, bool expected)
        => Assert.Equal(expected, PathRules.ContainsSegments(PathRules.Normalize(path), segments));

    [Theory]
    [InlineData(@"C:\a\b", @"C:\a", true)]
    [InlineData(@"C:\a", @"C:\a", true)]
    [InlineData(@"C:\ab", @"C:\a", false)]                 // prefix, not a parent
    [InlineData(@"C:\a\b", @"C:\b", false)]
    public void IsUnder_requires_a_folder_boundary(string path, string ancestor, bool expected)
        => Assert.Equal(expected, PathRules.IsUnder(PathRules.Normalize(path), PathRules.Normalize(ancestor)));

    [Fact]
    public void Normalize_strips_a_trailing_separator_but_keeps_the_drive_root()
    {
        Assert.Equal(@"C:\a", PathRules.Normalize(@"C:\a\"));
        Assert.Equal(@"C:\", PathRules.Normalize(@"C:\"));
    }
}

public class DeleteSafetyTests
{
    [Theory]
    [InlineData(@"C:\Windows\System32\kernel32.dll")]
    [InlineData(@"C:\Windows\WinSxS\big\thing.dll")]
    [InlineData(@"C:\Windows\explorer.exe")]
    [InlineData(@"C:\Program Files\App\data.bin")]
    [InlineData(@"C:\Program Files (x86)\App\data.bin")]
    [InlineData(@"C:\pagefile.sys")]
    [InlineData(@"D:\hiberfil.sys")]
    [InlineData(@"C:\$Recycle.Bin\S-1-5\thing")]
    [InlineData(@"C:\System Volume Information\x")]
    [InlineData(@"C:\Users\a\driver.sys")]
    public void Refuses_system_owned_paths(string path)
        => Assert.NotNull(DeleteSafety.CheckDelete(path));

    [Theory]
    [InlineData(@"C:\Users\a\Downloads\setup.exe")]
    [InlineData(@"C:\Users\a\AppData\Local\Temp\x.tmp")]
    [InlineData(@"C:\Users\a\Videos\holiday.mp4")]
    [InlineData(@"C:\Windows\Temp\leftover.tmp")]
    [InlineData(@"C:\Windows\SoftwareDistribution\Download\update.cab")]
    [InlineData(@"D:\projects\app\node_modules")]
    public void Allows_user_and_cache_paths(string path)
        => Assert.Null(DeleteSafety.CheckDelete(path));

    [Fact]
    public void Refuses_wardens_own_files()
    {
        var own = new[] { @"C:\Program Files\Warden", @"C:\Users\a\AppData\Local\Warden" };
        Assert.NotNull(DeleteSafety.CheckDelete(@"C:\Users\a\AppData\Local\Warden\seen-processes.json", own));
        Assert.Null(DeleteSafety.CheckDelete(@"C:\Users\a\AppData\Local\Other\seen.json", own));
    }

    [Fact]
    public void Refuses_a_drive_root()
        => Assert.NotNull(DeleteSafety.CheckDelete(@"C:\"));

    [Fact]
    public void Junk_is_safe_and_user_data_is_not()
    {
        Assert.Equal(DeleteRisk.Safe, DeleteSafety.RiskOf(StorageCategory.Cache));
        Assert.Equal(DeleteRisk.Safe, DeleteSafety.RiskOf(StorageCategory.Temporary));
        Assert.Equal(DeleteRisk.Review, DeleteSafety.RiskOf(StorageCategory.Installer));
        Assert.Equal(DeleteRisk.Caution, DeleteSafety.RiskOf(StorageCategory.Media));
        Assert.Equal(DeleteRisk.Caution, DeleteSafety.RiskOf(StorageCategory.VirtualDisk));
    }

    [Fact]
    public void Warns_about_virtual_machine_disks()
    {
        var vm = new FileFinding
        {
            Path = @"D:\VMs\dev.vhdx", Name = "dev.vhdx", Directory = @"D:\VMs",
            Bytes = 40L * 1024 * 1024 * 1024, Modified = DateTimeOffset.UtcNow, Accessed = DateTimeOffset.UtcNow,
            Category = StorageCategory.VirtualDisk,
        };
        Assert.Contains("virtual machine disk", DeleteSafety.WarnDelete(vm)!, StringComparison.OrdinalIgnoreCase);
    }
}

public class FileCategorizerTests
{
    [Theory]
    [InlineData(@"C:\Users\a\AppData\Local\Temp\abc.tmp", StorageCategory.Temporary)]
    [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Cache\f_00012a", StorageCategory.Cache)]
    [InlineData(@"C:\Users\a\AppData\Local\CrashDumps\app.exe.1234.dmp", StorageCategory.CrashDump)]
    [InlineData(@"C:\Windows\Minidump\010124-1234.dmp", StorageCategory.CrashDump)]
    [InlineData(@"C:\Users\a\Downloads\installer.msi", StorageCategory.Installer)]
    [InlineData(@"C:\Users\a\Downloads\setup.exe", StorageCategory.Installer)]
    [InlineData(@"C:\Windows\SoftwareDistribution\Download\x.cab", StorageCategory.WindowsUpdate)]
    [InlineData(@"C:\Windows.old\Users\a\x.txt", StorageCategory.WindowsUpdate)]
    [InlineData(@"D:\src\app\node_modules\pkg\index.js", StorageCategory.BuildOutput)]
    [InlineData(@"D:\VMs\win11.vhdx", StorageCategory.VirtualDisk)]
    [InlineData(@"C:\Users\a\Videos\clip.mkv", StorageCategory.Media)]
    [InlineData(@"C:\Users\a\Documents\report.pdf", StorageCategory.Document)]
    [InlineData(@"C:\Users\a\Documents\backup.zip", StorageCategory.Archive)]
    [InlineData(@"C:\Users\a\app.log", StorageCategory.Log)]
    [InlineData(@"C:\Users\a\Games\level.pak", StorageCategory.Unknown)]
    public void Categorizes_by_folder_then_extension(string path, StorageCategory expected)
        => Assert.Equal(expected, FileCategorizer.Categorize(path));

    [Fact]
    public void An_exe_outside_Downloads_is_not_an_installer()
        => Assert.NotEqual(StorageCategory.Installer, FileCategorizer.Categorize(@"C:\Tools\mytool.exe"));

    [Fact]
    public void Folder_evidence_beats_the_extension()
        // A .mp4 inside a browser cache is cached video, not the user's media library.
        => Assert.Equal(StorageCategory.Cache,
            FileCategorizer.Categorize(@"C:\Users\a\AppData\Local\Pkg\Cache\video.mp4"));
}

public class DiskScannerTests : IDisposable
{
    // Deliberately NOT under the system temp directory: that path contains a "Temp" (or
    // "tmp") segment, which would make the categorizer call every fixture file temporary and
    // quietly invalidate the size-threshold tests.
    private readonly string _root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WardenScanTests", Guid.NewGuid().ToString("N"));

    public DiskScannerTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private string Write(string relative, int bytes, byte fill = 0x41)
    {
        var path = Path.Combine(_root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, Enumerable.Repeat(fill, bytes).ToArray());
        return path;
    }

    private ScanOptions Options(long minFile = 1000, long minJunk = 100) => new()
    {
        Roots = new[] { _root },
        MinimumFileBytes = minFile,
        MinimumJunkBytes = minJunk,
        MinimumDuplicateBytes = 1,
        FindDuplicates = false,
    };

    [Fact]
    public void Reports_files_over_the_threshold_and_skips_the_rest()
    {
        Write("big.bin", 5000);
        Write("small.bin", 10);

        var result = new DiskScanner().Scan(Options());

        Assert.Contains(result.Findings, f => f.Name == "big.bin");
        Assert.DoesNotContain(result.Findings, f => f.Name == "small.bin");
        Assert.Equal(2, result.FilesScanned);
        Assert.Equal(5010, result.BytesScanned);
    }

    [Fact]
    public void Junk_is_reported_at_a_lower_size_than_ordinary_files()
    {
        Write(Path.Combine("Temp", "junk.tmp"), 500);
        Write("ordinary.dat", 500);

        var result = new DiskScanner().Scan(Options(minFile: 1000, minJunk: 100));

        Assert.Contains(result.Findings, f => f.Name == "junk.tmp");
        Assert.DoesNotContain(result.Findings, f => f.Name == "ordinary.dat");
    }

    [Fact]
    public void A_cache_folder_becomes_one_row_rather_than_its_contents()
    {
        for (int i = 0; i < 5; i++) Write(Path.Combine("app", "node_modules", $"f{i}.js"), 400);

        var result = new DiskScanner().Scan(Options());

        var folder = Assert.Single(result.Findings, f => f.IsDirectory);
        Assert.Equal("node_modules", folder.Name);
        Assert.Equal(2000, folder.Bytes);
        Assert.Equal(5, folder.FileCount);
        Assert.DoesNotContain(result.Findings, f => f.Name.StartsWith("f") && !f.IsDirectory);
    }

    [Fact]
    public void The_folder_tree_totals_the_whole_subtree()
    {
        Write(Path.Combine("a", "one.bin"), 1000);
        Write(Path.Combine("a", "b", "two.bin"), 2000);

        var result = new DiskScanner().Scan(Options());

        var root = Assert.Single(result.Tree!.Children);
        var a = Assert.Single(root.Children, c => c.Name == "a");
        Assert.Equal(3000, a.Bytes);
        Assert.Equal(1000, a.OwnBytes);
        Assert.Equal(2, a.FileCount);
    }

    [Fact]
    public void Excluded_folders_are_left_out_entirely()
    {
        Write(Path.Combine("keep", "x.bin"), 2000);
        Write(Path.Combine("skip", "y.bin"), 2000);

        var result = new DiskScanner().Scan(Options() with { Excluded = new[] { Path.Combine(_root, "skip") } });

        Assert.Contains(result.Findings, f => f.Name == "x.bin");
        Assert.DoesNotContain(result.Findings, f => f.Name == "y.bin");
    }

    [Fact]
    public void Findings_are_capped_and_the_biggest_survive()
    {
        for (int i = 1; i <= 30; i++) Write($"f{i:00}.bin", i * 1000);

        var result = new DiskScanner().Scan(Options() with { MaxFindings = 5 });

        Assert.True(result.Truncated);
        Assert.Equal(5, result.Findings.Count);
        Assert.Equal(30_000, result.Findings[0].Bytes);
        Assert.All(result.Findings, f => Assert.True(f.Bytes >= 26_000));
    }

    [Fact]
    public void A_missing_root_is_recorded_rather_than_thrown()
    {
        var result = new DiskScanner().Scan(Options() with { Roots = new[] { Path.Combine(_root, "nope") } });
        Assert.Single(result.Skipped);
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void Cancellation_stops_the_walk()
    {
        Write("big.bin", 5000);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => new DiskScanner().Scan(Options(), null, cts.Token));
    }

    [Fact]
    public void Identical_files_are_grouped_and_different_ones_are_not()
    {
        Write(Path.Combine("one", "copy.bin"), 4096, fill: 0x41);
        Write(Path.Combine("two", "copy.bin"), 4096, fill: 0x41);
        Write(Path.Combine("three", "other.bin"), 4096, fill: 0x42); // same size, different content

        var result = new DiskScanner().Scan(Options() with { FindDuplicates = true });

        var group = Assert.Single(result.Duplicates);
        Assert.Equal(2, group.Count);
        Assert.Equal(4096, group.BytesEach);
        Assert.Equal(4096, group.Reclaimable);   // one copy is kept
        Assert.All(group.Files, f => Assert.Equal("copy.bin", f.Name));
    }

    [Fact]
    public void Duplicates_are_found_below_the_large_file_threshold()
    {
        // A 2 KB file is far below a 1 MB listing floor, but two copies still waste 2 KB.
        Write(Path.Combine("a", "dup.bin"), 2048);
        Write(Path.Combine("b", "dup.bin"), 2048);

        var result = new DiskScanner().Scan(Options(minFile: 1_000_000, minJunk: 1_000_000)
            with { FindDuplicates = true, MinimumDuplicateBytes = 1024 });

        Assert.Empty(result.Findings);
        Assert.Single(result.Duplicates);
    }

    [Fact]
    public void Reclaimable_space_counts_junk_and_duplicate_copies_only()
    {
        Write(Path.Combine("Temp", "junk.tmp"), 1000);     // safe to delete
        Write("movie.mkv", 4000);                          // user data, not counted

        var result = new DiskScanner().Scan(Options());

        Assert.Equal(1000, result.ReclaimableBytes);
    }
}
