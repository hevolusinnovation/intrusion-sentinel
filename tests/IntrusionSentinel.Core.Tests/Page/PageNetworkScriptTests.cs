using System.Diagnostics;
using System.Text.RegularExpressions;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>page-network.sh (bash), the library of the page's list: sourced and run in a temporary folder that stands for
/// /etc/, and what package.sh and install.sh do with it. No root, no network.</summary>
public sealed class PageNetworkScriptTests
{
    [Fact]
    public void Sourcing_the_library_only_defines_its_functions_and_its_two_values()
    {
        if (NoBash()) return;
        var library = Library();
        var dir = Directory.CreateTempSubdirectory("xrc-page-network-");
        try
        {
            var empty = Directory.CreateDirectory(Path.Combine(dir.FullName, "cwd"));
            var run = Path.Combine(dir.FullName, "run.sh");
            // No program can be found, and every command the library runs while it is sourced is written down.
            File.WriteAllText(run,
                "set -uo pipefail\nset -T\nPATH=/nonexistent\nseen=()\n" +
                "trap 'if [[ \"${BASH_SOURCE[0]:-}\" == \"$LIB\" ]]; then seen+=(\"$BASH_COMMAND\"); fi' DEBUG\n" +
                "echo BEFORE\n. \"$LIB\"\nstatus=$?\necho AFTER\ntrap - DEBUG\n" +
                "echo \"status=$status\"\n" +
                "for c in ${seen[@]+\"${seen[@]}\"}; do printf 'ran:%s\\n' \"$c\"; done\n" +
                "declare -F\n" +
                "printf 'network=%s\\nfirst=%s\\n' \"$PAGE_NETWORK\" \"$DASHBOARD_FIRST_ALLOW\"\n");

            var result = Bash(run, empty.FullName, ("LIB", library));

            Assert.True(result.Exit == 0, result.Out + result.Error);
            Assert.Equal("", result.Error);
            var lines = result.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            // Nothing printed between the two marks.
            Assert.Equal(["BEFORE", "AFTER", "status=0"], lines[..3]);
            Assert.Empty(Directory.GetFileSystemEntries(empty.FullName));
            // The two assignments of fixed values, and no other command: no file read, nothing run.
            var ran = lines.Where(l => l.StartsWith("ran:", StringComparison.Ordinal)).Select(l => l["ran:".Length..]).ToArray();
            Assert.Equal(["DASHBOARD_FIRST_ALLOW", "PAGE_NETWORK"], ran.Select(c => c.Split('=')[0]).Order(StringComparer.Ordinal).ToArray());
            Assert.All(ran, c => Assert.DoesNotMatch(@"[$`<>]", c));
            Assert.Contains("network=/etc/intrusion-sentinel/page-network.env", lines);
            AssertInitialList(lines.Single(l => l.StartsWith("first=", StringComparison.Ordinal))["first=".Length..].Split(' '));
            var functions = lines.Where(l => l.StartsWith("declare -f ", StringComparison.Ordinal)).Select(l => l["declare -f ".Length..]).ToArray();
            foreach (var name in new[]
                     {
                         "valid_ipv4", "valid_ipv6", "dashboard_network_read", "dashboard_network_save", "dashboard_network_valid",
                         "dashboard_network_bad_line", "dashboard_words", "page_network_render", "page_network_restore", "page_network_commit",
                     })
                Assert.Contains(name, functions);
        }
        finally { dir.Delete(true); }
    }

    // The list given, then the entries of allow.conf and those of listed.conf, separated by spaces.
    [Theory]
    [InlineData("192.0.2.9 198.51.100.0/24", "127.0.0.1 ::1 192.0.2.9 198.51.100.0/24", "192.0.2.9 198.51.100.0/24")]
    [InlineData("127.0.0.1 ::1 203.0.113.10", "127.0.0.1 ::1 203.0.113.10", "203.0.113.10")]
    [InlineData("203.0.113.10 ::1 198.51.100.7 127.0.0.1", "127.0.0.1 ::1 203.0.113.10 198.51.100.7", "203.0.113.10 198.51.100.7")]
    [InlineData("::1", "127.0.0.1 ::1", "")]
    [InlineData("all", "127.0.0.1 ::1 all", "")]
    [InlineData("all 192.0.2.9", "127.0.0.1 ::1 all 192.0.2.9", "192.0.2.9")]
    public void The_two_nginx_files_are_written_from_the_list_given_with_the_machine_itself_first_and_once(
        string entries, string allowed, string listed)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Library("page_network_render \"$ENTRIES\"\npage_network_commit\n", entries);

        Assert.True(run.Exit == 0, run.Out + run.Error);
        var first = File.ReadAllLines(host.AllowConf)[0];
        Assert.StartsWith("#", first);
        Assert.Contains(host.Network, first);
        Assert.Contains("xrc-page", first);
        Assert.Equal(allowed.Split(' ').Select(a => $"allow {a};").ToArray(), Directives(host.AllowConf));
        Assert.Equal(listed.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(a => $"{a} 1;").ToArray(), Directives(host.ListedConf));
    }

    [Fact]
    public void The_nginx_files_follow_the_list_given_and_the_kept_file_is_left_as_it_was()
    {
        if (NoBash()) return;
        using var host = new Host();
        const string kept = "DASHBOARD_ALLOW=\"198.51.100.7\"\nDASHBOARD_PORT=8471\n";
        File.WriteAllText(host.Network, kept);

        var run = host.Library("page_network_render \"$ENTRIES\"\npage_network_commit\n", "192.0.2.44");

        Assert.True(run.Exit == 0, run.Out + run.Error);
        Assert.Equal(["allow 127.0.0.1;", "allow ::1;", "allow 192.0.2.44;"], Directives(host.AllowConf));
        Assert.Equal(kept, File.ReadAllText(host.Network));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Restore_puts_the_files_of_before_back_byte_for_byte(bool hadFiles)
    {
        if (NoBash()) return;
        using var host = new Host();
        // No new line at the end and a CRLF: a restore that rewrites the text would not give these bytes.
        var allow = "# of before\r\nallow 203.0.113.10;"u8.ToArray();
        var listed = "203.0.113.10 1;\r\n\n# end"u8.ToArray();
        if (hadFiles)
        {
            File.WriteAllBytes(host.AllowConf, allow);
            File.WriteAllBytes(host.ListedConf, listed);
        }

        var run = host.Library($"page_network_render \"$ENTRIES\"\ncat '{host.AllowConf}'\npage_network_restore\n", "192.0.2.44");

        Assert.True(run.Exit == 0, run.Out + run.Error);
        // The new list was in place before it was taken back.
        Assert.Contains("allow 192.0.2.44;", run.Out);
        if (hadFiles)
        {
            Assert.Equal(["allow.conf", "listed.conf"], host.NginxFiles());
            Assert.Equal(allow, File.ReadAllBytes(host.AllowConf));
            Assert.Equal(listed, File.ReadAllBytes(host.ListedConf));
        }
        else Assert.Empty(host.NginxFiles());
    }

    [Fact]
    public void Commit_keeps_the_new_files_and_leaves_nothing_beside_them()
    {
        if (NoBash()) return;
        using var host = new Host();
        File.WriteAllText(host.AllowConf, "allow 203.0.113.10;\n");
        File.WriteAllText(host.ListedConf, "203.0.113.10 1;\n");

        var run = host.Library("page_network_render \"$ENTRIES\"\npage_network_commit\n", "192.0.2.44");

        Assert.True(run.Exit == 0, run.Out + run.Error);
        Assert.Equal(["allow.conf", "listed.conf"], host.NginxFiles());
        Assert.Equal(["allow 127.0.0.1;", "allow ::1;", "allow 192.0.2.44;"], Directives(host.AllowConf));
        Assert.Equal(["192.0.2.44 1;"], Directives(host.ListedConf));
    }

    // A printf that fails when it writes into a file, as on a full disk: what it prints into a pipe is not touched.
    private const string NoFileCanBeWritten = "printf() { if [[ -f /dev/stdout ]]; then return 1; fi; builtin printf \"$@\"; }\n";

    // The same for the text of listed.conf only: its first line, or an entry of the table.
    private const string ListedCannotBeWritten =
        "printf() { if [[ -f /dev/stdout && ( \"$*\" == *'Written with allow.conf'* || \"$*\" == *' 1;'* ) ]]; then return 1; fi; " +
        "builtin printf \"$@\"; }\n";

    // The last entry of each list prints no line in the file that cannot be written.
    [Theory]
    [InlineData("203.0.113.10 127.0.0.1", false)]
    [InlineData("203.0.113.10 ::1", false)]
    [InlineData("203.0.113.10 all", true)]
    public void A_file_of_the_list_that_cannot_be_written_fails_the_render_also_when_the_last_entry_writes_nothing(
        string entries, bool listedOnly)
    {
        AssertRenderFails(listedOnly ? ListedCannotBeWritten : NoFileCanBeWritten, entries);
    }

    [Fact]
    public void A_list_that_the_render_cannot_read_fails_it_and_writes_nothing()
    {
        AssertRenderFails("read() { return 1; }\n", "192.0.2.44 198.51.100.7");
    }

    [Theory]
    [InlineData("203.0.113.10;")]
    [InlineData("host.example")]
    [InlineData("192.0.2.0/33")]
    public void The_render_itself_refuses_a_word_that_is_not_an_address_or_a_network(string word)
    {
        AssertRenderFails("", $"198.51.100.7 {word}");
    }

    // Each row: the program that fails, and on which of its calls.
    [Theory]
    [InlineData("mktemp() { return 1; }\n")]
    [InlineData("mktemp() { if [[ \"$*\" == *listed.conf* ]]; then return 1; fi; command mktemp \"$@\"; }\n")]
    [InlineData("cp() { return 1; }\n")]
    [InlineData("cp() { if [[ \"$*\" == *listed.conf* ]]; then return 1; fi; command cp \"$@\"; }\n")]
    // The second move into place, after allow.conf was already replaced; the moves of the restore are left to work.
    [InlineData("mv() { if [[ \"${@: -1}\" == */listed.conf && \"$*\" != *.before* ]]; then return 1; fi; command mv \"$@\"; }\n")]
    public void A_program_that_fails_during_the_render_leaves_the_two_files_as_they_were(string standIn)
    {
        AssertRenderFails(standIn, "192.0.2.44");
    }

    // The render, called as dashboard.sh calls it (with "||", so errexit is off inside), over two files of before.
    private static void AssertRenderFails(string standIn, string entries)
    {
        if (NoBash()) return;
        using var host = new Host();
        // No new line at the end and a CRLF: a file written again with the same words would not give these bytes.
        var allow = "# of before\r\nallow 203.0.113.10;"u8.ToArray();
        var listed = "203.0.113.10 1;\r\n\n# end"u8.ToArray();
        File.WriteAllBytes(host.AllowConf, allow);
        File.WriteAllBytes(host.ListedConf, listed);

        var run = host.Library(standIn + "page_network_render \"$ENTRIES\" || exit 1\n", entries);

        Assert.True(run.Exit == 1, $"exit {run.Exit}\n{run.Out}{run.Error}");
        Assert.Equal(["allow.conf", "listed.conf"], host.NginxFiles());
        Assert.Equal(allow, File.ReadAllBytes(host.AllowConf));
        Assert.Equal(listed, File.ReadAllBytes(host.ListedConf));
    }

    [Fact]
    public void The_package_carries_the_library()
    {
        var package = File.ReadAllText(RepoFile("deploy", "package.sh"));

        Assert.Matches(@"(?m)^cp [^\n]*""\$HERE/deploy/linux/page-network\.sh"" [^\n]*""\$DIST/""$", package);
    }

    [Fact]
    public void The_installer_sources_the_library_on_the_line_before_dashboard_sh()
    {
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));

        // Only a comment (the one for shellcheck) may stand between the two lines.
        Assert.Matches(@"\n\. ""\$HERE/page-network\.sh""\n(#[^\n]*\n)*\. ""\$HERE/dashboard\.sh""\n", install);
    }

    [Fact]
    public void The_installer_installs_the_library_for_xrc_page_also_without_the_page()
    {
        const string installed = "/usr/local/lib/intrusion-sentinel/page-network.sh";
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));

        // At the start of its line: no "--no-dashboard" condition holds it back.
        var line = Regex.Match(install, @"(?m)^install (-D )?-m 0644 ""\$HERE/page-network\.sh"" ""?" + Regex.Escape(installed) + @"""?$");
        Assert.True(line.Success, "install -m 0644 \"$HERE/page-network.sh\" " + installed);
        // The folder does not exist on a host today.
        if (!line.Value.Contains(" -D ", StringComparison.Ordinal))
            Assert.Matches(@"(?m)^install -d -m 0755 ""?/usr/local/lib/intrusion-sentinel""?$", install[..line.Index]);
        Assert.Matches(@"(?m)^managed_record [^\n]*" + Regex.Escape(installed), install);
        var page = install.IndexOf("\ninstall -m 0755 \"$HERE/xrc-page\" /usr/local/sbin/xrc-page\n", StringComparison.Ordinal);
        Assert.True(page > 0, "the line that installs xrc-page");
        var between = install[Math.Min(page + 1, line.Index)..Math.Max(page + 1, line.Index)];
        Assert.True(between.Count(c => c == '\n') <= 6, "beside the line that installs xrc-page");
    }

    // AC-011: a damaged kept list never opens the page wider.
    [Theory]
    // A line that cannot be read.
    [InlineData("DASHBOARD_ALLOW = \"203.0.113.10\"\n")]
    // A setting written twice.
    [InlineData("DASHBOARD_ALLOW=\"203.0.113.10\"\nDASHBOARD_ALLOW=\"203.0.113.10 198.51.100.0/24\"\n")]
    // A word that is not an address.
    [InlineData("DASHBOARD_ALLOW=\"203.0.113.10 host.example\"\n")]
    public void A_damaged_list_never_opens_the_page_wider(string damaged)
    {
        if (NoBash()) return;
        using var host = new Host();
        var first = host.Install("203.0.113.10");
        Assert.True(first.Exit == 0, first.Out + first.Error);
        var allow = File.ReadAllBytes(host.AllowConf);
        var listed = File.ReadAllBytes(host.ListedConf);
        var site = File.ReadAllBytes(host.Site);
        File.WriteAllText(host.Network, damaged);
        var kept = File.ReadAllBytes(host.Network);

        var run = host.Install();

        Assert.Equal(2, run.Exit);
        Assert.Contains(host.Network, run.Error);
        Assert.Equal(allow, File.ReadAllBytes(host.AllowConf));
        Assert.Equal(listed, File.ReadAllBytes(host.ListedConf));
        Assert.Equal(site, File.ReadAllBytes(host.Site));
        Assert.Equal(kept, File.ReadAllBytes(host.Network));
    }

    [Fact]
    public void With_no_kept_file_a_site_of_this_version_gives_the_initial_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        var first = host.Install("203.0.113.10");
        Assert.True(first.Exit == 0, first.Out + first.Error);
        File.Delete(host.Network);

        var run = host.Install();

        Assert.True(run.Exit == 0, run.Out + run.Error);
        AssertInitialList(Directives(host.AllowConf).Select(l => l["allow ".Length..].TrimEnd(';')).ToArray());
    }

    // Loopback, then the private ranges: the three IPv4 ranges are checked by the size of their network and not named, as
    // in DashboardScriptTests.
    private static void AssertInitialList(string[] list)
    {
        Assert.Equal(6, list.Length);
        Assert.Equal(["127.0.0.1", "::1"], list[..2]);
        Assert.Equal(["/8", "/12", "/16"], list[2..5].Select(a => a[a.IndexOf('/')..]).ToArray());
        Assert.Equal("fc00::/7", list[5]);
    }

    /// <summary>The lines of an nginx file that say something.</summary>
    private static string[] Directives(string file) => File.ReadAllLines(file).Select(l => l.Trim())
        .Where(l => l.Length > 0 && !l.StartsWith('#')).ToArray();

    private static bool NoBash() => OperatingSystem.IsWindows() || !File.Exists("/bin/bash");

    private static string Library() => RepoFile("deploy", "linux", "page-network.sh");

    private sealed record Run(int Exit, string Out, string Error);

    private static Run Bash(string script, string folder, params (string Name, string Value)[] environment)
    {
        var psi = new ProcessStartInfo("/bin/bash", [script])
            { RedirectStandardError = true, RedirectStandardOutput = true, WorkingDirectory = folder };
        foreach (var name in psi.Environment.Keys.Where(k => k.StartsWith("DASHBOARD_", StringComparison.Ordinal)).ToList())
            psi.Environment.Remove(name);
        foreach (var (name, value) in environment) psi.Environment[name] = value;
        using var p = Process.Start(psi)!;
        var errors = p.StandardError.ReadToEndAsync();
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return new Run(p.ExitCode, output, errors.Result);
    }

    /// <summary>A temporary folder that stands for /etc/: copies of the scripts whose /etc/ is there.</summary>
    private sealed class Host : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-page-network-");
        private readonly string _etc;

        public Host()
        {
            _etc = Path.Combine(_dir.FullName, "etc");
            foreach (var folder in new[] { "nginx/sentinel-dashboard", "nginx/sites-available", "nginx/sites-enabled", "intrusion-sentinel" })
                Directory.CreateDirectory(Path.Combine(_etc, folder));
        }

        private string NginxFolder => Path.Combine(_etc, "nginx", "sentinel-dashboard");
        public string AllowConf => Path.Combine(NginxFolder, "allow.conf");
        public string ListedConf => Path.Combine(NginxFolder, "listed.conf");
        public string Site => Path.Combine(_etc, "nginx", "sites-available", "sentinel-dashboard");
        public string Network => Path.Combine(_etc, "intrusion-sentinel", "page-network.env");

        public string[] NginxFiles() => Directory.GetFileSystemEntries(NginxFolder).Select(f => Path.GetFileName(f))
            .Order(StringComparer.Ordinal).ToArray();

        private string Copy(string name)
        {
            var copy = Path.Combine(_dir.FullName, name);
            // A lock file of the installer is in the temporary folder too. The site's include of the marker stays as written.
            var text = System.Text.RegularExpressions.Regex.Replace(File.ReadAllText(RepoFile("deploy", "linux", name)),
                "(?<!include )/(run|var/lock|var/lib)/", m => $"{_dir.FullName}/{m.Groups[1].Value}/");
            foreach (var folder in new[] { "run/lock", "var/lock", "var/lib/intrusion-sentinel" })
                Directory.CreateDirectory(Path.Combine(_dir.FullName, folder));
            File.WriteAllText(copy, text.Replace("/etc/", _etc + "/"));
            return copy;
        }

        /// <summary>The library's functions, called as a script with errexit on calls them.</summary>
        public Run Library(string body, string entries)
        {
            var run = Path.Combine(_dir.FullName, "run.sh");
            File.WriteAllText(run, "set -euo pipefail\n" + $". '{Copy("page-network.sh")}'\n" + body);
            return Bash(run, _dir.FullName, ("ENTRIES", entries));
        }

        /// <summary>The page's part of install.sh, with nginx and the other system programs replaced. A refusal of the
        /// check is seen as exit code 2.</summary>
        public Run Install(string? allow = null)
        {
            // The certificate and the page's key of an earlier run: nothing to generate.
            foreach (var file in new[] { "nginx/sentinel-dashboard/tls.crt", "nginx/sentinel-dashboard/key.conf", "intrusion-sentinel/dashboard.env" })
                if (!File.Exists(Path.Combine(_etc, file))) File.WriteAllText(Path.Combine(_etc, file), "");
            var run = Path.Combine(_dir.FullName, "run.sh");
            File.WriteAllText(run,
                "set -euo pipefail\n" +
                "nginx() { :; }\n" +
                "hostname() { if [[ \"${1:-}\" == -I ]]; then echo 192.0.2.10; else echo host.example; fi; }\n" +
                "systemctl() { :; }\nflock() { :; }\nchgrp() { :; }\nopenssl() { return 97; }\napt_install() { return 97; }\nfail2ban-client() { :; }\n" +
                "USER_NAME=nobody\n" +
                $". '{Copy("page-network.sh")}'\n. '{Copy("dashboard.sh")}'\n" +
                "dashboard_accounts() { :; }\ndashboard_jail() { :; }\n" +
                "dashboard_network_check || exit $(( $? + 1 ))\n" +
                "[[ 1 -eq 1 ]] && dashboard_setup\n");
            return Bash(run, _dir.FullName, allow is null ? [] : [("DASHBOARD_ALLOW", allow)]);
        }

        public void Dispose() => _dir.Delete(true);
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}
