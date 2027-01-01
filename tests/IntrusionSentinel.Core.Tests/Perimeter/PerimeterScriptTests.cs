using System.Diagnostics;
using IntrusionSentinel.Core.Perimeter;
using IntrusionSentinel.Server.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Perimeter;

/// <summary>The Azure-only mode outside the server: <c>xrc-perimeter</c>, the units, the download of the places, the check.</summary>
public sealed class PerimeterScriptTests
{
    private static readonly string ScriptPath = RepoFile("deploy", "linux", "xrc-perimeter");
    private static readonly string Script = File.ReadAllText(ScriptPath);

    [Fact]
    public void The_script_is_valid_and_explains_itself()
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        using var p = Process.Start(new ProcessStartInfo("/bin/bash", ["-n", ScriptPath]) { RedirectStandardError = true })!;
        var errors = p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, errors);

        var lines = Script.Split('\n');
        Assert.StartsWith("set -euo pipefail", lines[21]);
        Assert.Contains("usage() { sed -n '2,21p' \"$0\"", Script);
        foreach (var command in new[] { "xrc-perimeter on", "xrc-perimeter off", "xrc-perimeter status" })
            Assert.Contains(command, string.Join('\n', lines[..21]));
    }

    [Fact]
    public void The_script_and_the_server_refuse_the_same_services()
    {
        var listed = Script.Split('\n').Single(l => l.StartsWith("REFUSED=", StringComparison.Ordinal))["REFUSED=".Length..].Trim('"');
        Assert.Equal(string.Join(", ", OutsideServices.All), listed);
    }

    [Fact]
    public void Only_ids_are_written_to_the_file_and_a_failed_start_puts_back_what_there_was()
    {
        var checkedAt = Script.IndexOf("--workspace is not the id of a workspace", StringComparison.Ordinal);
        var written = Script.IndexOf("echo \"Perimeter__AzureOnly=true\"", StringComparison.Ordinal);
        var undone = Script.IndexOf("put back what there was", StringComparison.Ordinal);

        Assert.True(checkedAt > 0 && written > checkedAt && undone > written, "checked, then written, then put back on a failed start");
        Assert.Contains("chgrp \"$USER_NAME\" \"$ENV_FILE\" && chmod 0640 \"$ENV_FILE\"", Script);
    }

    [Fact]
    public void The_mode_is_read_from_the_running_services_and_the_silent_watch_is_said_last()
    {
        Assert.Contains("unit_on \"$unit\" || failed=", Script);
        Assert.Contains("/proc/$pid/environ", Script);
        var owner = Script.IndexOf("owner and reputation of an address", StringComparison.Ordinal);
        var silent = Script.IndexOf("NOBODY WILL BE WARNED", StringComparison.Ordinal);
        Assert.True(owner > 0 && silent > owner);
        var check = File.ReadAllText(RepoFile("deploy", "linux", "xrc-check"));
        Assert.Contains("the settings say on, but this service runs without it", check);
        Assert.Contains("[[ $AZURE_ONLY -eq 0 ]] && grep -q '^Alerts__Telegram__BotToken=.'", check);
        Assert.Contains("Telegram non si usa", File.ReadAllText(RepoFile("deploy", "linux", "xrc-alerts")));
    }

    [Theory]
    [InlineData("intrusion-sentinel.service")]
    [InlineData("intrusion-sentinel-azure.service")]
    [InlineData("intrusion-sentinel-azure@.service")]
    public void Every_unit_of_the_toolkit_reads_the_mode(string unit) =>
        Assert.Contains("\nEnvironmentFile=-/etc/intrusion-sentinel/perimeter.env\n", File.ReadAllText(RepoFile("deploy", "linux", unit)));

    [Fact]
    public void In_the_mode_the_file_of_places_is_not_downloaded()
    {
        var geo = File.ReadAllText(RepoFile("deploy", "linux", "xrc-geo"));
        var refused = geo.IndexOf("azure-only mode: no download", StringComparison.Ordinal);
        var fetched = geo.IndexOf("\n    fetch city", StringComparison.Ordinal);
        Assert.True(refused > 0 && fetched > refused, "the mode is looked at before anything is fetched");
    }

    [Fact]
    public void The_package_and_the_install_carry_the_command()
    {
        Assert.Contains("deploy/linux/xrc-perimeter", File.ReadAllText(RepoFile("deploy", "package.sh")));
        Assert.Contains("install -m 0755 \"$HERE/xrc-perimeter\" /usr/local/sbin/xrc-perimeter", File.ReadAllText(RepoFile("deploy", "linux", "install.sh")));
    }

    [Fact]
    public void The_check_says_the_mode_and_where_the_alerts_go_and_never_a_secret()
    {
        string[] alerts = ["Alerts__Telegram__BotToken=123456:test-only-token", "Alerts__Telegram__ChatId=1", "Alerts__Teams__WorkflowUrl=test-only-address", "Alerts__Language=it"];
        const string refused = "telegram, rdap, crowdsec-cti, abuseipdb, greynoise, site-location, geo-download, abuse-report, release-runs";

        var on = AzureCommand.PerimeterLine(["# comment", "Perimeter__AzureOnly=true"], alerts);
        var off = AzureCommand.PerimeterLine([], alerts);

        Assert.Equal($"azure-only: on. Refused: {refused}. Alerts: teams", on);
        Assert.Equal("azure-only: off. Alerts: telegram, teams", off);
        Assert.Equal($"azure-only: on. Refused: {refused}. Alerts: none", AzureCommand.PerimeterLine(["Perimeter__AzureOnly=true"], alerts[..2]));
        Assert.Equal("azure-only: off. Alerts: none", AzureCommand.PerimeterLine(["Perimeter__AzureOnly=false"], ["Alerts__Teams__WorkflowUrl="]));
        // As systemd and the server read the setting: capitals and quotes are the same "on".
        Assert.StartsWith("azure-only: on.", AzureCommand.PerimeterLine(["Perimeter__AzureOnly=\"True\""], []));
        Assert.DoesNotContain("test-only", on + off);
    }

    [Fact]
    public void The_check_names_the_release_runs_as_refused_or_as_allowed_by_a_person()
    {
        var refused = AzureCommand.PerimeterLine(["Perimeter__AzureOnly=true"], []);
        var allowed = AzureCommand.PerimeterLine(["Perimeter__AzureOnly=true", "Perimeter__AllowReleaseScan=true"], []);

        Assert.Contains("abuse-report, release-runs.", refused, StringComparison.Ordinal);
        Assert.DoesNotContain("Allowed by a person", refused, StringComparison.Ordinal);
        Assert.Contains("Allowed by a person: release-runs (api.github.com)", allowed, StringComparison.Ordinal);
        Assert.Contains("abuse-report.", allowed, StringComparison.Ordinal);
        Assert.DoesNotContain("abuse-report, release-runs", allowed, StringComparison.Ordinal);
    }

    // The same spellings as the script's tests below: the server's line and the script must read a file alike.
    [Theory]
    [InlineData("Perimeter__AllowReleaseScan='true'")]
    [InlineData(" Perimeter__AllowReleaseScan=true")]
    [InlineData("PERIMETER__ALLOWRELEASESCAN=True")]
    [InlineData("Perimeter__AllowReleaseScan =true")]
    [InlineData("perimeter__allowreleasescan = 'TRUE'")]
    public void The_check_says_allowed_for_a_line_that_the_script_reads_as_allowed(string line)
    {
        var said = AzureCommand.PerimeterLine(["Perimeter__AzureOnly=true", line], []);

        Assert.Contains("Allowed by a person: release-runs (api.github.com)", said, StringComparison.Ordinal);
        Assert.DoesNotContain("abuse-report, release-runs", said, StringComparison.Ordinal);
    }

    // The script itself, run as it is but for the folder, the root check and the PATH; the commands of the system are stubs.
    private static (int Code, string Output) RunScript(string folder, params string[] arguments)
    {
        var copy = Script
            .Replace("if [[ $EUID -ne 0 ]]; then exec sudo -- \"$0\" \"$@\"; fi", "", StringComparison.Ordinal)
            .Replace("ETC_DIR=/etc/intrusion-sentinel\n", $"ETC_DIR='{folder}'\n", StringComparison.Ordinal)
            .Replace("export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n", """
                systemctl() { return 0; }
                chgrp() { return 0; }
                sleep() { return 0; }
                command -v mapfile >/dev/null 2>&1 || mapfile() { eval "${!#}=()"; }

                """, StringComparison.Ordinal);
        Assert.DoesNotContain("exec sudo", copy, StringComparison.Ordinal);
        Assert.Contains($"ETC_DIR='{folder}'", copy, StringComparison.Ordinal);
        var path = Path.Combine(folder, "xrc-perimeter");
        File.WriteAllText(path, copy);
        using var p = Process.Start(new ProcessStartInfo("/bin/bash", [path, .. arguments]) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        var error = p.StandardError.ReadToEndAsync();
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, output + error.Result);
    }

    [Fact]
    public void On_keeps_what_a_person_allowed()
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        var folder = Directory.CreateTempSubdirectory("xrc-perimeter-").FullName;
        try
        {
            var env = Path.Combine(folder, "perimeter.env");
            Assert.Equal(0, RunScript(folder, "on").Code);
            Assert.DoesNotContain("AllowReleaseScan", File.ReadAllText(env), StringComparison.Ordinal);
            Assert.Contains("release-runs", RunScript(folder, "status").Output, StringComparison.Ordinal);

            var allow = RunScript(folder, "allow", "release-scan");
            Assert.True(allow.Code == 0, allow.Output);
            Assert.Equal(0, RunScript(folder, "on").Code);

            Assert.Contains("Perimeter__AllowReleaseScan=true", File.ReadAllLines(env));
            Assert.Contains("Perimeter__AzureOnly=true", File.ReadAllLines(env));
            var status = RunScript(folder, "status").Output;
            Assert.Contains("Allowed by a person: release-runs (api.github.com)", status, StringComparison.Ordinal);
            Assert.DoesNotContain("abuse-report, release-runs", status, StringComparison.Ordinal);

            Assert.Equal(0, RunScript(folder, "deny", "release-scan").Code);
            Assert.DoesNotContain("AllowReleaseScan=true", File.ReadAllText(env), StringComparison.Ordinal);
            Assert.Contains("abuse-report, release-runs", RunScript(folder, "status").Output, StringComparison.Ordinal);
        }
        finally { Directory.Delete(folder, true); }
    }

    // Lines a person wrote by hand, each read by the server as "allowed": systemd strips quotes and leading spaces, and
    // the names of the server's settings ignore capitals.
    [Theory]
    [InlineData("Perimeter__AllowReleaseScan='true'")]
    [InlineData(" Perimeter__AllowReleaseScan=true")]
    [InlineData("PERIMETER__ALLOWRELEASESCAN=True")]
    [InlineData("Perimeter__AllowReleaseScan =true")]
    [InlineData("perimeter__allowreleasescan = 'TRUE'")]
    public void Status_says_allowed_for_a_line_that_the_server_reads_as_allowed(string line)
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        var folder = Directory.CreateTempSubdirectory("xrc-perimeter-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(folder, "perimeter.env"), $"Perimeter__AzureOnly=true\n{line}\n");

            var status = RunScript(folder, "status");

            Assert.True(status.Code == 0, status.Output);
            Assert.Contains("Allowed by a person: release-runs (api.github.com)", status.Output, StringComparison.Ordinal);
        }
        finally { Directory.Delete(folder, true); }
    }

    [Theory]
    [InlineData("Perimeter__AllowReleaseScan='true'")]
    [InlineData(" Perimeter__AllowReleaseScan=true")]
    [InlineData("PERIMETER__ALLOWRELEASESCAN=True")]
    [InlineData("Perimeter__AllowReleaseScan =true")]
    [InlineData("perimeter__allowreleasescan = 'TRUE'")]
    public void Deny_removes_the_allowance_however_it_was_written(string line)
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        var folder = Directory.CreateTempSubdirectory("xrc-perimeter-").FullName;
        try
        {
            var env = Path.Combine(folder, "perimeter.env");
            File.WriteAllText(env, $"Perimeter__AzureOnly=true\n{line}\n");

            var deny = RunScript(folder, "deny", "release-scan");

            Assert.True(deny.Code == 0, deny.Output);
            Assert.DoesNotContain("AllowReleaseScan", File.ReadAllText(env), StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Perimeter__AzureOnly=true", File.ReadAllLines(env));
            Assert.Contains("abuse-report, release-runs", RunScript(folder, "status").Output, StringComparison.Ordinal);
        }
        finally { Directory.Delete(folder, true); }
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
