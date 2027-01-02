using System.Diagnostics;
using System.Text.RegularExpressions;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary><c>xrc-page allow add|remove|list</c> (specification 019, user story 2) and the lock it shares with the
/// installer. Copies of the scripts whose folders are in a temporary one are run with stand-ins for nginx, systemctl,
/// flock, mv, mktemp and sed. No root, no network, no wait.</summary>
public sealed class PageAllowScriptTests
{
    // The first list, read from the library so that it is written in one place, and without the machine itself.
    private static readonly string[] First = Regex.Match(File.ReadAllText(RepoFile("deploy", "linux", "page-network.sh")),
        "(?m)^DASHBOARD_FIRST_ALLOW=\"([^\"]+)\"").Groups[1].Value.Split(' ');
    private static readonly string[] Networks = [.. First.Where(a => a is not ("127.0.0.1" or "::1"))];

    private const string Office = "203.0.113.10";
    private const string NotAnEntry = "is not an address or a network. Write one IPv4 or IPv6 address or network, such as 203.0.113.10 or 198.51.100.0/24. Nothing changed.";
    private const string Everyone = "would let the whole internet in: it is not accepted as a new entry. Nothing changed.";
    private const string NotInstalled = "xrc-page: the monitoring page is not installed on this machine (--no-dashboard). Nothing changed.";
    private const string FromContainer = "This list comes from the container's settings at every start: the change lasts until the next start. To keep it, change DASHBOARD_ALLOW in the container's settings.";

    private const string NotTaken = "lock: nginx has not taken the change of who may open the page, which may answer as before. To apply it: sudo nginx -t, then sudo xrc-page lock verify";

    // The output of "allow list" (contract). The port of this machine's page is 9443.
    private static string Listing(Host host, string port, int beyond, params string[] entries) =>
        "lock: the machine's own list decides\n" +
        $"port: {port}\n" +
        "always let in: this machine (127.0.0.1, ::1)\n" +
        string.Concat(entries.Select(e => e + "\n")) +
        $"{beyond} {(beyond == 1 ? "entry" : "entries")} beyond the default list. Kept in {host.Network}\n";

    // -------------------------------------------------------------------------------------------------------- list

    [Fact]
    public void List_shows_the_lock_the_port_the_machine_itself_each_entry_and_where_it_is_kept()
    {
        if (NoBash()) return;
        using var host = new Host();
        var before = host.Files();

        var run = host.Page("allow", "list");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(Listing(host, "9443", 1, [.. Networks, Office]), run.Out);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || IsReload(c));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public void List_counts_the_entries_beyond_the_default_list(int beyond)
    {
        if (NoBash()) return;
        using var host = new Host();
        string[] extra = [.. new[] { Office, "198.51.100.0/24" }.Take(beyond)];
        host.WriteNetwork([.. First, .. extra]);
        host.EditAllowConfByHand([.. First, .. extra]);

        var run = host.Page("allow", "list");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(Listing(host, "9443", beyond, [.. Networks, .. extra]), run.Out);
    }

    [Fact]
    public void With_no_kept_file_list_shows_the_first_list_and_writes_nothing()
    {
        if (NoBash()) return;
        using var host = new Host();
        File.Delete(host.Network);
        host.EditAllowConfByHand(First);

        var run = host.Page("allow", "list");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(Listing(host, "9443", 0, Networks), run.Out);
        Assert.False(File.Exists(host.Network), "list wrote the kept file");
    }

    // T057: what is listed is the kept file, and nginx reads allow.conf. The matching files are the tests above, which
    // pin the whole output.
    [Theory]
    [InlineData("only in allow.conf")]
    [InlineData("only in the kept file")]
    [InlineData("no allow.conf")]
    public void List_says_that_allow_conf_does_not_say_the_kept_list(string difference)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (difference == "only in allow.conf") host.EditAllowConfByHand([.. First, Office, "all"]);
        else if (difference == "only in the kept file") host.EditAllowConfByHand(First);
        else File.Delete(host.AllowConf);
        var before = host.Files();

        var run = host.Page("allow", "list");

        Assert.Contains("allow.conf", run.Output);
        Assert.Contains("install.sh", run.Output);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || IsReload(c));
    }

    // ------------------------------------------------------------------------------------------------ add, remove

    [Fact]
    public void Add_writes_the_kept_list_and_the_two_nginx_files_and_says_that_the_page_answers_it_now()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal("added 203.0.113.20. The page answers it now.\n" + Listing(host, "9443", 2, [.. Networks, Office, "203.0.113.20"]), run.Out);
        AssertInForce(host, [.. First, Office, "203.0.113.20"]);
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(host.Network));
        // FR-018: the comment of the kept file names the command.
        Assert.Contains("xrc-page allow", File.ReadLines(host.Network).First());
    }

    // The order of data-model.md: nginx -t, then the kept file, then the reload.
    [Fact]
    public void A_change_is_checked_by_nginx_then_kept_then_loaded()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        var calls = host.Calls;
        var check = calls.FindIndex(c => c.StartsWith("nginx -t", StringComparison.Ordinal));
        var kept = calls.FindIndex(c => c.StartsWith("mv ", StringComparison.Ordinal) && c.EndsWith("/page-network.env", StringComparison.Ordinal));
        var reload = calls.FindIndex(IsReload);
        Assert.True(check >= 0 && kept > check && reload > kept, string.Join('\n', calls));
        // nginx was asked with the new list in place.
        Assert.Contains("allow 203.0.113.20;", File.ReadAllText(host.SeenByNginx));
    }

    // Boundaries of PageList.entry (data-model.md): the shortest prefixes that are accepted, and each form.
    [Theory]
    [InlineData("198.51.100.0/24")]
    [InlineData("192.0.2.0/8")]
    [InlineData("2001:db8::42")]
    [InlineData("2001:db8::/16")]
    [InlineData("198.51.100.20/32")]
    [InlineData("2001:db8::1/128")]
    public void An_address_or_a_network_is_added_as_it_is_written(string entry)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", "add", entry);

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, [.. First, Office, entry]);
    }

    [Fact]
    public void Several_entries_are_added_at_once()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", "add", "203.0.113.20", "198.51.100.0/24");

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, [.. First, Office, "203.0.113.20", "198.51.100.0/24"]);
        Assert.EndsWith(Listing(host, "9443", 3, [.. Networks, Office, "203.0.113.20", "198.51.100.0/24"]), run.Out);
    }

    [Fact]
    public void Remove_takes_the_entry_out_of_the_kept_list_and_of_the_two_nginx_files()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", "remove", Office);

        Assert.True(run.Exit == 0, run.Output);
        Assert.StartsWith("removed " + Office, run.Out);
        Assert.EndsWith(Listing(host, "9443", 0, Networks), run.Out);
        AssertInForce(host, First);
        Assert.Contains(host.Calls, IsReload);
    }

    // An entry of the first list is a person's to take out, and to put back although it is a wide network (fc00::/7).
    [Fact]
    public void An_entry_of_the_first_list_can_be_removed_and_added_again()
    {
        if (NoBash()) return;
        using var host = new Host();

        var removed = host.Page("allow", "remove", "fc00::/7");
        Assert.True(removed.Exit == 0, removed.Output);
        AssertInForce(host, [.. First.Where(a => a != "fc00::/7"), Office]);

        var added = host.Page("allow", "add", "fc00::/7");

        Assert.True(added.Exit == 0, added.Output);
        AssertInForce(host, [.. First.Where(a => a != "fc00::/7"), Office, "fc00::/7"]);
    }

    [Theory]
    [InlineData("add", Office)]
    [InlineData("remove", "203.0.113.99")]
    public void What_is_already_there_or_not_there_is_said_in_one_line_and_changes_nothing(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host();
        var before = host.Files();

        var run = host.Page("allow", verb, entry);

        Assert.True(run.Exit == 0, run.Output);
        var line = Assert.Single(run.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        Assert.Contains(entry, line);
        Assert.DoesNotContain("added ", line);
        Assert.DoesNotContain("removed ", line);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, IsReload);
    }

    // The port of the kept file is read and written back; with no kept file it is the port of the page.
    [Theory]
    [InlineData("kept", "10443")]
    [InlineData("no file", "9443")]
    public void The_port_is_the_same_after_a_change(string file, string port)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (file == "kept") host.WriteNetwork([.. First, Office], port);
        else File.Delete(host.Network);

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(port, host.Kept().Port);
        string[] expected = file == "kept" ? [.. First, Office, "203.0.113.20"] : [.. First, "203.0.113.20"];
        AssertInForce(host, expected);
    }

    [Theory]
    [InlineData("list by a person")]
    [InlineData("list by the setup")]
    [InlineData("cloud")]
    public void Wherever_the_list_decides_add_changes_it(string record)
    {
        if (NoBash()) return;
        using var host = new Host();
        // "cloud" with no marker: chosen and not in force, so the machine's list decides.
        host.Choose(record);

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, [.. First, Office, "203.0.113.20"]);
    }

    [Fact]
    public void Remove_all_takes_away_the_word_all_that_an_older_version_kept()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteNetwork(["all", Office]);

        var run = host.Page("allow", "remove", "all");

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, [Office]);
        Assert.DoesNotContain("allow all;", File.ReadAllText(host.AllowConf));
    }

    // What is kept is not checked as what is newly given: a kept "all" stays beside a new address (FR-014).
    [Fact]
    public void A_kept_all_stays_when_an_address_is_added()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteNetwork(["all", Office]);

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, ["all", Office, "203.0.113.20"]);
    }

    // --------------------------------------------------------------------------------- the list that becomes empty

    // Each row: the list kept before, and what one run of remove takes out of it. Nothing a person gave is left.
    public static TheoryData<string, string> TheLastEntry() => new()
    {
        { Office, Office },
        { "127.0.0.1 ::1 " + Office, Office },
        { "all", "all" },
        { string.Join(' ', [.. First, Office]), string.Join(' ', [.. Networks, Office]) },
    };

    // An empty value would read as "no list", and the next install would put the private ranges back.
    [Theory]
    [MemberData(nameof(TheLastEntry))]
    public void Removing_the_last_entry_keeps_the_machine_itself_as_the_list(string kept, string removed)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteNetwork(kept.Split(' '));

        var run = host.Page(["allow", "remove", .. removed.Split(' ')]);

        Assert.True(run.Exit == 0, run.Output);
        AssertOnlyTheMachineItself(host);

        var list = host.Page("allow", "list");

        Assert.True(list.Exit == 0, list.Output);
        Assert.Contains("always let in: this machine (127.0.0.1, ::1)\n", list.Out);
        // No line of the output is an entry of the list.
        Assert.DoesNotContain(list.Out.Split('\n'), l => Regex.IsMatch(l.Trim(), @"^(all|[0-9A-Fa-f]*[.:][0-9A-Fa-f.:]*(/[0-9]+)?)$"));
    }

    [Fact]
    public void A_run_of_the_installer_after_the_last_entry_is_removed_brings_no_private_range_back()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteNetwork([Office]);
        var removed = host.Page("allow", "remove", Office);
        Assert.True(removed.Exit == 0, removed.Output);

        var run = host.Install();

        Assert.True(run.Exit == 0, run.Output);
        AssertOnlyTheMachineItself(host);
    }

    // The kept file, allow.conf and listed.conf say the same list: the machine itself, and nobody else.
    private static void AssertOnlyTheMachineItself(Host host)
    {
        Assert.Contains("DASHBOARD_ALLOW=\"127.0.0.1 ::1\"", File.ReadAllLines(host.Network));
        Assert.Equal("9443", host.Kept().Port);
        Assert.Equal(["allow 127.0.0.1;", "allow ::1;"], Directives(host.AllowConf));
        Assert.Empty(Directives(host.ListedConf));
    }

    // --------------------------------------------------------------------------------------------------- refused

    // FR-018.
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void The_machine_itself_is_not_removed(string self)
    {
        if (NoBash()) return;
        using var host = new Host();
        var before = host.Files();

        var run = host.Page("allow", "remove", Office, self);

        Assert.Equal(1, run.Exit);
        Assert.Contains($"xrc-page: this machine ({self}) is always let in and is not removed. Nothing changed.", run.Output);
        Assert.Equal(before, host.Files());
    }

    // AC-010: every form it names, and what PageList.entry of data-model.md refuses.
    public static TheoryData<string, bool> NotEntries()
    {
        var data = new TheoryData<string, bool>();
        foreach (var text in new[]
                 {
                     "203.0.113.20; allow all", "203.0.113.20;", "203.0.113.20\nallow all", "203.0.113.20\n198.51.100.7", "203.0.113.20\r",
                     "\"203.0.113.20\"", "203.0.113.20'", "host.example", "203.0.113.20 198.51.100.7", "203.0.113.20,198.51.100.7",
                     "192.0.2.300", "192.0.2.0/33", "2001:db8::/129", "203.0.113", "192.0.2.0/024", "allow", "", " ",
                 })
            data.Add(text, false);
        foreach (var text in new[] { "all", "192.0.2.0/0", "::/0", "192.0.2.0/1", "192.0.2.0/7", "2000::/3", "2001:db8::/15" })
            data.Add(text, true);
        return data;
    }

    [Theory]
    [MemberData(nameof(NotEntries))]
    public void What_is_not_an_address_or_a_network_writes_nothing(string text, bool everyone)
    {
        if (NoBash()) return;
        using var host = new Host();
        var before = host.Files();

        var run = host.Page("allow", "add", text);

        Assert.Equal(1, run.Exit);
        Assert.Contains(everyone ? Everyone : NotAnEntry, run.Output);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || IsReload(c));
    }

    [Theory]
    [InlineData("203.0.113.10; allow all", NotAnEntry)]
    [InlineData("all", Everyone)]
    public void The_refusal_names_the_text_and_says_what_to_write(string text, string said)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", "add", text);

        Assert.Contains($"xrc-page: '{text}' {said}\n", run.Output);
    }

    // All are checked first: one bad entry refuses them all.
    [Theory]
    [InlineData("add", "203.0.113.20", "host.example")]
    [InlineData("add", "host.example", "203.0.113.20")]
    [InlineData("add", "203.0.113.20", "all")]
    [InlineData("remove", "203.0.113.10", "host.example")]
    [InlineData("remove", "203.0.113.10; allow all", "203.0.113.10")]
    public void One_bad_entry_refuses_them_all(string verb, string first, string second)
    {
        if (NoBash()) return;
        using var host = new Host();
        var before = host.Files();

        var run = host.Page("allow", verb, first, second);

        Assert.Equal(1, run.Exit);
        Assert.Matches("is not an address or a network|would let the whole internet in", run.Output);
        Assert.Equal(before, host.Files());
    }

    [Fact]
    public void The_text_a_person_gave_is_repeated_cut_to_60_characters()
    {
        if (NoBash()) return;
        using var host = new Host();
        var text = "host-" + new string('a', 55) + new string('b', 30);

        var run = host.Page("allow", "add", text);

        Assert.Equal(1, run.Exit);
        Assert.Contains($"'{text[..60]}' is not an address or a network.", run.Output);
        Assert.DoesNotContain("ab", run.Output.Replace("about", "", StringComparison.Ordinal));
    }

    [Fact]
    public void The_text_a_person_gave_is_repeated_in_printable_ASCII_only()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", "add", "host\u001b[31m\u0007\u00e9.example");

        Assert.Equal(1, run.Exit);
        Assert.Contains("is not an address or a network.", run.Output);
        Assert.All(run.Output, c => Assert.True(c == '\n' || c is >= ' ' and <= '~', $"character {(int)c} in: {run.Output}"));
    }

    // ------------------------------------------------------------------------------------------ the page is not there

    [Theory]
    [InlineData("add", true)]
    [InlineData("add", false)]
    [InlineData("remove", true)]
    [InlineData("list", true)]
    [InlineData("list", false)]
    public void With_no_monitoring_page_installed_it_is_said_and_nothing_is_written(string verb, bool kept)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.NoDashboard();
        if (!kept) File.Delete(host.Network);
        var before = host.Files();

        var run = host.Page(verb == "list" ? ["allow", verb] : ["allow", verb, Office]);

        Assert.Equal(1, run.Exit);
        Assert.Contains(NotInstalled + "\n", run.Output);
        Assert.Equal(before, host.Files());
    }

    // ------------------------------------------------------------------------------------------------ the container

    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void In_a_container_whose_settings_give_the_list_a_change_says_that_it_lasts_until_the_next_start(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host { Container = true };
        host.Start(allow: Office);

        var run = host.Page("allow", verb, entry);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(FromContainer + "\n", run.Output);
    }

    // The settings gave a list at an earlier start and give none now: the change is kept.
    [Theory]
    [InlineData(null)]
    [InlineData(Office)]
    public void In_a_container_whose_settings_give_no_list_a_change_says_nothing_of_the_next_start(string? earlier)
    {
        if (NoBash()) return;
        using var host = new Host { Container = true };
        if (earlier is not null) host.Start(allow: earlier);
        host.Start(allow: null);

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        Assert.DoesNotContain("container's settings", run.Output);
    }

    // ------------------------------------------------------------------------------------------- the damaged list

    // Each text is the fourth line of the file.
    [Theory]
    [InlineData("add", "only the office")]
    [InlineData("add", "DASHBOARD_ALLOW=\"198.51.100.7\"")]
    [InlineData("add", "DASHBOARD_PORT=9443")]
    [InlineData("remove", "DASHBOARD_ALLOW = \"198.51.100.7\"")]
    [InlineData("remove", "DASHBOARD_ALLOW=\"198.51.100.7\"")]
    public void A_kept_file_with_a_line_that_cannot_be_read_changes_nothing_and_names_the_line(string verb, string line)
    {
        if (NoBash()) return;
        using var host = new Host();
        File.WriteAllText(host.Network, $"# the office\nDASHBOARD_PORT=9443\nDASHBOARD_ALLOW=\"{Office}\"\n{line}\n");
        var before = host.Files();

        var run = host.Page("allow", verb, Office);

        Assert.Equal(1, run.Exit);
        Assert.Contains(BadLine(host, 4), run.Output);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, IsReload);
    }

    [Theory]
    [InlineData("add")]
    [InlineData("remove")]
    public void A_kept_file_with_a_word_that_is_not_an_address_changes_nothing_and_names_the_word(string verb)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteNetwork([Office, "host.example"]);
        var before = host.Files();

        var run = host.Page("allow", verb, Office);

        Assert.Equal(1, run.Exit);
        Assert.Contains("'host.example'", run.Output);
        Assert.Contains(host.Network, run.Output);
        Assert.Contains("Nothing changed.", run.Output);
        Assert.Equal(before, host.Files());
    }

    // The list nginx has in force is shown, not a reading of the damaged file.
    [Fact]
    public void List_over_a_damaged_file_names_the_line_and_shows_what_nginx_has_in_force()
    {
        if (NoBash()) return;
        using var host = new Host();
        File.WriteAllText(host.Network, $"# the office\nDASHBOARD_PORT=9443\nDASHBOARD_ALLOW=\"{Office}\"\nonly the office\n");
        File.WriteAllText(host.AllowConf, "# of the installer\nallow 127.0.0.1;\nallow ::1;\nallow 198.51.100.99;\n");
        var before = host.Files();

        var run = host.Page("allow", "list");

        Assert.Equal(1, run.Exit);
        Assert.Contains(BadLine(host, 4), run.Output);
        Assert.Contains("198.51.100.99", run.Output);
        Assert.DoesNotContain(Office, run.Output);
        Assert.Equal(before, host.Files());
    }

    private static string BadLine(Host host, int number) =>
        $"xrc-page: {host.Network}: line {number} cannot be read. Write each setting once, on one line: DASHBOARD_ALLOW=\"address address\". Correct the file, or give the whole list to the installer. Nothing changed.";

    // ------------------------------------------------------------------------------------ a step that fails (FR-015)

    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void When_nginx_refuses_the_new_list_the_one_of_before_stays_and_its_last_line_is_said(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host { NginxRefuses = true };
        var before = host.Files();

        var run = host.Page("allow", verb, entry);

        Assert.Equal(1, run.Exit);
        var line = Assert.Single(run.Output.Split('\n'), l => l.StartsWith(
            "xrc-page: nginx refuses the new list: the list of before is in force. nginx said: ", StringComparison.Ordinal));
        // nginx says the reason first and "test failed" last: the last [emerg] line is the reason.
        Assert.Contains("refused by the stand-in", line);
        Assert.DoesNotContain("an earlier line", run.Output);
        Assert.DoesNotContain("test failed", run.Output);
        // Letters, digits and plain punctuation only.
        Assert.DoesNotContain(run.Output, c => c != '\n' && c is < ' ' or > '~');
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, IsReload);
        Assert.NotEqual(File.ReadAllText(host.AllowConf), File.ReadAllText(host.SeenByNginx));
    }

    [Fact]
    public void With_no_emerg_line_the_last_line_of_nginx_is_said()
    {
        if (NoBash()) return;
        using var host = new Host { NginxRefuses = true, NginxSaysNoEmerg = true };

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.Equal(1, run.Exit);
        var line = Assert.Single(run.Output.Split('\n'), l => l.StartsWith("xrc-page: nginx refuses the new list", StringComparison.Ordinal));
        Assert.Contains("test failed", line);
        Assert.DoesNotContain("an earlier line", run.Output);
    }

    [Theory]
    [InlineData("add", "203.0.113.20", "mv")]
    [InlineData("add", "203.0.113.20", "mktemp")]
    [InlineData("remove", Office, "mv")]
    [InlineData("remove", Office, "mktemp")]
    public void When_the_kept_file_cannot_be_written_the_list_of_before_stays(string verb, string entry, string failing)
    {
        if (NoBash()) return;
        using var host = new Host { KeptFails = failing };
        var before = host.Files();

        var run = host.Page("allow", verb, entry);

        Assert.Equal(1, run.Exit);
        // The change went as far as the write of the kept file.
        Assert.Contains(host.Calls, c => c.StartsWith("nginx -t", StringComparison.Ordinal));
        Assert.Contains("page-network.env", run.Output);
        Assert.DoesNotContain("answers it now", run.Output);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, IsReload);
    }

    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void When_the_reload_fails_the_kept_file_and_the_two_nginx_files_are_as_before(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host { NginxReloadFails = true };
        var before = host.Files();

        var run = host.Page("allow", verb, entry);

        Assert.Equal(1, run.Exit);
        Assert.Contains(host.Calls, IsReload);
        Assert.DoesNotContain("answers it now", run.Output);
        Assert.Equal(before, host.Files());
        // A running nginx may have read the new files: marked and said (contract, "The mark").
        Assert.True(File.Exists(host.Pending), "no pending mark:\n" + run.Output);
        Assert.Contains(NotTaken + "\n", run.Output);
    }

    // ------------------------------------------------------------------- the mark: nginx may not have what is on disk

    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void The_mark_is_there_from_before_the_render_until_nginx_has_taken_the_list(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", verb, entry);

        Assert.True(run.Exit == 0, run.Output);
        AssertMarked(host);
        Assert.False(File.Exists(host.Pending), "the mark stayed after a confirmed reload");
    }

    [Theory]
    [InlineData(true, null)]
    [InlineData(false, "mv")]
    public void The_mark_goes_when_everything_was_put_back_before_any_reload(bool refused, string? failing)
    {
        if (NoBash()) return;
        using var host = new Host { NginxRefuses = refused, KeptFails = failing };
        var before = host.Files();

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.Equal(1, run.Exit);
        Assert.Equal(before, host.Files());
        AssertMarked(host);
        Assert.False(File.Exists(host.Pending), "a mark with everything as before:\n" + run.Output);
    }

    [Fact]
    public void The_mark_stays_when_the_files_of_before_could_not_be_put_back()
    {
        if (NoBash()) return;
        using var host = new Host { NginxRefuses = true, RestoreFails = true };

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.Equal(1, run.Exit);
        Assert.Contains("allow 203.0.113.20;", File.ReadAllText(host.AllowConf));
        Assert.True(File.Exists(host.Pending), "no mark, and allow.conf is not the one of before:\n" + run.Output);
    }

    // T057: two failures in one run. Nothing may say that the files hold the list of before.
    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void After_a_reload_not_confirmed_and_a_restore_that_fails_it_is_said_that_allow_conf_may_hold_the_new_list(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host { NginxReloadFails = true, RestoreFails = true };
        var before = File.ReadAllText(host.AllowConf);

        var run = host.Page("allow", verb, entry);

        Assert.Equal(1, run.Exit);
        Assert.NotEqual(before, File.ReadAllText(host.AllowConf));
        Assert.True(File.Exists(host.Pending), "no mark, and allow.conf is not the one of before:\n" + run.Output);
        Assert.Contains("did not confirm the reload", run.Output);
        Assert.DoesNotContain("is put back in the files", run.Output);
        Assert.DoesNotContain("the list of before is in force", run.Output);
        Assert.Contains("allow.conf may hold the new list", run.Output);
    }

    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void After_a_list_nginx_refuses_and_a_restore_that_fails_it_is_said_that_allow_conf_may_hold_the_new_list(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host { NginxRefuses = true, RestoreFails = true };
        var before = File.ReadAllText(host.AllowConf);

        var run = host.Page("allow", verb, entry);

        Assert.Equal(1, run.Exit);
        Assert.NotEqual(before, File.ReadAllText(host.AllowConf));
        Assert.True(File.Exists(host.Pending), "no mark, and allow.conf is not the one of before:\n" + run.Output);
        Assert.Contains("nginx refuses the new list", run.Output);
        Assert.Contains("refused by the stand-in", run.Output);
        Assert.Contains("allow.conf may hold the new list", run.Output);
    }

    // T057: the advice, followed to its end, leaves the kept file and allow.conf saying one list.
    [Theory]
    [InlineData("render", "add", "203.0.113.20")]
    [InlineData("render", "remove", Office)]
    [InlineData("kept file", "add", "203.0.113.20")]
    [InlineData("kept file", "remove", Office)]
    [InlineData("reload", "add", "203.0.113.20")]
    [InlineData("reload", "remove", Office)]
    public void The_advice_after_a_restore_that_fails_ends_with_the_command_again_and_following_it_brings_the_two_files_into_line(
        string failure, string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host
        {
            RestoreFails = true,
            ListedMoveFails = failure == "render",
            KeptFails = failure == "kept file" ? "mv" : null,
            NginxReloadFails = failure == "reload",
        };
        var failed = host.Page("allow", verb, entry);
        Assert.Equal(1, failed.Exit);

        // The disk and nginx work again, and the person follows what was printed: nginx -t, lock verify, the command.
        host.RestoreFails = host.ListedMoveFails = host.NginxReloadFails = false;
        host.KeptFails = null;
        var verified = host.Page("lock", "verify");
        Assert.True(verified.Exit == 0, verified.Output);
        var again = host.Page("allow", verb, entry);

        Assert.True(again.Exit == 0, again.Output);
        AssertInForce(host, verb == "add" ? [.. First, Office, entry] : First);
        Assert.Matches(@"allow\.conf may hold the new list\b.*sudo nginx -t\b.*sudo xrc-page lock verify\b.*\bagain\b", failed.Output);
    }

    // Killed once the kept file has the new list and before nginx took it: the next run must not answer "nothing to do".
    [Fact]
    public void A_run_killed_at_the_reload_is_said_by_the_next_one()
    {
        if (NoBash()) return;
        using var host = new Host { NginxReloadKills = true };

        var killed = host.Page("allow", "remove", Office);
        Assert.NotEqual(0, killed.Exit);
        host.NginxReloadKills = false;
        var next = host.Page("allow", "remove", Office);

        Assert.Equal(1, next.Exit);
        Assert.Contains(NotTaken + "\n", next.Output);
        Assert.DoesNotContain("nothing to remove", next.Output);
    }

    // The kept file changed by hand, or a run that stopped: nothing to change in the list, but nginx has another one.
    [Theory]
    [InlineData("remove", "203.0.113.99", "allow 198.51.100.99;")]
    [InlineData("remove", "203.0.113.99", "")]
    [InlineData("add", Office, "allow 198.51.100.99;")]
    [InlineData("add", Office, "")]
    public void A_run_that_changes_nothing_applies_the_kept_list_when_allow_conf_differs(string verb, string entry, string extra)
    {
        if (NoBash()) return;
        using var host = new Host();
        // One address more than the kept list, or one less.
        string[] listed = extra.Length > 0 ? [.. Networks, Office] : [.. Networks];
        File.WriteAllText(host.AllowConf, "allow 127.0.0.1;\nallow ::1;\n" + string.Concat(listed.Select(a => $"allow {a};\n")) + extra + "\n");

        var run = host.Page("allow", verb, entry);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(verb == "add" ? $"{entry} is already in the list" : $"{entry} is not in the list", run.Output);
        AssertInForce(host, [.. First, Office]);
        Assert.Equal("9443", host.Kept().Port);
        var calls = host.Calls;
        var check = calls.FindIndex(c => c.StartsWith("nginx -t", StringComparison.Ordinal));
        Assert.True(check >= 0 && calls.FindIndex(IsReload) > check, "checked, then loaded:\n" + string.Join('\n', calls));
        Assert.False(File.Exists(host.Pending), "the mark stayed");
    }

    // ------------------------------------------------------------------------------------- the lock file and the list

    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void A_lock_file_that_cannot_be_opened_is_said_as_that_and_not_as_another_run(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.LockFileCannotBeOpened();
        var before = host.Files();

        var run = host.Page("allow", verb, entry);

        Assert.Equal(1, run.Exit);
        Assert.DoesNotContain("another run is changing", run.Output);
        var line = Assert.Single(run.Output.Split('\n'), l => l.StartsWith("xrc-page: ", StringComparison.Ordinal));
        Assert.Contains("page-network.lock", line);
        Assert.Contains("Nothing changed.", line);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || IsReload(c));
    }

    [Fact]
    public void The_installer_says_that_the_lock_file_cannot_be_opened_and_not_that_another_run_holds_it()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.LockFileCannotBeOpened();
        var before = host.Files();

        var run = host.Install(allow: "192.0.2.44");

        Assert.NotEqual(0, run.Exit);
        Assert.DoesNotContain("another run is changing", run.Output);
        Assert.Contains(run.Output.Split('\n'), l => l.StartsWith("dashboard: ", StringComparison.Ordinal) && l.Contains("page-network.lock", StringComparison.Ordinal));
        Assert.Equal(before, host.Files());
    }

    // GNU sed ends with 2 on a file that is not there, which the contract keeps for usage: the stand-in does the same.
    [Fact]
    public void List_over_a_damaged_file_with_no_allow_conf_ends_with_1_and_no_error_of_sed()
    {
        if (NoBash()) return;
        using var host = new Host();
        File.WriteAllText(host.Network, $"# the office\nDASHBOARD_PORT=9443\nDASHBOARD_ALLOW=\"{Office}\"\nonly the office\n");
        File.Delete(host.AllowConf);
        var before = host.Files();

        var run = host.Page("allow", "list");

        Assert.Equal(1, run.Exit);
        Assert.Contains(BadLine(host, 4), run.Output);
        Assert.DoesNotContain("sed:", run.Output);
        Assert.DoesNotContain("No such file", run.Output);
        Assert.Equal(before, host.Files());
    }

    // ---------------------------------------------------------------------------- a site that does not read allow.conf

    // The site of this machine is one that does not include allow.conf: what the command writes there would change
    // nothing of who the page lets in, so it refuses (contract).
    [Theory]
    [InlineData("inline, kept file", "list")]
    [InlineData("inline, kept file", "add")]
    [InlineData("inline, kept file", "remove")]
    [InlineData("inline, no kept file", "list")]
    [InlineData("inline, no kept file", "add")]
    [InlineData("inline, no kept file", "remove")]
    [InlineData("include in a comment", "list")]
    [InlineData("include in a comment", "add")]
    [InlineData("include in a comment", "remove")]
    [InlineData("inline in sites-enabled", "list")]
    [InlineData("inline in sites-enabled", "add")]
    [InlineData("inline in sites-enabled", "remove")]
    [InlineData("inline in conf.d", "list")]
    [InlineData("inline in conf.d", "add")]
    [InlineData("inline in conf.d", "remove")]
    [InlineData("include with two spaces", "list")]
    [InlineData("include with two spaces", "add")]
    [InlineData("include with two spaces", "remove")]
    public void On_a_site_that_does_not_include_allow_conf_the_command_refuses_and_says_to_run_the_installer(string site, string verb)
    {
        if (NoBash()) return;
        using var host = new Host();
        switch (site)
        {
            case "inline, kept file": host.OldSite(); break;
            case "inline, no kept file": host.OldSite(); File.Delete(host.Network); break;
            case "include in a comment": host.SiteWithTheIncludeCommented(); break;
            case "inline in sites-enabled": host.OldSiteInSitesEnabled(); break;
            case "inline in conf.d": host.OldSiteInConfD(); break;
            case "include with two spaces": host.SiteWithTwoSpacesInTheInclude(); break;
            default: throw new ArgumentOutOfRangeException(nameof(site), site, null);
        }
        var before = host.Files();

        var run = host.Page(verb switch
        {
            "list" => ["allow", "list"],
            "add" => ["allow", "add", "203.0.113.20"],
            _ => ["allow", "remove", Office],
        });

        Assert.True(run.Exit == 1, $"exit {run.Exit}:\n{run.Output}");
        Assert.Contains("install.sh", run.Output);
        Assert.Contains("--no-dashboard", run.Output);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || IsReload(c));
        // Refused before anything: also before the lock of a change.
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("flock ", StringComparison.Ordinal));
    }

    // T052: what is seen cannot tell an older site from a line changed by hand, so neither is said as the fact.
    [Theory]
    [InlineData("inline", "list")]
    [InlineData("inline", "add")]
    [InlineData("include in a comment", "add")]
    [InlineData("include with two spaces", "list")]
    [InlineData("include with two spaces", "add")]
    public void The_refusal_of_allow_says_an_older_version_or_a_line_changed_by_hand(string site, string verb)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (site == "inline") host.OldSite();
        else if (site == "include in a comment") host.SiteWithTheIncludeCommented();
        else host.SiteWithTwoSpacesInTheInclude();
        var before = host.Files();

        var run = verb == "list" ? host.Page("allow", "list") : host.Page("allow", "add", "203.0.113.20");

        Assert.Equal(1, run.Exit);
        Assert.Contains("by hand", run.Output);
        Assert.All(run.Output.Split('\n').Where(l => l.Contains("older version", StringComparison.Ordinal)),
            l => Assert.Contains("by hand", l));
        Assert.Contains("install.sh", run.Output);
        Assert.Contains("--no-dashboard", run.Output);
        Assert.Equal(before, host.Files());
    }

    [Fact]
    public void An_include_of_allow_conf_with_a_comment_after_it_counts()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SiteWithACommentAfterTheInclude();

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, [.. First, Office, "203.0.113.20"]);
    }

    // With no kept file the port is the one of the site nginx has (T044).
    [Fact]
    public void With_no_kept_file_the_port_is_the_one_of_the_site_in_use()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SiteInSitesEnabledOnItsOwnPort("10443");
        File.Delete(host.Network);

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal("10443", host.Kept().Port);
        Assert.Contains("port: 10443\n", run.Out);
    }

    // The file of sites-enabled is the one nginx has: its include counts, whatever sites-available still holds.
    [Fact]
    public void A_site_of_sites_enabled_that_includes_allow_conf_is_the_one_read()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.NewSiteInSitesEnabledOverAnOldOne();

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, [.. First, Office, "203.0.113.20"]);
    }

    // ------------------------------------------------------------------------------------------- the lock (T017)

    // One flock, held from the render to the commit or the restore: no unlock before the last file is in its place.
    private static void AssertLockedOverTheChange(Host host)
    {
        var calls = host.Calls;
        var locked = calls.FindIndex(c => c.StartsWith("flock ", StringComparison.Ordinal));
        var render = calls.FindIndex(c => c.StartsWith("mv ", StringComparison.Ordinal) && c.EndsWith("/allow.conf", StringComparison.Ordinal));
        var check = calls.FindIndex(c => c.StartsWith("nginx -t", StringComparison.Ordinal));
        var last = calls.FindLastIndex(c => c.StartsWith("mv ", StringComparison.Ordinal) || c.StartsWith("nginx -t", StringComparison.Ordinal));
        var unlocked = calls.FindIndex(c => Regex.IsMatch(c, @"^flock .*(-u\b|--unlock)"));
        var log = string.Join('\n', calls);
        Assert.True(locked >= 0 && render > locked && check > locked, "locked before the render:\n" + log);
        Assert.True(unlocked < 0 || unlocked > last, "unlocked before the change was decided:\n" + log);
        // Closing the descriptor releases the lock too: each mv, nginx and systemctl asks whether it is still open.
        var held = host.Held;
        var probes = string.Join('\n', held);
        Assert.Contains(held, l => l.Contains(" mv ", StringComparison.Ordinal) && l.EndsWith("/allow.conf", StringComparison.Ordinal));
        Assert.Contains(held, l => l.Contains(" nginx -t", StringComparison.Ordinal));
        Assert.True(held.All(l => l.StartsWith("yes ", StringComparison.Ordinal)), "the lock was released before the change was decided:\n" + probes);
    }

    [Theory]
    [InlineData("add", "203.0.113.20", false)]
    [InlineData("remove", Office, false)]
    [InlineData("add", "203.0.113.20", true)]
    public void The_command_holds_the_lock_from_the_render_to_the_commit_or_the_restore(string verb, string entry, bool refused)
    {
        if (NoBash()) return;
        using var host = new Host { NginxRefuses = refused };

        var run = host.Page("allow", verb, entry);

        Assert.True(run.Exit == (refused ? 1 : 0), run.Output);
        AssertLockedOverTheChange(host);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_installer_holds_the_lock_from_the_render_to_the_commit_or_the_restore(bool refused)
    {
        if (NoBash()) return;
        using var host = new Host { NginxRefuses = refused };

        var run = host.Install(allow: "192.0.2.44");

        Assert.True(run.Exit == (refused ? 1 : 0), run.Output);
        AssertLockedOverTheChange(host);
    }

    [Fact]
    public void The_installer_and_the_command_lock_the_same_file()
    {
        if (NoBash()) return;
        using var host = new Host();

        var install = host.Install(allow: "192.0.2.44");
        Assert.True(install.Exit == 0, install.Output);
        var installer = Locked(host);
        host.ForgetCalls();
        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(installer, Locked(host));

        static string Locked(Host host)
        {
            var call = host.Calls.FirstOrDefault(c => c.StartsWith("flock ", StringComparison.Ordinal));
            Assert.True(call is not null, "no flock:\n" + string.Join('\n', host.Calls));
            var file = call[(call.LastIndexOf(" on ", StringComparison.Ordinal) + 4)..];
            Assert.NotEqual("?", file);
            return file;
        }
    }

    // sudo xrc-page allow remove ran while the installer waited for the lock: with no list given, the installer must
    // not bring the address back.
    [Fact]
    public void The_installer_keeps_a_removal_made_while_it_waited_for_the_lock()
    {
        if (NoBash()) return;
        const string taken = "198.51.100.7";
        using var host = new Host { KeptWhileWaiting = [.. First, Office] };
        host.WriteNetwork([.. First, Office, taken]);

        var run = host.Install();

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, [.. First, Office]);
        Assert.DoesNotContain(taken, File.ReadAllText(host.AllowConf));
    }

    // The removal wrote the kept file and allow.conf while the installer waited: what it reads of allow.conf before the
    // lock is of the past, and names as "taken out" what this run did not take out.
    [Fact]
    public void The_installer_says_nothing_taken_out_of_an_allow_conf_written_again_while_it_waited()
    {
        if (NoBash()) return;
        const string taken = "198.51.100.7";
        using var host = new Host { KeptWhileWaiting = [.. First, Office] };
        host.WriteNetwork([.. First, Office, taken]);
        File.WriteAllText(host.AllowConf, "allow 127.0.0.1;\nallow ::1;\n" + string.Concat(Networks.Append(Office).Append(taken).Select(a => $"allow {a};\n")) +
                                          "allow host.example;\ndeny 198.51.100.8;\n");

        var run = host.Install();

        Assert.True(run.Exit == 0, run.Output);
        AssertInForce(host, [.. First, Office]);
        Assert.DoesNotContain("taken out", run.Output);
        Assert.DoesNotContain("'allow' line(s)", run.Output);
        Assert.DoesNotContain("'deny' line(s)", run.Output);
        Assert.DoesNotContain(taken, run.Output);
    }

    // What the command writes back is what it read: read before the lock, two runs at once could each lose the other's
    // change. The order only, as sed reads the kept file; no two runs race here.
    [Theory]
    [InlineData("add", "203.0.113.20", "198.51.100.0/24")]
    [InlineData("remove", Office, "fc00::/7")]
    public void The_list_and_the_port_are_read_under_the_lock(string verb, string first, string second)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("allow", verb, first, second);

        Assert.True(run.Exit == 0, run.Output);
        var calls = host.Calls;
        var log = string.Join('\n', calls);
        var locked = calls.FindIndex(c => c.StartsWith("flock ", StringComparison.Ordinal));
        Assert.True(locked >= 0, "no flock:\n" + log);
        foreach (var setting in new[] { "DASHBOARD_ALLOW", "DASHBOARD_PORT" })
        {
            var read = calls.FindIndex(c => c.StartsWith("sed ", StringComparison.Ordinal) && c.Contains(setting + "=", StringComparison.Ordinal)
                                           && c.EndsWith("/page-network.env", StringComparison.Ordinal));
            Assert.True(read > locked, $"{setting} read before the lock, or not seen:\n{log}");
        }
    }

    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void While_another_run_holds_the_lock_the_command_changes_nothing(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host { LockHeld = true };
        var before = host.Files();

        var run = host.Page("allow", verb, entry);

        Assert.Contains(host.Calls, c => c.StartsWith("flock ", StringComparison.Ordinal));
        Assert.NotEqual(0, run.Exit);
        Assert.NotEqual("", run.Output.Trim());
        Assert.DoesNotContain("answers it now", run.Output);
        Assert.Equal(before, host.Files());
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || IsReload(c));
    }

    [Fact]
    public void While_another_run_holds_the_lock_the_installer_leaves_the_list_and_the_site_as_they_are()
    {
        if (NoBash()) return;
        using var host = new Host { LockHeld = true };
        var before = host.Files();

        var run = host.Install(allow: "192.0.2.44");

        Assert.Contains(host.Calls, c => c.StartsWith("flock ", StringComparison.Ordinal));
        Assert.NotEqual(0, run.Exit);
        Assert.Equal(before, host.Files());
    }

    // --------------------------------------------------------------------------- a run that waits for another (L2)

    // The first run, still in "nginx -t" when the second starts: its mark is there, and allow.conf has its list while the
    // kept file does not yet. The second waits for the lock; while it does, the first keeps its list and takes the mark
    // away (the stand-in of flock does both before it returns). No two processes race here.
    [Theory]
    [InlineData("add", "203.0.113.20", "remove", Office)]
    [InlineData("remove", Office, "add", "203.0.113.20")]
    public void A_second_run_waits_for_the_first_and_both_changes_are_kept(string firstVerb, string firstEntry, string verb, string entry)
    {
        if (NoBash()) return;
        string[] Changed(string[] list, string v, string e) => v == "add" ? [.. list, e] : [.. list.Where(a => a != e)];
        var afterFirst = Changed([.. First, Office], firstVerb, firstEntry);
        using var host = new Host { KeptWhileWaiting = afterFirst, FirstRunEndsWhileWaiting = true };
        File.WriteAllText(host.AllowConf, string.Concat(Changed(["127.0.0.1", "::1", .. Networks, Office], firstVerb, firstEntry)
            .Select(a => $"allow {a};\n")));
        File.WriteAllText(host.Pending, "");

        var run = host.Page("allow", verb, entry);

        Assert.True(run.Exit == 0, run.Output);
        Assert.DoesNotContain(NotTaken, run.Output);
        AssertInForce(host, Changed(afterFirst, verb, entry));
        Assert.False(File.Exists(host.Pending), "the mark stayed");
    }

    // T057: the installer takes the site away when nginx refuses it, while this run waits for the lock.
    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void A_page_taken_away_while_the_command_waited_for_the_lock_is_not_said_as_changed(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host { SiteGoesWhileWaiting = true };
        string[] Lists() => [File.ReadAllText(host.Network), File.ReadAllText(host.AllowConf), File.ReadAllText(host.ListedConf)];
        var before = Lists();

        var run = host.Page("allow", verb, entry);

        Assert.True(run.Exit == 1, $"exit {run.Exit}:\n{run.Output}");
        Assert.Contains("not installed", run.Output);
        Assert.DoesNotContain("answers it now", run.Output);
        Assert.Equal(before, Lists());
        Assert.False(File.Exists(host.Pending), "a mark with nothing changed");
        Assert.DoesNotContain(host.Calls, IsReload);
    }

    // A mark that is still there once the lock is had is of a run that stopped: refused, as before.
    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void The_mark_is_judged_under_the_lock_and_one_left_by_a_killed_run_is_refused(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host();
        File.WriteAllText(host.Pending, "");
        var before = host.Files();

        var run = host.Page("allow", verb, entry);

        Assert.Equal(1, run.Exit);
        Assert.Contains(NotTaken + "\n", run.Output);
        Assert.Equal(before, host.Files());
        Assert.True(File.Exists(host.Pending), "the mark was taken away");
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || IsReload(c));
        Assert.Contains(host.Calls, c => c.StartsWith("flock ", StringComparison.Ordinal));
    }

    // The mark of a run that still holds the lock is not a fault of nginx: what is said is that another run is there.
    [Theory]
    [InlineData("add", "203.0.113.20")]
    [InlineData("remove", Office)]
    public void While_another_run_holds_the_lock_its_mark_is_not_said_as_a_change_nginx_has_not_taken(string verb, string entry)
    {
        if (NoBash()) return;
        using var host = new Host { LockHeld = true };
        File.WriteAllText(host.Pending, "");
        var before = host.Files();

        var run = host.Page("allow", verb, entry);

        Assert.Equal(1, run.Exit);
        Assert.Contains("another run is changing the list", run.Output);
        Assert.DoesNotContain(NotTaken, run.Output);
        Assert.Equal(before, host.Files());
        Assert.True(File.Exists(host.Pending), "the mark of the other run was taken away");
    }

    [Theory]
    [InlineData("add")]
    [InlineData("remove")]
    public void The_form_of_the_entries_is_checked_before_the_lock(string verb)
    {
        if (NoBash()) return;
        using var host = new Host { LockHeld = true };

        var run = host.Page("allow", verb, "host.example");

        Assert.Equal(1, run.Exit);
        Assert.Contains(NotAnEntry, run.Output);
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("flock ", StringComparison.Ordinal));
    }

    // -------------------------------------------------------- a render that could not put back the files of before (L4)

    // The new allow.conf is in place, the new listed.conf cannot be moved, and allow.conf cannot be put back.
    [Fact]
    public void After_a_render_that_could_not_be_undone_the_command_does_not_say_that_nothing_changed()
    {
        if (NoBash()) return;
        using var host = new Host { ListedMoveFails = true, RestoreFails = true };

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.Equal(1, run.Exit);
        Assert.Contains("allow 203.0.113.20;", File.ReadAllText(host.AllowConf));
        Assert.True(File.Exists(host.Pending), "no mark, and allow.conf is not the one of before:\n" + run.Output);
        Assert.DoesNotContain("answers it now", run.Output);
        Assert.DoesNotContain("Nothing changed", run.Output);
        Assert.Contains("allow.conf may hold the new list", run.Output);
    }

    [Fact]
    public void After_a_render_that_could_not_be_undone_the_installer_does_not_say_that_the_page_is_as_it_was()
    {
        if (NoBash()) return;
        using var host = new Host { ListedMoveFails = true, RestoreFails = true };

        var run = host.Install(allow: "192.0.2.44");

        Assert.Equal(1, run.Exit);
        Assert.Contains("allow 192.0.2.44;", File.ReadAllText(host.AllowConf));
        Assert.DoesNotContain("left as it was", run.Output);
        Assert.DoesNotContain("Nothing changed", run.Output);
        Assert.Contains("allow.conf may hold the new list", run.Output);
    }

    // Where the files of before are back, "nothing changed" is true and stays said.
    [Fact]
    public void After_a_render_that_was_undone_the_command_says_that_nothing_changed()
    {
        if (NoBash()) return;
        using var host = new Host { ListedMoveFails = true };
        var before = host.Files();

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.Equal(1, run.Exit);
        Assert.Contains("Nothing changed.", run.Output);
        Assert.Equal(before, host.Files());
        Assert.False(File.Exists(host.Pending), "a mark with everything as before:\n" + run.Output);
    }

    // The same words after the kept file: "could not be put back" and "Nothing changed" are never said together.
    [Theory]
    [InlineData("mv")]
    [InlineData("mktemp")]
    public void When_the_files_of_before_could_not_be_put_back_it_is_not_said_that_nothing_changed(string failing)
    {
        if (NoBash()) return;
        using var host = new Host { KeptFails = failing, RestoreFails = true };

        var run = host.Page("allow", "add", "203.0.113.20");

        Assert.Equal(1, run.Exit);
        Assert.Contains("could not be put back", run.Output);
        Assert.Contains("page-network.env", run.Output);
        Assert.DoesNotContain("Nothing changed", run.Output);
        Assert.True(File.Exists(host.Pending), "no mark, and allow.conf is not the one of before:\n" + run.Output);
    }

    // ------------------------------------------------------------------------------------------------------ helpers

    private static bool IsReload(string call) => call is "systemctl reload nginx" or "nginx -s reload" || call.StartsWith("systemctl reload nginx.", StringComparison.Ordinal);

    // After a run that succeeds the kept file and the two nginx files say the same list (data-model.md).
    private static void AssertInForce(Host host, string[] kept)
    {
        Assert.Equal(string.Join(' ', kept), host.Kept().Allow);
        var others = kept.Where(a => a is not ("127.0.0.1" or "::1")).ToArray();
        Assert.Equal([.. new[] { "allow 127.0.0.1;", "allow ::1;" }, .. others.Select(a => $"allow {a};")], Directives(host.AllowConf));
        Assert.Equal(others.Where(a => a != "all").Select(a => $"{a} 1;").ToArray(), Directives(host.ListedConf));
        Assert.Equal(["allow.conf", "key.conf", "listed.conf", "tls.crt"], host.NginxFiles());
    }

    // Every write of the change and every question to nginx found the mark there.
    private static void AssertMarked(Host host)
    {
        var marked = host.Marked;
        var log = string.Join('\n', marked);
        Assert.Contains(marked, l => l.Contains(" mv ", StringComparison.Ordinal) && l.EndsWith("/allow.conf", StringComparison.Ordinal));
        Assert.Contains(marked, l => l.Contains(" nginx -t", StringComparison.Ordinal));
        Assert.True(marked.All(l => l.StartsWith("yes ", StringComparison.Ordinal)), "without the mark:\n" + log);
    }

    private static string[] Directives(string file) =>
        File.ReadAllLines(file).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToArray();

    private static bool NoBash() => OperatingSystem.IsWindows() || !File.Exists("/bin/bash");

    // Output is both streams; Out is standard output only.
    private sealed record Run(int Exit, string Output, string Out);

    private sealed class Host : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-allow-");

        public Host()
        {
            foreach (var folder in new[]
                     {
                         "bin", "run/lock", "run/sentinel-page", "var/lock", "var/lib/intrusion-sentinel", "stub", "usr/local/lib/intrusion-sentinel",
                         "opt/intrusion-sentinel/package", "etc/intrusion-sentinel", "etc/nginx/sentinel-dashboard", "etc/nginx/sites-available",
                         "etc/nginx/sites-enabled", "etc/nginx/conf.d",
                     })
                Directory.CreateDirectory(At(folder));
            WriteNetwork([.. First, Office]);
            File.WriteAllText(AllowConf, "# of the installer\nallow 127.0.0.1;\nallow ::1;\n" +
                                         string.Concat(Networks.Append(Office).Select(a => $"allow {a};\n")));
            File.WriteAllText(ListedConf, string.Concat(Networks.Append(Office).Select(a => $"{a} 1;\n")));
            File.WriteAllText(At("etc/nginx/sentinel-dashboard/tls.crt"), "");
            File.WriteAllText(At("etc/nginx/sentinel-dashboard/key.conf"), "");
            File.WriteAllText(At("etc/intrusion-sentinel/dashboard.env"), "");
            File.WriteAllText(Site, ThisVersion);
            File.CreateSymbolicLink(Enabled, Site);
            StandIns();
        }

        private string At(string path) => Path.Combine(_dir.FullName, path);
        public string Network => At("etc/intrusion-sentinel/page-network.env");
        public string AllowConf => At("etc/nginx/sentinel-dashboard/allow.conf");
        public string ListedConf => At("etc/nginx/sentinel-dashboard/listed.conf");
        private string Site => At("etc/nginx/sites-available/sentinel-dashboard");
        private string Enabled => At("etc/nginx/sites-enabled/sentinel-dashboard");
        private string ConfD => At("etc/nginx/conf.d/sentinel-dashboard.conf");
        public string Pending => At("run/sentinel-page/.pending");

        // The three lines of a site of this version, with the paths as the installer of this host writes them.
        private string ThisVersion => "server {\n    listen 9443 ssl;\n    include /run/sentinel-page/cloud*.conf;\n" +
                                      $"    include {AllowConf};\n    deny all;\n}}\n";

        // The site of release 0.22.x: the list inline, and neither allow.conf nor listed.conf.
        private static string Inline => "server {\n    listen 9443 ssl;\n" +
            string.Concat(new[] { "127.0.0.1", "::1" }.Concat(Networks).Append(Office).Select(a => $"    allow {a};\n")) +
            "    deny all;\n}\n";

        private void NoListFiles() { File.Delete(AllowConf); File.Delete(ListedConf); }

        public void OldSite() { NoListFiles(); File.WriteAllText(Site, Inline); }

        public void SiteWithTheIncludeCommented()
        {
            NoListFiles();
            File.WriteAllText(Site, Inline.Replace("    deny all;", $"    # include {AllowConf};\n    deny all;", StringComparison.Ordinal));
        }

        /// <summary>A file of its own where the link was: it is the site in use, and sites-available is left over.</summary>
        public void OldSiteInSitesEnabled()
        {
            File.Delete(Enabled);
            File.WriteAllText(Enabled, Inline);
        }

        public void SiteWithTwoSpacesInTheInclude() =>
            File.WriteAllText(Site, ThisVersion.Replace($"include {AllowConf};", $"include  {AllowConf};", StringComparison.Ordinal));

        public void SiteWithACommentAfterTheInclude() =>
            File.WriteAllText(Site, ThisVersion.Replace($"include {AllowConf};", $"include {AllowConf}; # the list", StringComparison.Ordinal));

        /// <summary>A file of its own in sites-enabled, on a port sites-available does not have.</summary>
        public void SiteInSitesEnabledOnItsOwnPort(string port)
        {
            File.Delete(Enabled);
            File.WriteAllText(Enabled, ThisVersion.Replace("listen 9443 ssl;", $"listen {port} ssl;", StringComparison.Ordinal));
        }

        public void NewSiteInSitesEnabledOverAnOldOne()
        {
            File.Delete(Enabled);
            File.WriteAllText(Enabled, ThisVersion);
            File.WriteAllText(Site, Inline);
        }

        public void OldSiteInConfD()
        {
            NoListFiles();
            File.Delete(Enabled);
            File.Delete(Site);
            File.WriteAllText(ConfD, Inline);
        }

        /// <summary>allow.conf as it was when the stand-in of nginx was asked to check the configuration.</summary>
        public string SeenByNginx => At("stub/seen-by-nginx");

        public bool Container { get; init; }
        public bool NginxRefuses { get; init; }
        public bool NginxReloadFails { get; set; }
        /// <summary>The command is killed while it asks for the reload.</summary>
        public bool NginxReloadKills { get; set; }
        /// <summary>nginx refuses with no [emerg] line.</summary>
        public bool NginxSaysNoEmerg { get; init; }
        /// <summary>The allow.conf of before cannot be moved back into place.</summary>
        public bool RestoreFails { get; set; }
        /// <summary>The new listed.conf cannot be moved into place.</summary>
        public bool ListedMoveFails { get; set; }
        /// <summary>The run that is waited for ends while flock waits: its mark is gone when flock returns.</summary>
        public bool FirstRunEndsWhileWaiting { get; init; }
        /// <summary>Another run holds the lock: flock does not get it.</summary>
        public bool LockHeld { get; init; }
        /// <summary>The list another run keeps while this one waits: flock writes it before it returns.</summary>
        public string[]? KeptWhileWaiting { get; init; }
        /// <summary>The program that fails on the kept file, as on a full or read-only disk.</summary>
        public string? KeptFails { get; set; }
        /// <summary>The site is taken away while the command waits for the lock.</summary>
        public bool SiteGoesWhileWaiting { get; init; }

        /// <summary>A folder where the lock file goes: it cannot be opened for writing.</summary>
        public void LockFileCannotBeOpened() => Directory.CreateDirectory(At("etc/intrusion-sentinel/page-network.lock"));

        /// <summary>For each mv and nginx: whether the mark was there.</summary>
        public List<string> Marked => File.Exists(At("stub/marked")) ? [.. File.ReadAllLines(At("stub/marked"))] : [];

        /// <summary>allow.conf alone: a change of one of the two files that was not applied to the other.</summary>
        public void EditAllowConfByHand(params string[] entries) =>
            File.WriteAllText(AllowConf, "# of the installer\nallow 127.0.0.1;\nallow ::1;\n" +
                                         string.Concat(entries.Where(a => a is not ("127.0.0.1" or "::1")).Select(a => $"allow {a};\n")));

        public void WriteNetwork(string[] entries, string port = "9443") =>
            File.WriteAllText(Network, $"DASHBOARD_ALLOW=\"{string.Join(' ', entries)}\"\nDASHBOARD_PORT={port}\n");

        public (string Allow, string Port) Kept()
        {
            var lines = File.ReadAllLines(Network);
            var allow = Assert.Single(lines, l => l.StartsWith("DASHBOARD_ALLOW=\"", StringComparison.Ordinal));
            var port = Assert.Single(lines, l => l.StartsWith("DASHBOARD_PORT=", StringComparison.Ordinal));
            return (allow["DASHBOARD_ALLOW=\"".Length..^1], port["DASHBOARD_PORT=".Length..]);
        }

        public void Choose(string record) => File.WriteAllText(At("etc/intrusion-sentinel/page-lock"), record switch
        {
            "cloud" => "lock=cloud\nmachine=/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example\n" +
                       "vmid=11111111-2222-3333-4444-555555555555\nset=2026-01-01T09:00:00Z\nby=setup\n",
            "list by the setup" => "lock=list\nset=2026-01-01T09:00:00Z\nby=setup\n",
            "list by a person" => "lock=list\nset=2026-01-01T09:00:00Z\nby=person\n",
            _ => throw new ArgumentOutOfRangeException(nameof(record), record, null),
        });

        /// <summary>A machine installed with --no-dashboard: no site and nothing of the page in nginx.</summary>
        public void NoDashboard()
        {
            File.Delete(At("etc/nginx/sites-enabled/sentinel-dashboard"));
            File.Delete(Site);
            Directory.Delete(At("etc/nginx/sentinel-dashboard"), true);
            File.Delete(At("etc/intrusion-sentinel/dashboard.env"));
        }

        /// <summary>The kept list, the two nginx files, the site and whatever was left beside them.</summary>
        public string[] Files() =>
        [
            .. new[] { "etc/intrusion-sentinel", "etc/nginx/sentinel-dashboard", "etc/nginx/sites-available", "etc/nginx/sites-enabled", "etc/nginx/conf.d" }
                .Where(folder => Directory.Exists(At(folder)))
                .SelectMany(folder => Directory.GetFiles(At(folder)))
                .Where(f => !f.EndsWith(".lock", StringComparison.Ordinal))
                .Order(StringComparer.Ordinal)
                .Select(f => f + ":" + Convert.ToBase64String(File.ReadAllBytes(f))),
        ];

        public string[] NginxFiles() => Directory.GetFileSystemEntries(At("etc/nginx/sentinel-dashboard"))
            .Select(f => Path.GetFileName(f)).Order(StringComparer.Ordinal).ToArray();

        public List<string> Calls => File.Exists(At("stub/calls")) ? [.. File.ReadAllLines(At("stub/calls"))] : [];
        /// <summary>For each mv, nginx and systemctl run after flock: whether the descriptor it locked was still open.</summary>
        public List<string> Held => File.Exists(At("stub/held")) ? [.. File.ReadAllLines(At("stub/held"))] : [];

        public void ForgetCalls()
        {
            foreach (var file in new[] { "stub/calls", "stub/held", "stub/locked" }) File.Delete(At(file));
        }

        private void Program(string path, string body)
        {
            File.WriteAllText(At(path), "#!/bin/bash\n" + body);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(At(path), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        private void Stand(string name, string body) => Program("bin/" + name, body);

        private void StandIns()
        {
            const string log = "printf '%s\\n' \"${0##*/} $*\" >> \"$STUB/calls\"\n";
            // Writes through the descriptor flock was given and looks for it in the lock file: a closed one gives nothing.
            const string probe = "if [[ -s \"$STUB/locked\" ]]; then\n" +
                                 "  read -r fd lock < \"$STUB/locked\"; token=\"probe-$$-$RANDOM\"; held=no\n" +
                                 "  if { echo \"$token\" >&\"$fd\"; } 2>/dev/null && grep -qF \"$token\" \"$lock\"; then held=yes; fi\n" +
                                 "  printf '%s\\n' \"$held ${0##*/} $*\" >> \"$STUB/held\"\nfi\n";
            var mark = $"if [[ -e '{Pending}' ]]; then m=yes; else m=no; fi\nprintf '%s\\n' \"$m ${{0##*/}} $*\" >> \"$STUB/marked\"\n";
            Stand("curl", log + "exit 28\n");
            Stand("nginx", log + probe + mark + "if [[ \"$1\" == -t ]]; then\n" +
                           $"  cp '{AllowConf}' '{SeenByNginx}' 2>/dev/null || :\n" +
                           "  if [[ -n \"${NGINX_REFUSES:-}\" ]]; then\n" +
                           "    if [[ -n \"${NGINX_NO_EMERG:-}\" ]]; then echo 'nginx: an earlier line' >&2\n" +
                           "    else\n" +
                           "      echo 'nginx: [emerg] an earlier line' >&2\n" +
                           "      printf 'nginx: [emerg] \\033[31mrefused by the stand-in\\033]0;x\\007\\n' >&2\n" +
                           "    fi\n" +
                           "    echo 'nginx: configuration file /etc/nginx/nginx.conf test failed' >&2\n" +
                           "    exit 1\n  fi\nfi\n");
            Stand("systemctl", log + probe + "if [[ \"$*\" == \"reload nginx\" && -n \"${NGINX_RELOAD_KILLS:-}\" ]]; then kill -9 \"$PPID\"; exit 0; fi\n" +
                                             "if [[ \"$*\" == \"reload nginx\" && -n \"${NGINX_RELOAD_FAILS:-}\" ]]; then exit 1; fi\n");
            // Records the call and the file its descriptor is open on, found by what it writes there. It never waits:
            // a lock held by another run is a refusal at once.
            Stand("flock", "fd=\"${!#}\"; file='?'\n" +
                           "if [[ \"$fd\" =~ ^[0-9]+$ ]] && { echo \"held-$$\" >&\"$fd\"; } 2>/dev/null; then\n" +
                           $"  file=\"$(grep -rlF \"held-$$\" '{_dir.FullName}/run' '{_dir.FullName}/var' '{_dir.FullName}/etc' '{_dir.FullName}/usr' 2>/dev/null | head -n 1)\"\n" +
                           "fi\n" +
                           "printf '%s\\n' \"flock $* on ${file:-?}\" >> \"$STUB/calls\"\n" +
                           // As flock does on a descriptor that is not open.
                           "if [[ \"$fd\" =~ ^[0-9]+$ ]] && ! { : >&\"$fd\"; } 2>/dev/null; then echo \"flock: $fd: Bad file descriptor\" >&2; exit 65; fi\n" +
                           "[[ \"$file\" == '?' || -z \"$file\" ]] || printf '%s %s\\n' \"$fd\" \"$file\" > \"$STUB/locked\"\n" +
                           "[[ -z \"${KEPT_WHILE_WAITING:-}\" ]] || printf 'DASHBOARD_ALLOW=\"%s\"\\nDASHBOARD_PORT=9443\\n' \"$KEPT_WHILE_WAITING\" > '" + Network + "'\n" +
                           // The other run is the command: it writes allow.conf from the list it keeps, too.
                           "[[ -z \"${KEPT_WHILE_WAITING:-}\" ]] || { printf 'allow 127.0.0.1;\\nallow ::1;\\n'; for a in $KEPT_WHILE_WAITING; do\n" +
                           $"  [[ \"$a\" == 127.0.0.1 || \"$a\" == ::1 ]] || printf 'allow %s;\\n' \"$a\"; done; }} > '{AllowConf}'\n" +
                           $"[[ -z \"${{FIRST_RUN_ENDS:-}}\" ]] || rm -f '{Pending}'\n" +
                           $"[[ -z \"${{SITE_GOES:-}}\" ]] || rm -f '{Enabled}' '{Site}'\n" +
                           "[[ -z \"${LOCK_HELD:-}\" ]] || exit 1\n");
            Stand("mv", log + probe + mark + "if [[ -n \"${LISTED_FAILS:-}\" && \"${!#}\" == */listed.conf && \"$*\" != *.before* ]]; then exit 1; fi\n" +
                                      "if [[ -n \"${RESTORE_FAILS:-}\" && \"$*\" == *allow.conf.before* ]]; then exit 1; fi\n" +
                                      "if [[ \"${KEPT_FAILS:-}\" == mv && \"${!#}\" == */page-network.env ]]; then exit 1; fi\nexec /bin/mv \"$@\"\n");
            Stand("mktemp", "if [[ \"${KEPT_FAILS:-}\" == mktemp && \"$*\" == *page-network.env* ]]; then exit 1; fi\n" +
                            "PATH=/usr/bin:/bin exec mktemp \"$@\"\n");
            // Logged only where it reads the kept file.
            Stand("sed", "[[ \"$*\" != *page-network.env* ]] || printf '%s\\n' \"sed $*\" >> \"$STUB/calls\"\n" +
                         // As GNU sed on a file that is not there, whatever sed this computer has.
                         "if [[ \"${!#}\" == */allow.conf && ! -e \"${!#}\" ]]; then echo \"sed: can't read ${!#}: No such file or directory\" >&2; exit 2; fi\n" +
                         "PATH=/usr/bin:/bin exec sed \"$@\"\n");
            Stand("chgrp", "exit 0\n");
            Stand("chown", "exit 0\n");
            Stand("sleep", "exit 0\n");
            Stand("timeout", "shift\nexec \"$@\"\n");
            Stand("sudo", "echo 'stand-in: sudo is never run' >&2\nexit 99\n");
            Stand("systemd-detect-virt", "if [[ -n \"${container:-}\" ]]; then echo docker; exit 0; fi\necho none\nexit 1\n");
            Stand("hostname", "if [[ \"${1:-}\" == -I ]]; then echo 192.0.2.10; else echo host.example; fi\n");
            Program("opt/intrusion-sentinel/IntrusionSentinel.Server", "exit 0\n");
            Program("opt/intrusion-sentinel/package/install.sh", "exit 0\n");
        }

        // Every folder of the system a script names is the one here. The site's include of the marker stays as written.
        // Any other include is moved: the site of this host names allow.conf where it is here.
        private string Moved(string text) =>
            Regex.Replace(text, @"(?!(?<=include )/run/)/(etc|run|opt|sys|var/lib|var/lock|var/log|usr/local/sbin|usr/local/lib)/|/\.dockerenv",
                m => m.Value == "/.dockerenv" ? At(".dockerenv")
                    : m.Groups[1].Value == "usr/local/sbin" ? At("bin") + "/"
                    : At(m.Groups[1].Value) + "/");

        private string Script(params string[] source) => Moved(File.ReadAllText(RepoFile(source)).Replace("\r", "", StringComparison.Ordinal));

        private void Library() => File.WriteAllText(At("usr/local/lib/intrusion-sentinel/page-network.sh"),
            Script("deploy", "linux", "page-network.sh"));

        private Run Bash(string script, string[] args, string? allow = null)
        {
            var psi = new ProcessStartInfo("/bin/bash", [script, .. args])
                { RedirectStandardError = true, RedirectStandardOutput = true, RedirectStandardInput = true, WorkingDirectory = _dir.FullName };
            foreach (var name in psi.Environment.Keys.Where(k => k.StartsWith("DASHBOARD_", StringComparison.Ordinal)
                         || k.StartsWith("VPN_", StringComparison.Ordinal) || k.StartsWith("INTRUSION_", StringComparison.Ordinal)).ToList())
                psi.Environment.Remove(name);
            foreach (var name in new[] { "container", "NGINX_REFUSES", "NGINX_RELOAD_FAILS", "NGINX_RELOAD_KILLS", "NGINX_NO_EMERG", "RESTORE_FAILS", "LOCK_HELD",
                         "KEPT_FAILS", "KEPT_WHILE_WAITING", "LISTED_FAILS", "FIRST_RUN_ENDS", "SITE_GOES" })
                psi.Environment.Remove(name);
            if (Container)
            {
                psi.Environment["container"] = "docker";
                File.WriteAllText(At(".dockerenv"), "");
            }
            if (NginxRefuses) psi.Environment["NGINX_REFUSES"] = "1";
            if (NginxReloadFails) psi.Environment["NGINX_RELOAD_FAILS"] = "1";
            if (NginxReloadKills) psi.Environment["NGINX_RELOAD_KILLS"] = "1";
            if (NginxSaysNoEmerg) psi.Environment["NGINX_NO_EMERG"] = "1";
            if (RestoreFails) psi.Environment["RESTORE_FAILS"] = "1";
            if (LockHeld) psi.Environment["LOCK_HELD"] = "1";
            if (ListedMoveFails) psi.Environment["LISTED_FAILS"] = "1";
            if (FirstRunEndsWhileWaiting) psi.Environment["FIRST_RUN_ENDS"] = "1";
            if (KeptFails is not null) psi.Environment["KEPT_FAILS"] = KeptFails;
            if (KeptWhileWaiting is not null) psi.Environment["KEPT_WHILE_WAITING"] = string.Join(' ', KeptWhileWaiting);
            if (SiteGoesWhileWaiting) psi.Environment["SITE_GOES"] = "1";
            if (allow is not null) psi.Environment["DASHBOARD_ALLOW"] = allow;
            psi.Environment["STUB"] = At("stub");
            psi.Environment["PATH"] = At("bin") + ":/usr/bin:/bin";
            using var p = Process.Start(psi)!;
            p.StandardInput.Close();
            var errors = p.StandardError.ReadToEndAsync();
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return new Run(p.ExitCode, output + errors.Result, output);
        }

        /// <summary>A copy of xrc-page: its folders are here, its PATH finds the stand-ins first, and it does not ask for
        /// root.</summary>
        public Run Page(params string[] args)
        {
            Library();
            var text = File.ReadAllText(RepoFile("deploy", "linux", "xrc-page")).Replace("\r", "", StringComparison.Ordinal);
            var path = new Regex("(?m)^export PATH=.*$");
            var root = new Regex(@"(?m)^if \[\[ \$EUID -ne 0 \]\]; then exec sudo .*$");
            // Without these two replacements the copy would reach the real programs of this computer.
            Assert.Matches(path, text);
            Assert.Matches(root, text);
            text = root.Replace(path.Replace(text, "@@PATH@@"), "");
            text = Moved(text).Replace("@@PATH@@", $"export PATH='{At("bin")}':/usr/bin:/bin");
            File.WriteAllText(At("bin/xrc-page"), text);
            return Bash(At("bin/xrc-page"), args);
        }

        /// <summary>The page's part of install.sh, on the same folders as the command.</summary>
        public Run Install(string? allow = null)
        {
            Library();
            File.WriteAllText(At("dashboard.sh"), Script("deploy", "linux", "dashboard.sh"));
            var run = At("install-run.sh");
            File.WriteAllText(run,
                "set -euo pipefail\nopenssl() { return 97; }\napt_install() { return 97; }\nfail2ban-client() { :; }\nUSER_NAME=nobody\n" +
                $". '{At("usr/local/lib/intrusion-sentinel/page-network.sh")}'\n. '{At("dashboard.sh")}'\n" +
                "dashboard_accounts() { :; }\ndashboard_jail() { :; }\n" +
                "dashboard_network_check || exit $(( $? + 1 ))\n" +
                "[[ 1 -eq 1 ]] && dashboard_setup\n");
            return Bash(run, [], allow);
        }

        /// <summary>The container's start, up to systemd, with what its settings give as the list.</summary>
        public void Start(string? allow)
        {
            var start = At("xrc-docker-start");
            File.WriteAllText(start, Script("deploy", "docker", "files", "usr", "local", "sbin", "xrc-docker-start"));
            var run = Bash(start, ["--prepare"], allow);
            Assert.True(run.Exit == 0, run.Output);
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
