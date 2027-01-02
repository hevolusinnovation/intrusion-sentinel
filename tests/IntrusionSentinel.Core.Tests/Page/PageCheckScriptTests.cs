using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>The lines of <c>xrc-check</c> about who may open the page (specification 019, user story 4, FR-019,
/// contracts/check-lines.md). Copies of the scripts whose folders are in a temporary one are run with stand-ins for curl,
/// nginx, systemctl and the rest; the state of the machine is written as its files keep it. No root, no network, no
/// wait.</summary>
public sealed class PageCheckScriptTests
{
    private const string Machine = "/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example";
    private const string VmId = "11111111-2222-3333-4444-555555555555";

    private const string Reading = "note     the page's firewall: ";
    private const string ReadThen = ". This machine cannot read the firewall itself: this is what was read then, not what is true now.";
    private const string CannotBeRead = "what the setup read of the firewall cannot be read on this machine: nothing is said of it";
    private const string Cloud = "lock     the page: the firewall of Azure decides. The page is open to whatever the network security group lets in on port 9443; nothing is configured on this machine for it. Sign-in: ";
    private const string WithPassword = "user name and password. Turn the Microsoft Entra ID sign-in on before the port is opened to everyone: it is done on the machine with xrc-page entra.";
    private const string OnAzure = "note     the page on Azure: the rule in the network security group can be the one place. Run the guided setup from your workstation: it also installs a new release. Nothing is run here.";
    private const string Everyone = "lock     the page: the machine's own list decides, and THE LIST LETS EVERYONE IN (it holds \"all\", kept from an earlier version). To take it away: sudo xrc-page allow remove all";

    private static string ListLine(string entries) =>
        $"lock     the page: the machine's own list decides ({entries} beyond the default). To see or change it: sudo xrc-page allow list";

    // ------------------------------------------------------------------------------------ the cloud firewall decides

    [Theory]
    [InlineData(false, "")]
    [InlineData(false, "--quiet")]
    [InlineData(true, "")]
    [InlineData(true, "--quiet")]
    public void Where_the_cloud_firewall_decides_the_line_names_the_port_and_the_sign_in(bool entra, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudInForce();
        if (entra) host.SignInWithEntra();

        var run = host.Check(option);

        Assert.Equal(Cloud + (entra ? "Microsoft Entra ID." : WithPassword), FirstOfThePage(run));
    }

    [Theory]
    [InlineData("some", 3, "yes", "port 9443 open to 3 address(es) or network(s), and to the machine's virtual network")]
    [InlineData("some", 1, "no", "port 9443 open to 1 address(es) or network(s)")]
    [InlineData("wide", 1, "no", "port 9443 open to a wide range")]
    [InlineData("everyone", 1, "no", "port 9443 OPEN TO EVERYONE")]
    public void The_reading_is_said_with_its_date_as_what_was_read_then(string verdict, int sources, string network, string words)
    {
        if (NoBash()) return;
        using var host = new Host();
        var at = DaysAgo(5);
        host.CloudInForce(at, verdict, sources: sources, network: network);

        var run = host.Check("");

        var lines = Lines(run);
        Assert.Contains($"{Reading}the guided setup read it on {at[..10]}: {words}{ReadThen}", lines);
        // The line `lock` first, then what was read.
        Assert.True(lines.IndexOf(FirstOfThePage(run)) < lines.FindIndex(l => l.StartsWith(Reading, StringComparison.Ordinal)), run.Output);
    }

    [Fact]
    public void The_port_of_the_reading_is_the_one_the_setup_read()
    {
        if (NoBash()) return;
        using var host = new Host();
        var at = DaysAgo(5);
        host.CloudInForce(at, "wide", port: 10443);

        var run = host.Check("");

        Assert.Contains($"{Reading}the guided setup read it on {at[..10]}: port 10443 open to a wide range{ReadThen}", Lines(run));
    }

    // AC-003: no rule for the port. A note, never a part that is off.
    [Fact]
    public void A_port_closed_to_the_internet_is_said_and_is_not_a_fault()
    {
        if (NoBash()) return;
        using var host = new Host();
        var at = DaysAgo(5);
        host.CloudInForce(at, "some");
        var usual = host.Check("");
        host.CloudInForce(at, "closed", sources: 0, network: "no");

        var run = host.Check("");

        Assert.Contains($"{Reading}the guided setup read it on {at[..10]}: port 9443 closed to the internet: no rule let an outside address in{ReadThen}", Lines(run));
        Assert.Equal(OffCount(usual), OffCount(run));
        Assert.Equal(usual.Exit, run.Exit);
        Assert.DoesNotContain(Lines(run), l => l.StartsWith("OFF      the page", StringComparison.Ordinal));
    }

    [Fact]
    public void The_quiet_check_hides_the_reading_and_keeps_the_line_of_the_lock()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudInForce(DaysAgo(5), "some");
        // With the full check the note is there.
        Assert.Contains(Lines(host.Check("")), l => l.StartsWith(Reading, StringComparison.Ordinal));

        var run = host.Check("--quiet");

        Assert.Equal(Cloud + WithPassword, FirstOfThePage(run));
        Assert.DoesNotContain("the page's firewall", run.Output);
    }

    [Theory]
    [InlineData(29, "")]
    [InlineData(31, " (31 days ago)")]
    [InlineData(400, " (400 days ago)")]
    public void A_reading_older_than_30_days_is_said_with_its_age(int days, string age)
    {
        if (NoBash()) return;
        using var host = new Host();
        var at = DaysAgo(days);
        host.CloudInForce(at, "some");

        var run = host.Check("");

        Assert.Contains($"{Reading}the guided setup read it on {at[..10]}{age}: port 9443 open to 3 address(es) or network(s), and to the machine's virtual network{ReadThen}", Lines(run));
    }

    // The mode turned on by hand, with the command itself.
    [Theory]
    [InlineData("")]
    [InlineData("--quiet")]
    public void A_mode_turned_on_by_hand_says_that_the_firewall_was_never_read(string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        var on = host.Page("lock", "azure");
        Assert.True(on.Exit == 0, on.Output);
        var at = File.ReadAllLines(host.ReadingFile).Single(l => l.StartsWith("at=", StringComparison.Ordinal))["at=".Length..];

        var run = host.Check(option);

        Assert.Contains($"THE FIREWALL WAS NEVER READ: the mode was turned on by hand on {at[..10]}. The guided setup reads it.", run.Output);
        Assert.DoesNotContain("the guided setup read it on", run.Output);
    }

    [Fact]
    public void A_firewall_never_read_is_not_counted_as_a_part_that_is_off()
    {
        if (NoBash()) return;
        using var host = new Host();
        var at = DaysAgo(5);
        host.CloudInForce(at, "some");
        var usual = host.Check("--quiet");
        host.CloudInForce(at, "unread", sources: 0, network: "no", groups: 0);

        var run = host.Check("--quiet");

        Assert.Contains("THE FIREWALL WAS NEVER READ", run.Output);
        Assert.Equal(OffCount(usual), OffCount(run));
    }

    // AC-014: a reading that is old or changed by hand is what was read then, or nothing: never the present.
    [Theory]
    [InlineData("verdict", "closed now; $(touch WITNESS)", true)]
    [InlineData("verdict", "open", true)]
    // A value of the data model with no words in the check.
    [InlineData("verdict", "none", true)]
    [InlineData("verdict", null, true)]
    [InlineData("at", "yesterday $(touch WITNESS)", true)]
    [InlineData("at", "2999-01-01T09:00:00Z", true)]
    [InlineData("at", null, true)]
    [InlineData("sources", "31337; touch WITNESS", true)]
    [InlineData("sources", "123456", true)]
    [InlineData("groups", "7777", true)]
    [InlineData("network", "allow all", true)]
    [InlineData("port", "70000", true)]
    [InlineData("port", "$(touch WITNESS)", true)]
    [InlineData("rule", "the-port-is-closed-now", false)]
    public void An_old_or_changed_reading_is_never_the_present(string field, string? value, bool nothingCanBeSaid)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudInForce(DaysAgo(400), "some");
        var written = value?.Replace("WITNESS", host.Witness, StringComparison.Ordinal);
        var lines = File.ReadAllLines(host.ReadingFile).Where(l => !l.StartsWith(field + "=", StringComparison.Ordinal)).ToList();
        if (written is not null) lines.Add($"{field}={written}");
        File.WriteAllLines(host.ReadingFile, lines);

        var run = host.Check("");

        var said = Assert.Single(Lines(run), l => l.StartsWith(Reading, StringComparison.Ordinal));
        if (nothingCanBeSaid) Assert.StartsWith(Reading + CannotBeRead, said);
        // "none" is a word of other lines; it is the reading's line that must not repeat it.
        if (written is not null) Assert.DoesNotContain(written, said);
        if (written is { Length: > 6 }) Assert.DoesNotContain(written, run.Output);
        Assert.DoesNotMatch(@"(?i)\b(is|stays) (closed|narrow)\b|\bclosed now\b|\bnobody (has )?opened\b", said);
        Assert.False(File.Exists(host.Witness), "text of the reading was run");
    }

    [Fact]
    public void With_no_reading_file_the_check_says_that_nothing_can_be_said_of_it()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudInForce();
        File.Delete(host.ReadingFile);

        var run = host.Check("");

        var said = Assert.Single(Lines(run), l => l.StartsWith(Reading, StringComparison.Ordinal));
        Assert.StartsWith(Reading + CannotBeRead, said);
    }

    // -------------------------------------------------------------------------------------- the machine's list decides

    [Theory]
    [InlineData(0, "0 entries", "")]
    [InlineData(1, "1 entry", "")]
    [InlineData(1, "1 entry", "--quiet")]
    [InlineData(2, "2 entries", "")]
    public void The_line_of_the_list_counts_the_entries_beyond_the_default(int beyond, string entries, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.KeepList([.. host.FirstList, .. new[] { "203.0.113.10", "198.51.100.0/24" }.Take(beyond)]);

        var run = host.Check(option);

        Assert.Equal(ListLine(entries), FirstOfThePage(run));
    }

    [Fact]
    public void With_no_kept_file_the_line_of_the_list_counts_no_entry()
    {
        if (NoBash()) return;
        using var host = new Host();
        File.Delete(host.Network);
        host.EditAllowConfByHand(host.FirstList);

        var run = host.Check("");

        Assert.Equal(ListLine("0 entries"), FirstOfThePage(run));
    }

    [Theory]
    [InlineData("")]
    [InlineData("--quiet")]
    public void A_kept_list_that_holds_all_is_said_first(string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.KeepList([.. host.FirstList, "all"]);

        var run = host.Check(option);

        Assert.Equal(Everyone, FirstOfThePage(run));
    }

    [Theory]
    [InlineData("DASHBOARD_ALLOW=\"203.0.113.10\"\nonly the office\n", 2, "")]
    [InlineData("DASHBOARD_ALLOW=\"203.0.113.10\"\nonly the office\n", 2, "--quiet")]
    [InlineData("DASHBOARD_PORT=9443\nDASHBOARD_ALLOW=\"203.0.113.10\"\nDASHBOARD_ALLOW=\"198.51.100.7\"\n", 3, "")]
    public void A_kept_file_the_next_update_would_refuse_is_a_part_that_is_off(string kept, int line, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        var whole = host.Check(option);
        File.WriteAllText(host.Network, kept);

        var run = host.Check(option);

        var lines = Lines(run);
        var at = lines.IndexOf($"OFF      the page's list: {host.Network}: line {line} cannot be read: the next update stops on it, and xrc-page allow changes nothing. The page answers the list nginx already has.");
        Assert.True(at >= 0, run.Output);
        Assert.Equal("         fix: write each setting once, on one line (DASHBOARD_ALLOW=\"address address\"), or give the whole list to the installer", lines[at + 1]);
        Assert.StartsWith("lock     the page: the machine's own list decides", FirstOfThePage(run));
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
        Assert.Equal(1, run.Exit);
    }

    [Fact]
    public void A_kept_word_that_is_not_an_address_is_a_part_that_is_off()
    {
        if (NoBash()) return;
        using var host = new Host();
        var whole = host.Check("");
        host.KeepList("203.0.113.10", "host.example");

        var run = host.Check("");

        AssertOff(run, $"OFF      the page's list: {host.Network}: 'host.example' is not an address or a network: the next update stops on it, and xrc-page allow changes nothing. The page answers the list nginx already has.",
            "         fix: correct the file, or give the whole list to the installer");
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
    }

    // A wide network kept from an earlier version lets everyone in as the word "all" does. Only the entry and the words of
    // the warning are asked: the rest of the sentence is the fix's.
    [Theory]
    [InlineData("0.0.0.0/0", "")]
    [InlineData("0.0.0.0/0", "--quiet")]
    [InlineData("::/0", "")]
    [InlineData("::/0", "--quiet")]
    [InlineData("192.0.2.0/7", "")]
    [InlineData("192.0.2.0/7", "--quiet")]
    [InlineData("2001:db8::/15", "")]
    [InlineData("2001:db8::/15", "--quiet")]
    public void A_kept_network_that_lets_everyone_in_is_said_first_and_named(string entry, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        var usual = host.Check(option);
        host.KeepList([.. host.FirstList, entry]);

        var run = host.Check(option);

        var first = FirstOfThePage(run);
        Assert.StartsWith("lock     the page: ", first);
        Assert.Contains("LETS EVERYONE IN", first);
        Assert.Contains(entry, first);
        // Counted as a kept "all" is: a line `lock`, not a part that is off.
        Assert.Equal(OffCount(usual), OffCount(run));
        Assert.Equal(usual.Exit, run.Exit);
    }

    // The narrowest prefixes that do not count as everyone, and the initial list with its fc00::/7.
    [Theory]
    [InlineData(null)]
    [InlineData("192.0.2.0/8")]
    [InlineData("2001:db8::/16")]
    public void The_initial_list_and_a_network_at_the_limit_give_no_warning(string? entry)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Contains("fc00::/7", host.FirstList);
        host.KeepList(entry is null ? host.FirstList : [.. host.FirstList, entry]);

        var run = host.Check("");

        Assert.Equal(ListLine(entry is null ? "0 entries" : "1 entry"), FirstOfThePage(run));
        Assert.DoesNotContain("LETS EVERYONE IN", run.Output);
    }

    // ------------------------------------------------------------- the list, where the firewall of Azure is not in force

    [Theory]
    [InlineData("0.0.0.0/0", "")]
    [InlineData("::/0", "--quiet")]
    [InlineData("192.0.2.0/7", "")]
    [InlineData("2001:db8::/15", "--quiet")]
    public void A_kept_network_that_lets_everyone_in_is_said_after_the_mode_is_not_in_force(string entry, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudChosenAndNotInForce();
        host.KeepList([.. host.FirstList, entry]);

        var run = host.Check(option);

        var warning = Assert.Single(AfterNotInForce(run), l => l.Contains("LETS EVERYONE IN", StringComparison.Ordinal));
        Assert.StartsWith("lock     the page: ", warning);
        Assert.Contains(entry, warning);
    }

    [Theory]
    [InlineData("")]
    [InlineData("--quiet")]
    public void A_kept_all_is_said_after_the_mode_is_not_in_force(string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudChosenAndNotInForce();
        host.KeepList([.. host.FirstList, "all"]);

        var run = host.Check(option);

        Assert.Contains(Everyone, AfterNotInForce(run));
    }

    [Theory]
    [InlineData("DASHBOARD_ALLOW=\"203.0.113.10\"\nonly the office\n", "line 2 cannot be read",
        "write each setting once, on one line (DASHBOARD_ALLOW=\"address address\"), or give the whole list to the installer")]
    [InlineData("DASHBOARD_ALLOW=\"203.0.113.10 host.example\"\nDASHBOARD_PORT=9443\n", "'host.example' is not an address or a network",
        "correct the file, or give the whole list to the installer")]
    public void A_kept_file_the_next_update_would_refuse_is_said_after_the_mode_is_not_in_force(string kept, string what, string fix)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudChosenAndNotInForce();
        var whole = host.Check("--quiet");
        File.WriteAllText(host.Network, kept);

        var run = host.Check("--quiet");

        var after = AfterNotInForce(run);
        var at = after.IndexOf($"OFF      the page's list: {host.Network}: {what}: the next update stops on it, and xrc-page allow changes nothing. The page answers the list nginx already has.");
        Assert.True(at >= 0, run.Output);
        Assert.Equal("         fix: " + fix, after[at + 1]);
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
    }

    // ------------------------------------------------------------------------------------- a site of an older version

    // Such a site keeps its list inline and reads no kept file: a count of that file, and the command that changes it,
    // say nothing of who reaches the page.
    [Theory]
    [InlineData("none", false)]
    [InlineData("none", true)]
    [InlineData("list", false)]
    [InlineData("list", true)]
    [InlineData("off", false)]
    [InlineData("off", true)]
    public void A_site_of_an_older_version_that_lets_everyone_in_is_said_as_that(string state, bool keptFile)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("127.0.0.1", "::1", "all");
        Older(host, state, keptFile);

        var run = host.Page("lock", "--check");

        AssertNoListOfThisVersion(run);
        Assert.Contains("LETS EVERYONE IN", run.Output);
    }

    [Theory]
    [InlineData("none", false)]
    [InlineData("none", true)]
    [InlineData("list", false)]
    [InlineData("list", true)]
    [InlineData("off", false)]
    [InlineData("off", true)]
    public void A_site_of_an_older_version_with_ordinary_addresses_names_the_installer_and_counts_nothing(string state, bool keptFile)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("127.0.0.1", "::1", "203.0.113.10", "198.51.100.0/24");
        Older(host, state, keptFile);

        var run = host.Page("lock", "--check");

        AssertNoListOfThisVersion(run);
        Assert.DoesNotContain("LETS EVERYONE IN", run.Output);
    }

    // ------------------------------------------------------------------------------- on Azure, where nobody chose

    [Fact]
    public void On_a_machine_of_Azure_where_nobody_chose_a_note_names_the_guided_setup()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Check("");

        Assert.Contains(OnAzure, Lines(run));
        Assert.Equal(ListLine("1 entry"), FirstOfThePage(run));
        // It is a note: hidden by --quiet, and nothing is counted.
        var quiet = host.Check("--quiet");
        Assert.DoesNotContain("the page on Azure", quiet.Output);
        Assert.Equal(OffCount(quiet), OffCount(run));
    }

    [Theory]
    [InlineData("list by a person", true)]
    [InlineData("list by the setup", true)]
    [InlineData("cloud", true)]
    [InlineData("none", false)]
    // `lock azure` always refuses in a container, so nothing there proposes it.
    [InlineData("container", true)]
    public void The_note_about_Azure_is_not_said_after_a_choice_or_outside_Azure(string record, bool azure)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (record == "cloud") host.CloudInForce();
        else if (record == "container") host.InAContainer();
        else if (record != "none") host.Keep($"lock=list\nset=2026-01-01T09:00:00Z\nby={(record.EndsWith("person", StringComparison.Ordinal) ? "person" : "setup")}\n");
        if (!azure) host.NotAzure();

        var run = host.Check("");

        Assert.DoesNotContain("the page on Azure", run.Output);
    }

    // ------------------------------------------------------------------------- not in force, and a record that does not fit

    [Fact]
    public void A_change_nginx_has_not_taken_is_said_instead_of_the_lock_and_counted()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudInForce();
        var whole = host.Check("--quiet");
        host.Mark();

        var run = host.Check("--quiet");

        AssertOff(run, "OFF      the page: nginx has not taken the change of who may open the page, which may answer as before.",
            "         fix: sudo nginx -t, then sudo xrc-page lock verify");
        Assert.DoesNotContain(Lines(run), l => l.StartsWith("lock     ", StringComparison.Ordinal));
        Assert.DoesNotContain("the page's firewall", run.Output);
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
        Assert.Equal(1, run.Exit);
    }

    [Fact]
    public void A_marker_with_no_choice_recorded_takes_the_place_of_the_line_of_the_lock_and_is_counted()
    {
        if (NoBash()) return;
        using var host = new Host();
        var whole = host.Check("--quiet");
        host.Marker();

        var run = host.Check("--quiet");

        AssertOff(run, "OFF      the page: every address reaches the sign-in, and no choice of the firewall of Azure is recorded on this machine",
            "         fix: sudo xrc-page lock verify");
        Assert.DoesNotContain(Lines(run), l => l.StartsWith("lock     ", StringComparison.Ordinal));
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
    }

    [Fact]
    public void A_record_that_cannot_be_read_follows_the_line_of_the_list_and_is_counted()
    {
        if (NoBash()) return;
        using var host = new Host();
        var whole = host.Check("");
        host.Keep("allow all;\n");

        var run = host.Check("");

        Assert.Equal(ListLine("1 entry"), FirstOfThePage(run));
        AssertOff(run, $"OFF      the page's lock: {host.Record} cannot be read: the machine's own list decides",
            "         fix: run the guided setup again from your workstation, or: sudo xrc-page lock machine");
        Assert.True(Lines(run).FindIndex(l => l.StartsWith("OFF      the page's lock:", StringComparison.Ordinal)) > Lines(run).IndexOf(ListLine("1 entry")), run.Output);
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
    }

    [Fact]
    public void A_record_with_no_virtual_machine_of_its_own_says_that_the_mode_is_not_in_force()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Keep($"lock=cloud\nmachine={Machine}\nset=2026-01-01T09:00:00Z\nby=setup\n");

        var run = host.Check("--quiet");

        AssertOff(run, "OFF      the page: the firewall of Azure does NOT decide now: the record does not say which virtual machine it was made for. The machine's own list decides.",
            "         fix: run the guided setup again from your workstation; nothing tries again by itself");
    }

    // ------------------------------------------------------------------------------------- the lines as a whole

    [Theory]
    [InlineData("")]
    [InlineData("--quiet")]
    public void When_xrc_page_gives_no_answer_the_lock_is_a_part_that_is_off(string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        var whole = host.Check(option);

        var run = host.CheckWithNoAnswer(option);

        AssertOff(run, "OFF      the page's lock: xrc-page could not say who may open the page",
            "         fix: run install.sh again from the package's folder");
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
    }

    [Fact]
    public void The_lines_of_the_lock_come_before_every_other_line_about_the_page()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudInForce(DaysAgo(5), "some");

        var run = host.Check("");

        var lines = Lines(run);
        var served = lines.FindIndex(l => l.Contains("the monitoring page:", StringComparison.Ordinal));
        var reading = lines.FindIndex(l => l.StartsWith(Reading, StringComparison.Ordinal));
        Assert.True(reading >= 0 && served > reading, run.Output);
        Assert.StartsWith("lock     ", FirstOfThePage(run));
    }

    [Theory]
    [InlineData("cloud")]
    [InlineData("list")]
    public void The_check_changes_nothing_and_asks_nothing_of_Azure(string state)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (state == "cloud") host.CloudInForce();
        var before = host.Everything();

        host.Check("");

        Assert.Equal(before, host.Everything());
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("curl ", StringComparison.Ordinal) && c.Contains("/metadata/", StringComparison.Ordinal));
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || c.StartsWith("systemctl reload", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------- a kept port that the next update refuses (T046)

    [Theory]
    [InlineData("none", "70000", "")]
    [InlineData("none", "70000", "--quiet")]
    [InlineData("none", "65536", "")]
    [InlineData("none", "0", "")]
    [InlineData("none", "office", "--quiet")]
    [InlineData("list", "70000", "")]
    [InlineData("off", "70000", "--quiet")]
    [InlineData("old site", "70000", "")]
    public void A_kept_port_the_next_update_would_refuse_is_a_part_that_is_off(string state, string port, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (state == "list") host.Keep("lock=list\nset=2026-01-01T09:00:00Z\nby=person\n");
        if (state == "off") host.CloudChosenAndNotInForce();
        if (state == "old site") host.OldSite("127.0.0.1", "::1", "203.0.113.10");
        // nginx has the list the file is about to hold: only the port is wrong.
        host.KeepList(host.FirstList);
        var whole = host.Check(option);
        File.WriteAllText(host.Network, $"DASHBOARD_ALLOW=\"{string.Join(' ', host.FirstList)}\"\nDASHBOARD_PORT={port}\n");

        var run = host.Check(option);

        var lines = Lines(run);
        var at = lines.FindIndex(l => l.StartsWith($"OFF      the page's list: {host.Network}: ", StringComparison.Ordinal));
        Assert.True(at >= 0, run.Output);
        Assert.Contains("the next update stops on it", lines[at]);
        Assert.Matches("(?i)port", lines[at].Replace(host.Network, "", StringComparison.Ordinal));
        Assert.StartsWith("         fix: ", lines[at + 1]);
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
        Assert.Equal(1, run.Exit);
        // A file the update would refuse has no count.
        Assert.DoesNotContain("beyond the default", run.Output);
    }

    [Theory]
    [InlineData("DASHBOARD_PORT=65535\n")]
    [InlineData("DASHBOARD_PORT=1\n")]
    [InlineData("DASHBOARD_PORT=\n")]
    [InlineData("")]
    public void A_kept_port_the_update_takes_or_no_port_at_all_is_no_fault(string portLine)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.KeepList(host.FirstList);
        File.WriteAllText(host.Network, $"DASHBOARD_ALLOW=\"{string.Join(' ', host.FirstList)}\"\n{portLine}");

        var run = host.Check("");

        Assert.Equal(ListLine("0 entries"), FirstOfThePage(run));
        Assert.DoesNotContain("the page's list:", run.Output);
    }

    // The port is the check's to say: the command of the list does what it did.
    [Fact]
    public void A_kept_port_the_update_would_refuse_does_not_change_the_command_of_the_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        File.WriteAllText(host.Network, "DASHBOARD_ALLOW=\"203.0.113.10\"\nDASHBOARD_PORT=70000\n");

        var run = host.Page("allow", "list");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("203.0.113.10", Lines(run));
    }

    // ------------------------------------------- a site that does not include the list as this version writes it (T048)

    // No pattern of the include decides what is warned of: only the line the installer writes gets the count.
    [Theory]
    [InlineData("two spaces", "all", "none", "")]
    [InlineData("two spaces", "0.0.0.0/0", "none", "--quiet")]
    [InlineData("quotes", "all", "none", "--quiet")]
    [InlineData("quotes", "0.0.0.0/0", "none", "")]
    [InlineData("wildcard", "all", "none", "")]
    [InlineData("wildcard", "0.0.0.0/0", "none", "")]
    [InlineData("two spaces", "all", "off", "")]
    [InlineData("quotes", "0.0.0.0/0", "off", "--quiet")]
    [InlineData("relative", "all", "none", "")]
    [InlineData("relative", "0.0.0.0/0", "off", "--quiet")]
    [InlineData("dot in the path", "all", "none", "--quiet")]
    [InlineData("every file", "all", "none", "")]
    [InlineData("another file", "all", "none", "")]
    [InlineData("the key only", "all", "none", "")]
    public void A_kept_word_that_lets_everyone_in_is_said_whatever_the_include(string form, string entry, string state, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.IncludeTheListAs(form);
        if (state == "off") host.CloudChosenAndNotInForce();
        host.KeepList([.. host.FirstList, entry]);

        var run = host.Check(option);

        var warning = Assert.Single(Lines(run), l => l.Contains("LETS EVERYONE IN", StringComparison.Ordinal));
        Assert.StartsWith("lock     the page: ", warning);
        Assert.Contains($"\"{entry}\"", warning);
        // Whether the site reads the list is not known: the next install applies it in any case.
        Assert.Contains("next install", warning, StringComparison.OrdinalIgnoreCase);
        // `xrc-page allow` refuses on such a site: the way out is the installer, with the list.
        Assert.Contains("install.sh", warning);
        Assert.Contains("DASHBOARD_ALLOW", warning);
        AssertNoCountAndNoCommandOfTheList(run);
    }

    [Theory]
    [InlineData("two spaces", "none", "")]
    [InlineData("quotes", "none", "")]
    [InlineData("wildcard", "none", "")]
    [InlineData("relative", "none", "")]
    [InlineData("relative", "list", "--quiet")]
    [InlineData("dot in the path", "none", "")]
    [InlineData("every file", "none", "")]
    [InlineData("another file", "none", "")]
    [InlineData("the key only", "none", "")]
    [InlineData("the key only", "off", "")]
    public void A_site_that_does_not_include_the_list_as_written_gets_no_count_and_names_the_installer(string form, string state, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.IncludeTheListAs(form);
        if (state == "list") host.Keep("lock=list\nset=2026-01-01T09:00:00Z\nby=person\n");
        if (state == "off") host.CloudChosenAndNotInForce();

        var run = host.Check(option);

        AssertNoCountAndNoCommandOfTheList(run);
        Assert.Contains("install.sh", run.Output);
        Assert.DoesNotContain("LETS EVERYONE IN", run.Output);
        Assert.Contains(Lines(run), l => l.StartsWith("lock     the page: ", StringComparison.Ordinal) && l.Contains("install.sh", StringComparison.Ordinal));
    }

    // One sentence, true of an older site and of a line changed by hand: nothing tells the two apart.
    [Theory]
    [InlineData("two spaces")]
    [InlineData("relative")]
    [InlineData("another file")]
    public void Every_other_form_of_the_include_is_said_with_the_sentence_of_a_site_that_has_only_the_key(string form)
    {
        if (NoBash()) return;
        using var keyOnly = new Host();
        keyOnly.IncludeTheListAs("the key only");
        var expected = FirstOfThePage(keyOnly.Check(""));
        using var host = new Host();
        host.IncludeTheListAs(form);

        Assert.Equal(expected, FirstOfThePage(host.Check("")));
    }

    // The site's own lines let in whoever they say, beside any list and any include.
    [Theory]
    [InlineData("exact", "all", "none", "")]
    [InlineData("exact", "0.0.0.0/0", "none", "--quiet")]
    [InlineData("exact", "all", "off", "")]
    [InlineData("two spaces", "all", "none", "")]
    [InlineData("two spaces", "0.0.0.0/0", "off", "--quiet")]
    [InlineData("quotes", "all", "none", "")]
    [InlineData("wildcard", "all", "none", "")]
    [InlineData("relative", "all", "none", "")]
    [InlineData("dot in the path", "all", "none", "")]
    [InlineData("every file", "all", "none", "")]
    [InlineData("another file", "all", "none", "")]
    [InlineData("another file", "::/0", "none", "--quiet")]
    [InlineData("the key only", "all", "none", "")]
    public void A_line_of_the_site_that_lets_everyone_in_is_said_beside_a_narrow_kept_list(string form, string entry, string state, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (form != "exact") host.IncludeTheListAs(form);
        host.AllowInTheSite(entry);
        if (state == "off") host.CloudChosenAndNotInForce();

        var run = host.Check(option);

        var warning = Assert.Single(Lines(run), l => l.Contains("LETS EVERYONE IN", StringComparison.Ordinal));
        Assert.StartsWith("lock     the page: ", warning);
        Assert.Contains($"\"{entry}\"", warning);
        // No command of the list takes away a line of the site: the installer writes the site again.
        Assert.Contains("install.sh", warning);
        Assert.DoesNotContain("xrc-page allow remove", run.Output);
        if (form != "exact") AssertNoCountAndNoCommandOfTheList(run);
    }

    [Theory]
    [InlineData("two spaces")]
    [InlineData("quotes")]
    [InlineData("wildcard")]
    [InlineData("relative")]
    [InlineData("dot in the path")]
    [InlineData("every file")]
    [InlineData("another file")]
    [InlineData("the key only")]
    public void The_command_of_the_list_still_refuses_on_a_hand_written_include(string form)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.IncludeTheListAs(form);
        host.KeepList([.. host.FirstList, "all"]);
        var before = host.Everything();

        var run = host.Page("allow", "remove", "all");

        Assert.NotEqual(0, run.Exit);
        Assert.Equal(before, host.Everything());
    }

    // ------------------------------------------------------------ an older site and a kept list that lets everyone in

    // The installer prefers the kept file to the list written in the site: following the line would open the page.
    [Theory]
    [InlineData("all", "none", "")]
    [InlineData("all", "none", "--quiet")]
    [InlineData("0.0.0.0/0", "none", "")]
    [InlineData("all", "off", "")]
    [InlineData("0.0.0.0/0", "off", "--quiet")]
    public void On_an_older_site_a_kept_word_that_lets_everyone_in_is_said_as_what_the_next_install_would_apply(string entry, string state, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("127.0.0.1", "::1", "203.0.113.10");
        if (state == "off") host.CloudChosenAndNotInForce();
        host.KeepList([.. host.FirstList, entry]);

        var run = host.Check(option);

        var said = Assert.Single(Lines(run), l => l.Contains("next install", StringComparison.OrdinalIgnoreCase));
        Assert.Matches($@"(?<![\w.:/]){Regex.Escape(entry)}(?![\w.:/])", said);
        Assert.Contains("LETS EVERYONE IN", said);
        Assert.Contains("DASHBOARD_ALLOW", said);
        Assert.Contains("install.sh", said);
        AssertNoCountAndNoCommandOfTheList(run);
    }

    [Fact]
    public void On_an_older_site_an_ordinary_kept_list_says_nothing_of_the_next_install()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("127.0.0.1", "::1", "203.0.113.10");
        host.KeepList([.. host.FirstList, "198.51.100.7"]);

        var run = host.Check("");

        Assert.Contains("install.sh", run.Output);
        AssertNoCountAndNoCommandOfTheList(run);
        Assert.DoesNotContain("next install", run.Output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("everyone", FirstOfThePage(run), StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------- allow.conf, the file nginx reads, and the kept list (T057)

    // The kept list is narrow and nginx lets everyone in: the "all" or the wide network was taken out of the kept file by
    // hand and the installer was not run.
    [Theory]
    [InlineData("all", "none", "")]
    [InlineData("all", "none", "--quiet")]
    [InlineData("0.0.0.0/0", "none", "")]
    [InlineData("::/0", "none", "--quiet")]
    [InlineData("all", "list", "")]
    [InlineData("all", "off", "")]
    [InlineData("0.0.0.0/0", "off", "--quiet")]
    public void A_line_of_allow_conf_that_lets_everyone_in_is_said_beside_a_narrow_kept_list(string entry, string state, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        Arrange(host, state);
        host.EditAllowConfByHand([.. host.FirstList, "203.0.113.10", entry]);

        var run = host.Check(option);

        var warning = Assert.Single(Lines(run), l => l.Contains("LETS EVERYONE IN", StringComparison.Ordinal));
        Assert.StartsWith("lock     the page: ", warning);
        Assert.Matches($@"(?<![\w.:/]){Regex.Escape(entry)}(?![\w.:/])", warning);
        Assert.DoesNotContain("beyond the default", run.Output);
        AssertDifferenceSaid(run);
    }

    // The kept file is refused, so nothing can be compared: what nginx reads is still rated.
    [Theory]
    [InlineData("DASHBOARD_ALLOW=\"all host.example\"\n", "none", "")]
    [InlineData("DASHBOARD_ALLOW=\"all host.example\"\n", "off", "--quiet")]
    [InlineData("DASHBOARD_ALLOW=\"203.0.113.10\"\nonly the office\n", "none", "--quiet")]
    public void Over_a_kept_file_that_is_refused_a_line_of_allow_conf_that_lets_everyone_in_is_still_said(string kept, string state, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        Arrange(host, state);
        host.EditAllowConfByHand([.. host.FirstList, "all"]);
        File.WriteAllText(host.Network, kept);

        var run = host.Check(option);

        Assert.Contains(Lines(run), l => l.StartsWith($"OFF      the page's list: {host.Network}: ", StringComparison.Ordinal));
        var warning = Assert.Single(Lines(run), l => l.Contains("LETS EVERYONE IN", StringComparison.Ordinal));
        Assert.StartsWith("lock     the page: ", warning);
        Assert.Contains("\"all\"", warning);
        Assert.DoesNotContain("beyond the default", run.Output);
    }

    // One address more or less in either file, or no allow.conf at all: a part that is off, and no count of the kept list.
    [Theory]
    [InlineData("only in allow.conf", "none", "")]
    [InlineData("only in allow.conf", "list", "--quiet")]
    [InlineData("only in allow.conf", "off", "")]
    [InlineData("only in the kept file", "none", "--quiet")]
    [InlineData("only in the kept file", "list", "")]
    [InlineData("only in the kept file", "off", "--quiet")]
    [InlineData("no allow.conf", "none", "")]
    [InlineData("no allow.conf", "off", "")]
    [InlineData("no kept file", "none", "")]
    public void An_allow_conf_that_does_not_say_the_kept_list_is_a_part_that_is_off_with_no_count(string difference, string state, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        Arrange(host, state);
        var whole = host.Check(option);
        switch (difference)
        {
            case "only in allow.conf": host.EditAllowConfByHand([.. host.FirstList, "203.0.113.10", "198.51.100.7"]); break;
            case "only in the kept file": host.EditAllowConfByHand(host.FirstList); break;
            case "no allow.conf": host.RemoveAllowConf(); break;
            // The initial list is then the kept one, and nginx has one address more.
            case "no kept file": File.Delete(host.Network); break;
            default: throw new ArgumentOutOfRangeException(nameof(difference), difference, null);
        }

        var run = host.Check(option);

        AssertDifferenceSaid(run);
        Assert.DoesNotContain("beyond the default", run.Output);
        Assert.DoesNotContain("LETS EVERYONE IN", run.Output);
        Assert.Equal(OffCount(whole) + 1, OffCount(run));
        Assert.Equal(1, run.Exit);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("off")]
    public void The_same_entries_in_another_order_are_the_same_list(string state)
    {
        if (NoBash()) return;
        using var host = new Host();
        Arrange(host, state);
        var usual = host.Check("");
        host.EditAllowConfByHand([.. new[] { "203.0.113.10" }.Concat(host.FirstList.Reverse())]);

        var run = host.Check("");

        Assert.Equal(OffCount(usual), OffCount(run));
        Assert.DoesNotContain("allow.conf", run.Output);
        if (state == "none") Assert.Equal(ListLine("1 entry"), FirstOfThePage(run));
    }

    [Fact]
    public void The_allow_conf_the_command_writes_is_not_called_different()
    {
        if (NoBash()) return;
        using var host = new Host();
        var added = host.Page("allow", "add", "198.51.100.7");
        Assert.True(added.Exit == 0, added.Output);

        var run = host.Check("");

        Assert.Equal(ListLine("2 entries"), FirstOfThePage(run));
        Assert.DoesNotContain("allow.conf", run.Output);
    }

    // Said once, from the kept list or from allow.conf, not from both.
    [Theory]
    [InlineData("all")]
    [InlineData("0.0.0.0/0")]
    public void A_kept_word_in_force_that_lets_everyone_in_is_said_in_one_line_only(string entry)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.KeepList([.. host.FirstList, entry]);

        var run = host.Check("");

        Assert.Single(Lines(run), l => l.Contains("LETS EVERYONE IN", StringComparison.Ordinal));
        Assert.DoesNotContain("allow.conf", run.Output);
    }

    // The way a run of the command leaves the two files apart: nginx does not confirm the reload, allow.conf cannot be
    // put back, and the advised "lock verify" then takes the mark away.
    [Fact]
    public void After_a_change_that_could_not_be_undone_and_lock_verify_the_check_says_the_difference()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.ReloadAndRestoreFail();
        var added = host.Page("allow", "add", "198.51.100.7");
        Assert.True(added.Exit == 1, added.Output);
        host.WorkAgain();
        var verified = host.Page("lock", "verify");
        Assert.True(verified.Exit == 0, verified.Output);

        var run = host.Check("");

        AssertDifferenceSaid(run);
        Assert.DoesNotContain("beyond the default", run.Output);
        Assert.DoesNotContain("nginx has not taken", run.Output);
    }

    // ------------------------------------------------------------------------------------------------------ helpers

    private static void Arrange(Host host, string state)
    {
        if (state == "list") host.Keep("lock=list\nset=2026-01-01T09:00:00Z\nby=person\n");
        else if (state == "off") host.CloudChosenAndNotInForce();
        else Assert.Equal("none", state);
    }

    // The words of the line are not in the contract: its prefix, the file it names and the remedy are asked.
    private static void AssertDifferenceSaid(Run run)
    {
        var lines = Lines(run);
        var at = lines.FindIndex(l => l.StartsWith("OFF      ", StringComparison.Ordinal) && l.Contains("allow.conf", StringComparison.Ordinal));
        Assert.True(at >= 0, "no part off about allow.conf:\n" + run.Output);
        Assert.StartsWith("         fix: ", lines[at + 1]);
        Assert.Contains("install.sh", lines[at + 1]);
    }

    // The state on a site of an older version, with no kept file or with one that holds one ordinary entry.
    private static void Older(Host host, string state, bool keptFile)
    {
        if (!keptFile) File.Delete(host.Network);
        if (state == "list") host.Keep("lock=list\nset=2026-01-01T09:00:00Z\nby=person\n");
        else if (state == "off") host.CloudChosenAndNotInForce();
        else Assert.Equal("none", state);
        // The state the case is about is the one the command sees.
        Assert.StartsWith($"state\t{state}\n", host.Page("lock", "state").Output);
    }

    private static void AssertNoListOfThisVersion(Run run)
    {
        Assert.True(run.Exit == 0, run.Output);
        Assert.DoesNotContain("beyond the default", run.Output);
        Assert.DoesNotContain("xrc-page allow", run.Output);
        Assert.Contains("install.sh", run.Output);
    }

    // "older version" may be named as one possibility beside a change by hand, never as the fact.
    private static void AssertNoCountAndNoCommandOfTheList(Run run)
    {
        Assert.DoesNotContain("beyond the default", run.Output);
        Assert.DoesNotContain("xrc-page allow", run.Output);
        Assert.All(Lines(run).Where(l => l.Contains("older version", StringComparison.Ordinal)),
            l => Assert.Contains("by hand", l));
    }

    // What follows the OFF line of a mode that is not in force, and its fix.
    private static List<string> AfterNotInForce(Run run)
    {
        var lines = Lines(run);
        var at = lines.FindIndex(l => l.StartsWith("OFF      the page: the firewall of Azure does NOT decide now", StringComparison.Ordinal));
        Assert.True(at >= 0, run.Output);
        return lines[(at + 2)..];
    }

    private static bool NoBash() => OperatingSystem.IsWindows() || !File.Exists("/bin/bash");

    private static string DaysAgo(int days) => DateTime.UtcNow.Date.AddDays(-days).ToString("yyyy-MM-dd'T'00:00:00'Z'", CultureInfo.InvariantCulture);

    private static List<string> Lines(Run run) => [.. run.Output.Split('\n')];

    // The first line of the check that speaks of the page.
    private static string FirstOfThePage(Run run) => Lines(run).FirstOrDefault(l => Regex.IsMatch(l, @"(?i)\bpage\b")) ?? "";

    private static int OffCount(Run run)
    {
        var count = Regex.Match(run.Output, @"NOT WHOLE: (\d+) part\(s\) off");
        return count.Success ? int.Parse(count.Groups[1].Value, CultureInfo.InvariantCulture) : 0;
    }

    private static void AssertOff(Run run, string off, string fix)
    {
        var lines = Lines(run);
        var at = lines.IndexOf(off);
        Assert.True(at >= 0, run.Output);
        Assert.Equal(fix, lines[at + 1]);
    }

    private sealed record Run(int Exit, string Output);

    private sealed class Host : IDisposable
    {
        private const string AzureTag = "7783-7084-3265-9085-8269-3286-77";
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-lines-");

        public Host()
        {
            foreach (var folder in new[]
                     {
                         "bin", "run/sentinel-page", "stub", "sys/class/dmi/id", "usr/local/lib/intrusion-sentinel", "opt/intrusion-sentinel",
                         "etc/intrusion-sentinel", "etc/nginx/sentinel-dashboard", "etc/nginx/sites-available", "etc/nginx/sites-enabled",
                     })
                Directory.CreateDirectory(At(folder));
            File.WriteAllText(Tag, AzureTag + "\n");
            FirstList = Regex.Match(File.ReadAllText(RepoFile("deploy", "linux", "page-network.sh")), "(?m)^DASHBOARD_FIRST_ALLOW=\"([^\"]+)\"")
                .Groups[1].Value.Split(' ');
            KeepList([.. FirstList, "203.0.113.10"]);
            var allow = AllowConf;
            // The three lines of a site of this version, with the paths as this host writes them.
            var site = At("etc/nginx/sites-available/sentinel-dashboard");
            File.WriteAllText(site, $"server {{\n    listen 9443 ssl;\n    include {At("run")}/sentinel-page/cloud*.conf;\n    include {allow};\n    deny all;\n}}\n");
            File.CreateSymbolicLink(At("etc/nginx/sites-enabled/sentinel-dashboard"), site);
            StandIns();
        }

        private string At(string path) => Path.Combine(_dir.FullName, path);
        private string Tag => At("sys/class/dmi/id/chassis_asset_tag");
        public string Record => At("etc/intrusion-sentinel/page-lock");
        public string ReadingFile => At("etc/intrusion-sentinel/page-firewall.reading");
        public string Network => At("etc/intrusion-sentinel/page-network.env");
        public string Witness => At("was-run");
        public string[] FirstList { get; }

        private string AllowConf => At("etc/nginx/sentinel-dashboard/allow.conf");
        private bool _older;

        /// <summary>A list kept and applied: the kept file and allow.conf say it, as the installer leaves them. A site of
        /// an older version has no allow.conf.</summary>
        public void KeepList(params string[] entries)
        {
            File.WriteAllText(Network, $"DASHBOARD_ALLOW=\"{string.Join(' ', entries)}\"\nDASHBOARD_PORT=9443\n");
            if (!_older) EditAllowConfByHand(entries);
        }

        /// <summary>allow.conf alone: a change of one of the two files that was not applied to the other.</summary>
        public void EditAllowConfByHand(params string[] entries) =>
            File.WriteAllText(AllowConf, "# of the installer\nallow 127.0.0.1;\nallow ::1;\n" +
                                         string.Concat(entries.Where(a => a is not ("127.0.0.1" or "::1")).Select(a => $"allow {a};\n")));

        public void RemoveAllowConf() => File.Delete(AllowConf);

        /// <summary>systemctl does not confirm a reload, and the allow.conf of before cannot be moved back.</summary>
        public void ReloadAndRestoreFail()
        {
            Program("bin/systemctl", "[[ \"$*\" != \"reload nginx\" ]] || exit 1\n");
            Program("bin/mv", "[[ \"$*\" != *allow.conf.before* ]] || exit 1\nexec /bin/mv \"$@\"\n");
        }

        public void WorkAgain()
        {
            Program("bin/systemctl", "exit 0\n");
            File.Delete(At("bin/mv"));
        }
        public void Keep(string record) => File.WriteAllText(Record, record);
        public void Marker() => File.WriteAllText(At("run/sentinel-page/cloud.conf"), "allow all;\n");
        public void Mark() => File.WriteAllText(At("run/sentinel-page/.pending"), "");
        public void NotAzure() => File.WriteAllText(Tag, "To Be Filled By O.E.M.\n");
        public void SignInWithEntra() => File.WriteAllText(At("etc/intrusion-sentinel/page.env"), "Page__SignIn=entra\n");

        /// <summary>The record, the reading and the marker as a run of the guided setup leaves them.</summary>
        public void CloudInForce(string at = "2026-01-01T09:00:00Z", string verdict = "some", int sources = 3, string network = "yes",
            int groups = 1, int port = 9443)
        {
            Keep($"lock=cloud\nmachine={Machine}\nvmid={VmId}\nset={at}\nby=setup\n");
            File.WriteAllText(ReadingFile, $"at={at}\nverdict={verdict}\ngroups={groups}\nsources={sources}\nnetwork={network}\nport={port}\n");
            Marker();
        }

        /// <summary>The choice of the firewall of Azure recorded, and no marker.</summary>
        public void CloudChosenAndNotInForce() => Keep($"lock=cloud\nmachine={Machine}\nvmid={VmId}\nset=2026-01-01T09:00:00Z\nby=setup\n");

        /// <summary>A container, as the installer tells one: the file docker leaves at the root.</summary>
        public void InAContainer() => File.WriteAllText(At(".dockerenv"), "");

        /// <summary>The site of this version with its include of the list edited by hand.</summary>
        public void IncludeTheListAs(string form)
        {
            var folder = At("etc/nginx/sentinel-dashboard");
            var written = $"include {folder}/allow.conf;";
            var edited = form switch
            {
                "two spaces" => $"include  {folder}/allow.conf;",
                "quotes" => $"include \"{folder}/allow.conf\";",
                "wildcard" => $"include {folder}/allow*.conf;",
                "relative" => "include sentinel-dashboard/allow.conf;",
                "dot in the path" => $"include {folder}/./allow.conf;",
                "every file" => $"include {folder}/*.conf;",
                "another file" => $"include {folder}/allowed-partners.conf;",
                "the key only" => $"include {folder}/key.conf;",
                _ => throw new ArgumentOutOfRangeException(nameof(form), form, null),
            };
            var site = At("etc/nginx/sites-available/sentinel-dashboard");
            var text = File.ReadAllText(site);
            Assert.Contains(written, text);
            File.WriteAllText(site, text.Replace(written, edited, StringComparison.Ordinal));
        }

        /// <summary>An "allow" line written by hand in the site, before "deny all".</summary>
        public void AllowInTheSite(string entry)
        {
            var site = At("etc/nginx/sites-available/sentinel-dashboard");
            var text = File.ReadAllText(site);
            Assert.Contains("    deny all;", text);
            File.WriteAllText(site, text.Replace("    deny all;", $"    allow {entry};\n    deny all;", StringComparison.Ordinal));
        }

        /// <summary>The site of release 0.22.x: the list inline and no file of the list beside it. It includes its key
        /// from the same folder, as every site of that release does; an include of the list in a comment is not one.</summary>
        public void OldSite(params string[] allow)
        {
            _older = true;
            File.Delete(AllowConf);
            File.WriteAllText(At("etc/nginx/sites-available/sentinel-dashboard"),
                $"server {{\n    listen 9443 ssl;\n    include {At("etc/nginx/sentinel-dashboard")}/key.conf;\n" +
                $"    # include {At("etc/nginx/sentinel-dashboard")}/allow.conf;\n    # allow all;\n" + string.Concat(allow.Select(a => $"    allow {a};\n")) +
                "    deny all;\n    location / { return 404; }\n}\n");
        }

        public List<string> Calls => File.Exists(At("stub/calls")) ? [.. File.ReadAllLines(At("stub/calls"))] : [];

        /// <summary>Every file of the settings and of memory, with its content.</summary>
        public string[] Everything() =>
        [
            .. new[] { "etc/intrusion-sentinel", "run" }
                .SelectMany(folder => Directory.GetFiles(At(folder), "*", SearchOption.AllDirectories))
                .Order(StringComparer.Ordinal)
                .Select(f => f + ":" + Convert.ToBase64String(File.ReadAllBytes(f))),
        ];

        private void Program(string path, string body)
        {
            File.WriteAllText(At(path), "#!/bin/bash\n" + body);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(At(path), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        private void StandIns()
        {
            const string log = "printf '%s\\n' \"${0##*/} $*\" >> \"$STUB/calls\"\n";
            Program("bin/curl", log + "[[ \"$*\" != *healthz* ]] || exit 0\n" +
                                $"if [[ \"$*\" == *\"/compute/vmId?\"* ]]; then printf '%s' '{VmId}'; else printf '%s' '{Machine}'; fi\n");
            Program("bin/nginx", log);
            Program("bin/systemctl", log);
            Program("bin/sleep", log);
            Program("bin/chgrp", "exit 0\n");
            Program("bin/chown", "exit 0\n");
            Program("bin/flock", "exit 0\n");
            Program("bin/timeout", "shift\nexec \"$@\"\n");
            Program("bin/runuser", "shift 2\n[[ \"${1:-}\" != -- ]] || shift\nexec \"$@\"\n");
            Program("bin/sudo", "echo 'stand-in: sudo is never run' >&2\nexit 99\n");
            Program("bin/systemd-detect-virt", "echo none\nexit 1\n");
            Program("bin/hostname", "if [[ \"${1:-}\" == -I ]]; then echo 192.0.2.10; else echo host.example; fi\n");
            // The machines of the package have GNU date. Where this computer's has no -d, it is given the same answer.
            Program("bin/date", "if /bin/date -d '2000-01-01T00:00:00Z' +%s >/dev/null 2>&1; then exec /bin/date \"$@\"; fi\n" +
                                "args=() when=''\n" +
                                "while [[ $# -gt 0 ]]; do case \"$1\" in\n" +
                                "  -d|--date) when=\"$2\"; shift 2 ;;\n" +
                                "  -ud) args+=(-u); when=\"$2\"; shift 2 ;;\n" +
                                "  --date=*) when=\"${1#--date=}\"; shift ;;\n" +
                                "  *) args+=(\"$1\"); shift ;;\n" +
                                "esac; done\n" +
                                "[[ -n \"$when\" ]] || exec /bin/date \"${args[@]}\"\n" +
                                "when=\"${when%Z}\"\n" +
                                "case ${#when} in 10) when=\"${when}T00:00:00\" ;; 16) when=\"$when:00\" ;; esac\n" +
                                "s=\"$(/bin/date -u -j -f '%Y-%m-%dT%H:%M:%S' \"$when\" +%s)\" || exit 1\n" +
                                "exec /bin/date -r \"$s\" \"${args[@]}\"\n");
            Program("opt/intrusion-sentinel/IntrusionSentinel.Server", "[[ \"$1 $2\" != \"page list\" ]] || printf 'anna\\tadministrator\\n'\n");
        }

        // Every folder of the system a script names is the one here.
        private string Moved(string text) =>
            Regex.Replace(text, @"/(etc|run|opt|sys|var/lib|usr/local/sbin|usr/local/lib)/|/\.dockerenv",
                m => m.Value == "/.dockerenv" ? At(".dockerenv")
                    : m.Groups[1].Value == "usr/local/sbin" ? At("bin") + "/"
                    : At(m.Groups[1].Value) + "/");

        // A copy of a command: its folders are here, its PATH finds the stand-ins first, and it does not ask for root.
        private string Command(string name)
        {
            var text = File.ReadAllText(RepoFile("deploy", "linux", name)).Replace("\r", "", StringComparison.Ordinal);
            var path = new Regex("(?m)^export PATH=.*$");
            var root = new Regex(@"(?m)^if \[\[ \$EUID -ne 0 \]\]; then exec sudo .*$");
            // Without these two replacements the copy would reach the real programs of this computer.
            Assert.Matches(path, text);
            Assert.Matches(root, text);
            text = root.Replace(path.Replace(text, "@@PATH@@"), "");
            text = Moved(text).Replace("@@PATH@@", $"export PATH='{At("bin")}':/usr/bin:/bin");
            Program("bin/" + name, text[(text.IndexOf('\n') + 1)..]);
            return At("bin/" + name);
        }

        private Run Bash(string script, string[] args)
        {
            File.WriteAllText(At("usr/local/lib/intrusion-sentinel/page-network.sh"),
                Moved(File.ReadAllText(RepoFile("deploy", "linux", "page-network.sh"))));
            var psi = new ProcessStartInfo("/bin/bash", [script, .. args])
                { RedirectStandardError = true, RedirectStandardOutput = true, RedirectStandardInput = true, WorkingDirectory = _dir.FullName };
            foreach (var name in psi.Environment.Keys.Where(k => k.StartsWith("DASHBOARD_", StringComparison.Ordinal)).ToList())
                psi.Environment.Remove(name);
            psi.Environment.Remove("container");
            psi.Environment["STUB"] = At("stub");
            psi.Environment["PATH"] = At("bin") + ":/usr/bin:/bin";
            using var p = Process.Start(psi)!;
            p.StandardInput.Close();
            var errors = p.StandardError.ReadToEndAsync();
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return new Run(p.ExitCode, output + errors.Result);
        }

        public Run Page(params string[] args) => Bash(Command("xrc-page"), args);

        public Run Check(string option)
        {
            Command("xrc-page");
            return Bash(Command("xrc-check"), option.Length == 0 ? [] : [option]);
        }

        /// <summary>The check with an xrc-page that says nothing and fails.</summary>
        public Run CheckWithNoAnswer(string option)
        {
            Program("bin/xrc-page", "exit 1\n");
            return Bash(Command("xrc-check"), option.Length == 0 ? [] : [option]);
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
