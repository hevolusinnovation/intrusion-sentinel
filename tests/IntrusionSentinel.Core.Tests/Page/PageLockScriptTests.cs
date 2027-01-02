using System.Diagnostics;
using System.Text.RegularExpressions;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary><c>xrc-page lock</c> (specification 019, user story 1), the unit that runs it at a boot and the lines of
/// <c>xrc-check</c>. Copies of the scripts whose folders are in a temporary one are run with stand-ins for curl (Azure's
/// metadata answer), nginx, systemctl and sleep. No root, no network, no wait.</summary>
public sealed class PageLockScriptTests
{
    private const string Machine = "/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example";
    private const string Other = "/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-copy";
    private const string ReadAt = "2026-01-01T09:00:00Z";
    private const string VmId = "11111111-2222-3333-4444-555555555555";
    private const string OtherVmId = "66666666-7777-8888-9999-000000000000";

    private static readonly string[] SetupArgs =
        ["lock", "azure", "--machine", Machine, "--verdict", "some", "--groups", "1", "--sources", "3", "--network", "yes", "--read-at", ReadAt];

    private const string NowDecides = "The firewall of Azure now decides who reaches the page. The machine's list (1 entry beyond the default) is kept and not used.";
    private const string NoAnswer = "Azure did not say which machine this is at the last start";

    // ---------------------------------------------------------------------------------------- the setup turns it on

    [Fact]
    public void The_setup_turns_the_cloud_lock_on_with_its_record_its_reading_and_the_marker()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page(SetupArgs);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(NowDecides, run.Output);
        var record = File.ReadAllText(host.Record);
        Assert.Contains("cloud", record);
        Assert.Contains("setup", record);
        Assert.Contains(Machine, record, StringComparison.OrdinalIgnoreCase);
        var reading = File.ReadAllText(host.Reading);
        Assert.Contains("some", reading);
        Assert.Contains("9443", reading);
        Assert.Contains("2026-01-01", reading);
        AssertMarker(host);
        if (!OperatingSystem.IsWindows())
        {
            const UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;
            Assert.Equal(mode, File.GetUnixFileMode(host.Record));
            Assert.Equal(mode, File.GetUnixFileMode(host.Reading));
        }
    }

    [Fact]
    public void Turning_the_cloud_lock_on_reloads_nginx_only_after_its_check()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page(SetupArgs);

        Assert.True(run.Exit == 0, run.Output);
        var calls = host.Calls;
        var check = calls.FindIndex(c => c.StartsWith("nginx -t", StringComparison.Ordinal));
        var reload = calls.FindIndex(IsReload);
        Assert.True(check >= 0 && reload > check, string.Join('\n', calls));
    }

    [Fact]
    public void A_configuration_nginx_refuses_is_not_reloaded()
    {
        if (NoBash()) return;
        using var host = new Host { NginxRefuses = true };

        host.Page(SetupArgs);

        Assert.DoesNotContain(host.Calls, IsReload);
    }

    [Fact]
    public void Turning_the_cloud_lock_on_leaves_the_kept_list_and_the_nginx_files_as_they_were()
    {
        if (NoBash()) return;
        using var host = new Host();
        var before = host.Snapshot(host.Network, host.AllowConf, host.ListedConf, host.Site);

        var run = host.Page(SetupArgs);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(before, host.Snapshot(host.Network, host.AllowConf, host.ListedConf, host.Site));
    }

    // AC-005 (FR-002): the slowing of wrong passwords and the ban stay where the cloud firewall decides.
    [Fact]
    public void The_jail_and_the_slowing_stay_when_the_cloud_firewall_decides()
    {
        if (NoBash()) return;
        using var host = new Host();
        var before = host.Snapshot(host.Site, host.Jail);

        Assert.Equal(0, host.Page(SetupArgs).Exit);
        Assert.Equal(0, host.Page("lock", "verify").Exit);

        Assert.Equal(before, host.Snapshot(host.Site, host.Jail));
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("fail2ban-client", StringComparison.Ordinal));
        // The marker changes who nginx lets in, and nothing of the log the jail reads or of the address the server counts.
        AssertMarker(host);
        var dashboard = File.ReadAllText(RepoFile("deploy", "linux", "dashboard.sh"));
        var site = dashboard[dashboard.IndexOf("<<SITE", StringComparison.Ordinal)..dashboard.IndexOf("\nSITE\n", StringComparison.Ordinal)];
        Assert.Contains("access_log $DASHBOARD_LOG;", site);
        Assert.Contains(@"proxy_set_header X-Real-IP \$remote_addr;", site);
    }

    // ------------------------------------------------------------------------------------------- refused, and why

    public static TheoryData<string, string, string> SetupRefusals() => new()
    {
        { "--machine", Other, "this machine is not the machine the setup named. Nothing changed." },
        { "--machine", "vm-example", "" },
        { "--machine", Machine + "/extensions/x", "" },
        { "--verdict", "none", "" },
        { "--verdict", "unread", "" },
        { "--verdict", "some; touch x", "" },
        { "--verdict", "everyone", "the port is open to everyone and people sign in with a password. Nothing changed." },
        { "--groups", "one", "" },
        { "--sources", "-1", "" },
        { "--network", "maybe", "" },
        { "--read-at", "yesterday", "" },
    };

    [Theory]
    [MemberData(nameof(SetupRefusals))]
    public void A_value_of_the_setup_that_is_not_right_changes_nothing(string option, string value, string said)
    {
        if (NoBash()) return;
        using var host = new Host();
        var args = SetupArgs.ToArray();
        args[Array.IndexOf(args, option) + 1] = value;

        var run = host.Page(args);

        Assert.NotEqual(0, run.Exit);
        if (said.Length > 0)
        {
            Assert.Equal(1, run.Exit);
            Assert.Contains("xrc-page: " + said, run.Output);
        }
        AssertNothingTurnedOn(host);
    }

    [Fact]
    public void Open_to_everyone_is_accepted_when_people_sign_in_with_Entra()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        var args = SetupArgs.ToArray();
        args[Array.IndexOf(args, "--verdict") + 1] = "everyone";

        var run = host.Page(args);

        Assert.True(run.Exit == 0, run.Output);
        AssertMarker(host);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void On_a_machine_that_does_not_answer_as_Azure_the_command_refuses(bool fromTheSetup)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        host.Answers((string?)null);

        var run = host.Page(fromTheSetup ? SetupArgs : ["lock", "azure"]);

        Assert.Equal(1, run.Exit);
        Assert.Contains("xrc-page: this machine does not answer as a machine of Azure. The firewall of Azure cannot decide here. Nothing changed.", run.Output);
        AssertNothingTurnedOn(host);
    }

    [Fact]
    public void By_hand_with_the_password_sign_in_it_refuses()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("lock", "azure");

        Assert.Equal(1, run.Exit);
        Assert.Contains("xrc-page: people sign in with a password, and this machine cannot read the firewall of Azure. " +
                        "Run the guided setup, which reads it, or turn the Microsoft Entra ID sign-in on first (sudo xrc-page entra). Nothing changed.", run.Output);
        AssertNothingTurnedOn(host);
    }

    [Fact]
    public void By_hand_with_Entra_it_turns_on_and_records_that_the_firewall_was_never_read()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();

        var run = host.Page("lock", "azure");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(NowDecides, run.Output);
        Assert.Contains("person", File.ReadAllText(host.Record));
        Assert.Contains("unread", File.ReadAllText(host.Reading));
        AssertMarker(host);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void In_a_container_the_list_decides_and_the_command_refuses(bool fromTheSetup)
    {
        if (NoBash()) return;
        using var host = new Host { Container = true };
        host.SignInWithEntra();

        var run = host.Page(fromTheSetup ? SetupArgs : ["lock", "azure"]);

        Assert.Equal(1, run.Exit);
        Assert.Contains("xrc-page: in a container the machine's list decides. Nothing changed.", run.Output);
        AssertNothingTurnedOn(host);
    }

    [Theory]
    [InlineData("lock", "cloud")]
    [InlineData("lock", "verify", "now")]
    [InlineData("lock", "machine", "--by", "someone")]
    [InlineData("lock", "machine", "--for-setup", "now")]
    [InlineData("lock", "state", "now")]
    public void A_lock_command_that_is_not_one_is_a_usage_error(params string[] args)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page(args);

        Assert.Equal(2, run.Exit);
        AssertNothingTurnedOn(host);
    }

    // --------------------------------------------------------------------------- FR-013: no list where Azure decides

    private const string RefusalOfAllow =
        "On this machine the firewall of Azure decides who reaches the page. The machine's list is not needed and not used.\n" +
        "Write the rule in Azure: the machine -> Networking -> an inbound rule, TCP, destination port 9443, from your addresses.\n" +
        "For two locks (the firewall of Azure and this machine's list): sudo xrc-page lock machine\n";

    // The port of the contract's text is the page's port, 9443 on this machine.
    [Theory]
    [InlineData(1, "allow", "add", "198.51.100.20")]
    [InlineData(1, "allow", "remove", "203.0.113.10")]
    [InlineData(0, "allow", "list")]
    public void Where_the_cloud_firewall_decides_the_command_of_the_list_changes_nothing_and_says_where_the_rule_is(int exit, params string[] args)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        var before = host.Snapshot(host.Network, host.AllowConf, host.ListedConf, host.Record);

        var run = host.Page(args);

        Assert.Equal(exit, run.Exit);
        Assert.Contains(RefusalOfAllow, run.Output);
        Assert.DoesNotContain("203.0.113.10", run.Output);
        Assert.Equal(before, host.Snapshot(host.Network, host.AllowConf, host.ListedConf, host.Record));
    }

    // ------------------------------------------------------------------------------------------ show, and go back

    [Fact]
    public void With_no_choice_made_lock_says_that_the_list_decides()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("lock");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("lock: the machine's own list decides.\n", run.Output);
        AssertNothingTurnedOn(host);
    }

    [Fact]
    public void Lock_says_who_set_the_cloud_firewall_and_that_it_is_in_force()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        var before = host.Snapshot(host.Record, host.Reading, host.Marker);

        var run = host.Page("lock");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Matches(@"(?m)^lock: the firewall of Azure decides\. Set by the guided setup on \d{4}-\d{2}-\d{2}\. In force: this machine answers as the machine of the setup\.$", run.Output);
        Assert.Equal(before, host.Snapshot(host.Record, host.Reading, host.Marker));
    }

    [Theory]
    [InlineData("no answer", "Azure did not say which machine this is at the last start")]
    [InlineData("another", "this is another machine")]
    [InlineData("not Azure", "this is not a machine of Azure")]
    public void Lock_says_why_the_cloud_firewall_is_not_in_force(string state, string why)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudChosenThenBoot(state);

        var run = host.Page("lock");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains($"lock: the firewall of Azure was chosen, and is NOT in force: {why}", run.Output);
        Assert.Contains("The machine's own list decides.", run.Output);
        Assert.False(File.Exists(host.Marker), "showing the lock turned it on");
    }

    [Fact]
    public void Lock_machine_gives_the_decision_to_the_list_at_once_and_records_that_a_person_chose()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.ForgetCalls();

        var run = host.Page("lock", "machine");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Matches(@"The machine's own list decides now\. The page answers: \d+ entr(y|ies) \(sudo xrc-page allow list\)\.", run.Output);
        Assert.Contains("To give the decision back to Azure: sudo xrc-page lock azure", run.Output);
        Assert.False(File.Exists(host.Marker));
        Assert.Contains(host.Calls, IsReload);
        var record = File.ReadAllText(host.Record);
        Assert.Contains("person", record);
        Assert.DoesNotContain("cloud", record);
        Assert.Matches(@"lock: the machine's own list decides \(chosen by a person on \d{4}-\d{2}-\d{2}\)\. To give the decision back to Azure: sudo xrc-page lock azure",
            host.Page("lock").Output);
        // A boot does not turn it on again.
        host.Boot();
        Assert.Contains("lock: the machine's own list decides", host.Page("lock", "verify").Output);
        Assert.False(File.Exists(host.Marker));
    }

    [Fact]
    public void The_setup_gives_the_decision_back_without_recording_a_person_s_choice()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);

        var run = host.Page("lock", "machine", "--by", "setup");

        Assert.True(run.Exit == 0, run.Output);
        Assert.False(File.Exists(host.Marker));
        var record = File.ReadAllText(host.Record);
        Assert.Contains("setup", record);
        Assert.DoesNotContain("person", record);
        Assert.DoesNotContain("chosen by a person", host.Page("lock").Output);
    }

    // ----------------------------------------------------------------------------- lock verify: at a boot, at an update

    [Fact]
    public void At_a_boot_the_machine_of_the_setup_gets_the_marker_again_also_with_other_capitals()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.Boot();
        host.Answers(Machine.ToUpperInvariant());
        host.ForgetCalls();

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: in force\n", run.Output);
        AssertMarker(host);
        // The metadata service is asked as it must be: its header, no proxy, a limit of time.
        var asked = Assert.Single(host.Asked);
        Assert.Contains("Metadata: true", asked);
        Assert.Contains("--noproxy", asked);
        Assert.Contains("--max-time 5", asked);
    }

    // AC-001: the site of a copy refuses by the list, because at a boot nothing but the check writes the marker.
    [Fact]
    public void A_copy_started_elsewhere_is_closed_by_the_list_before_nginx_answers()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudChosenThenBoot("another");
        var allow = host.Snapshot(host.AllowConf);

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.False(File.Exists(host.Marker));
        Assert.Equal(allow, host.Snapshot(host.AllowConf));
        var unit = File.ReadAllText(RepoFile("deploy", "linux", "sentinel-page-lock.service"));
        Assert.Matches(@"(?m)^Before=.*\bnginx\.service\b", unit);
    }

    [Fact]
    public void Another_machine_s_identifier_writes_no_marker()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.Answers(Other);
        host.ForgetCalls();

        // The marker is there: an answer that names another machine takes it away at once.
        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: not in force (this is another machine)", run.Output);
        Assert.False(File.Exists(host.Marker));
        Assert.Contains(host.Calls, IsReload);
    }

    [Fact]
    public void Three_tries_without_an_answer_write_no_marker_and_one_lost_answer_does_not_matter()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudChosenThenBoot("no answer");

        var none = host.Page("lock", "verify");

        Assert.Equal(0, none.Exit);
        Assert.Contains("lock: not in force (Azure did not say which machine this is, in three tries)", none.Output);
        Assert.False(File.Exists(host.Marker));
        Assert.Equal(3, host.Asked.Count);
        Assert.Equal(["sleep 5", "sleep 5"], host.Calls.Where(c => c.StartsWith("sleep ", StringComparison.Ordinal)));

        host.ForgetCalls();
        host.Answers(null, Machine);
        var second = host.Page("lock", "verify");

        Assert.Contains("lock: in force", second.Output);
        AssertMarker(host);
        Assert.Equal(2, host.Asked.Count);
    }

    [Fact]
    public void At_an_update_no_answer_leaves_things_as_they_are()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.Answers((string?)null);
        host.ForgetCalls();

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: as it was (Azure did not say which machine this is, in three tries)", run.Output);
        AssertMarker(host);
        Assert.DoesNotContain(host.Calls, IsReload);
    }

    // AC-002: something answers at the metadata address outside Azure, with the very identifier of the record.
    [Fact]
    public void An_answer_outside_azure_sets_nothing()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.CloudChosenThenBoot("not Azure");

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: not in force", run.Output);
        Assert.False(File.Exists(host.Marker));
        host.SignInWithEntra();
        var byHand = host.Page("lock", "azure");
        Assert.Equal(1, byHand.Exit);
        Assert.Contains("this machine does not answer as a machine of Azure", byHand.Output);
        Assert.False(File.Exists(host.Marker));
    }

    [Theory]
    [InlineData("<html>sign in to the network</html>")]
    [InlineData("")]
    [InlineData(Machine + "/extensions/x")]
    [InlineData("not " + Machine)]
    [InlineData(Machine + "\nallow all;")]
    public void An_answer_that_is_not_the_identifier_of_a_machine_is_not_one(string answer)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.Boot();
        host.Answers(answer);

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: not in force", run.Output);
        Assert.False(File.Exists(host.Marker));
    }

    [Fact]
    public void A_record_that_cannot_be_read_counts_as_no_record()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.Boot();
        File.WriteAllText(host.Record, $"allow all;\n$(touch {host.Witness})\n");

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: the machine's own list decides", run.Output);
        Assert.False(File.Exists(host.Marker));
        Assert.False(File.Exists(host.Witness), "text of the record was run");
    }

    // ------------------------------------------------------------------------------- the sign-in changes after (T012)

    [Theory]
    [InlineData("everyone", true)]
    [InlineData("unread", true)]
    [InlineData("some", false)]
    public void Turning_Entra_off_gives_the_decision_back_when_the_port_may_be_open_to_everyone(string reading, bool back)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        var args = SetupArgs.ToArray();
        args[Array.IndexOf(args, "--verdict") + 1] = reading;
        var on = host.Page(reading == "unread" ? ["lock", "azure"] : args);
        Assert.True(on.Exit == 0, on.Output);

        var run = host.Page("entra", "off");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(back, run.Output.Contains("With a password the firewall of Azure no longer decides alone: the machine's own list decides now."));
        Assert.Equal(!back, File.Exists(host.Marker));
        host.Boot();
        host.Page("lock", "verify");
        Assert.Equal(!back, File.Exists(host.Marker));
    }

    // T046: one reading of the file for the check and for this. A reading that does not fit whole says nothing, and with
    // nothing said the page may be open to everyone.
    [Theory]
    [InlineData("at", null)]
    [InlineData("at", "yesterday")]
    [InlineData("at", "2999-01-01T09:00:00Z")]
    [InlineData("groups", null)]
    [InlineData("groups", "7")]
    [InlineData("sources", "123456")]
    [InlineData("network", "perhaps")]
    [InlineData("port", null)]
    [InlineData("port", "70000")]
    [InlineData("all but the verdict", null)]
    public void Turning_Entra_off_gives_the_decision_back_when_the_reading_does_not_fit_whole(string field, string? value)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        var on = host.Page(SetupArgs);
        Assert.True(on.Exit == 0, on.Output);
        var lines = File.ReadAllLines(host.Reading)
            .Where(l => field == "all but the verdict" ? l.StartsWith("verdict=", StringComparison.Ordinal) : !l.StartsWith(field + "=", StringComparison.Ordinal))
            .ToList();
        if (value is not null) lines.Add($"{field}={value}");
        Assert.Contains("verdict=some", lines);
        File.WriteAllLines(host.Reading, lines);
        // The check says of this file that it cannot be read.
        Assert.Contains("cannot be read on this machine", host.Page("lock", "--check").Output);

        var run = host.Page("entra", "off");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("With a password the firewall of Azure no longer decides alone: the machine's own list decides now.", run.Output);
        Assert.False(File.Exists(host.Marker), "the page is open to what the damaged reading does not say, with a password");
    }

    [Theory]
    [InlineData("closed")]
    [InlineData("some")]
    [InlineData("wide")]
    public void Turning_Entra_off_keeps_the_cloud_firewall_over_a_whole_reading_that_is_not_everyone(string verdict)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        var args = SetupArgs.ToArray();
        args[Array.IndexOf(args, "--verdict") + 1] = verdict;
        var on = host.Page(args);
        Assert.True(on.Exit == 0, on.Output);
        Assert.DoesNotContain("cannot be read on this machine", host.Page("lock", "--check").Output);

        var run = host.Page("entra", "off");

        Assert.True(run.Exit == 0, run.Output);
        Assert.True(File.Exists(host.Marker), run.Output);
    }

    // FR-006, the machine's half only: after a lock azure that read everyone and failed, and the same one sent again once
    // the pending change is taken, turning Entra off gives the decision back. That the guided setup sends it again is not
    // checked here.
    [Fact]
    public void After_a_failed_reading_of_everyone_the_one_sent_again_makes_turning_Entra_off_give_the_decision_back()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        var everyone = SetupArgs.ToArray();
        everyone[Array.IndexOf(everyone, "--verdict") + 1] = "everyone";
        host.NginxReloadFails = true;
        Assert.Equal(1, host.Page(everyone).Exit);
        host.NginxReloadFails = false;
        Assert.Contains("lock: in force", host.Page("lock", "verify").Output);
        var again = host.Page(everyone);
        Assert.True(again.Exit == 0, again.Output);

        var off = host.Page("entra", "off");

        Assert.True(off.Exit == 0, off.Output);
        Assert.Contains("With a password the firewall of Azure no longer decides alone: the machine's own list decides now.", off.Output);
        Assert.False(File.Exists(host.Marker), "the page is open to everyone with a password");
    }

    // ------------------------------------------------------------------------- the record changes under lock verify

    private static string ChosenList => $"lock=list\nset={ReadAt}\nby=person\n";

    // A person chooses the list while lock verify asks Azure: nginx is never given the marker, not even for a moment.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_list_chosen_while_Azure_is_asked_never_lets_nginx_load_the_marker(bool reloadFails)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: false, mark: false);
        host.RecordBecomesDuringTheQuestion(ChosenList);
        host.NginxReloadFails = reloadFails;

        var run = host.Page("lock", "verify");

        Assert.DoesNotContain("with the marker", host.Reloads);
        Assert.NotEmpty(host.Asked);
        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(ListDecides, run.Output);
        Assert.DoesNotContain("lock: in force", run.Output);
        Assert.False(File.Exists(host.Marker), "the marker stayed");
        Assert.False(File.Exists(host.Pending), "a mark with nothing to take");
        Assert.Equal(ChosenList, File.ReadAllText(host.Record));
    }

    // Chosen later still, while nginx reloads: the marker goes, and nginx is told.
    [Fact]
    public void A_list_chosen_while_nginx_reloads_takes_the_marker_away_again()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: false, mark: false);
        host.RecordBecomesDuringTheReload(ChosenList);

        var run = host.Page("lock", "verify");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(ListDecides, run.Output);
        Assert.DoesNotContain("lock: in force", run.Output);
        Assert.Equal(["with the marker", "without the marker"], host.Reloads);
        Assert.False(File.Exists(host.Marker), "the marker stayed");
        Assert.False(File.Exists(host.Pending), "a mark");
        Assert.Equal(ChosenList, File.ReadAllText(host.Record));
    }

    // ------------------------------------------------------------------------------- updates (FR-003, SC-002, T011)

    [Fact]
    public void Ten_runs_of_the_installer_keep_the_mode_the_record_and_the_kept_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        var before = host.Snapshot(host.Record, host.Reading, host.Marker, host.Network);

        for (var i = 0; i < 10; i++)
        {
            var install = host.Dashboard();
            Assert.True(install.Exit == 0, install.Output);
            var verify = host.Page("lock", "verify");
            Assert.Contains("lock: in force", verify.Output);
        }

        Assert.Equal(before, host.Snapshot(host.Record, host.Reading, host.Marker, host.Network));
    }

    [Fact]
    public void A_run_of_the_installer_never_turns_the_mode_on()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();

        var install = host.Dashboard();
        var verify = host.Page("lock", "verify");

        Assert.True(install.Exit == 0, install.Output);
        Assert.Contains("lock: the machine's own list decides", verify.Output);
        AssertNothingTurnedOn(host);
        var script = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
        Assert.DoesNotMatch(@"(?m)^(?!\s*(#|echo\b))[^\n""']*xrc-page""?\s+lock\s+azure", script);
    }

    [Fact]
    public void The_installer_checks_the_lock_after_the_site_says_that_the_mode_is_kept_and_names_the_setup_on_Azure()
    {
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));

        var site = install.IndexOf("[[ $DASHBOARD -eq 1 ]] && dashboard_setup", StringComparison.Ordinal);
        var verify = Regex.Match(install, @"(?m)^(?!\s*#)[^\n]*xrc-page""? lock verify");
        Assert.True(verify.Success, "install.sh runs xrc-page lock verify");
        Assert.True(site > 0 && verify.Index > site, "after the site is written");
        var said = install.Split('\n').Where(l => l.TrimStart().StartsWith("echo ", StringComparison.Ordinal) || l.Contains("&& echo ")).ToList();
        Assert.Contains(said, l => Regex.IsMatch(l, "(?i)firewall of Azure") && Regex.IsMatch(l, @"\bkept\b"));
        Assert.Contains(said, l => l.Contains("guided setup", StringComparison.Ordinal) && l.Contains("network security group", StringComparison.Ordinal));
    }

    [Fact]
    public void The_unit_runs_the_check_once_before_nginx_and_nothing_runs_it_periodically()
    {
        var unit = File.ReadAllText(RepoFile("deploy", "linux", "sentinel-page-lock.service"));

        Assert.Matches(@"(?m)^Type=oneshot$", unit);
        Assert.Matches(@"(?m)^ExecStart=/usr/local/sbin/xrc-page lock verify$", unit);
        Assert.Single(Regex.Matches(unit, @"(?m)^ExecStart="));
        Assert.Matches(@"(?m)^Before=.*\bnginx\.service\b", unit);
        Assert.Matches(@"(?m)^WantedBy=multi-user\.target$", unit);
        Assert.DoesNotMatch(@"(?m)^(Restart|OnUnitActiveSec|OnCalendar|OnBootSec)=", unit);
        var linux = Path.GetDirectoryName(RepoFile("deploy", "linux", "sentinel-page-lock.service"))!;
        Assert.False(File.Exists(Path.Combine(linux, "sentinel-page-lock.timer")));
    }

    [Fact]
    public void The_package_carries_the_unit_and_no_timer_for_it()
    {
        var package = File.ReadAllText(RepoFile("deploy", "package.sh"));

        Assert.Matches(@"(?m)^cp [^\n]*""\$HERE/deploy/linux/sentinel-page-lock\.service"" [^\n]*""\$DIST/""$", package);
        Assert.DoesNotContain("sentinel-page-lock.timer", package);
    }

    [Fact]
    public void The_installer_installs_records_and_enables_the_unit_only_with_the_page()
    {
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
        var lines = install.Split('\n').Where(l => l.Contains("sentinel-page-lock", StringComparison.Ordinal) && !l.TrimStart().StartsWith('#')).ToList();

        Assert.Contains(lines, l => l.Contains("install -m 0644", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.Contains("managed_record", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.Contains("systemctl enable", StringComparison.Ordinal));
        Assert.DoesNotContain("sentinel-page-lock.timer", install);
        // Never without the page: the installation of the unit stands under the condition of the page.
        var at = install.IndexOf("\"$HERE/sentinel-page-lock.service\"", StringComparison.Ordinal);
        Assert.True(at > 0, "the line that installs the unit");
        var before = install[..at].Split('\n').TakeLast(6);
        Assert.Contains(before, l => l.Contains("$DASHBOARD", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------------------------------ xrc-check (FR-019)

    // The first line of the check that speaks of the page.
    private static string FirstOfThePage(Run run) =>
        run.Output.Split('\n').FirstOrDefault(l => Regex.IsMatch(l, @"(?i)\bpage\b")) ?? "";

    [Theory]
    [InlineData("")]
    [InlineData("--quiet")]
    public void The_check_says_first_that_the_firewall_of_Azure_decides(string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);

        var run = host.Check(option);

        Assert.StartsWith("lock     the page: the firewall of Azure decides.", FirstOfThePage(run));
    }

    // T057: the count is of the kept file, and nginx reads another list.
    [Fact]
    public void Lock_machine_says_that_allow_conf_does_not_say_the_kept_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.EditAllowConfByHand("198.51.100.7");

        var run = host.Page("lock", "machine");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("allow.conf", run.Output);
        Assert.Contains("install.sh", run.Output);
        Assert.False(File.Exists(host.Marker), "the decision was not given back to the list");
    }

    [Fact]
    public void Lock_machine_says_nothing_of_allow_conf_when_it_says_the_kept_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);

        var run = host.Page("lock", "machine");

        Assert.True(run.Exit == 0, run.Output);
        Assert.DoesNotContain("allow.conf", run.Output);
    }

    [Theory]
    [InlineData("")]
    [InlineData("--quiet")]
    public void The_check_says_first_that_the_machine_s_list_decides(string option)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Check(option);

        Assert.StartsWith("lock     the page: the machine's own list decides", FirstOfThePage(run));
    }

    // AC-001: a part that is off, first, also in the quiet form, and counted.
    [Theory]
    [InlineData("another", "this is another machine than the one of the setup", "")]
    [InlineData("another", "this is another machine than the one of the setup", "--quiet")]
    [InlineData("no answer", "Azure did not say which machine this is at the last start", "--quiet")]
    [InlineData("not Azure", "this is not a machine of Azure", "--quiet")]
    public void The_check_says_first_that_the_mode_is_not_in_force(string state, string why, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        var inForce = OffCount(host.Check(option));
        host.Boot();
        host.Change(state);

        var run = host.Check(option);

        Assert.Equal(1, run.Exit);
        var lines = run.Output.Split('\n').ToList();
        var first = lines.IndexOf(FirstOfThePage(run));
        Assert.Equal($"OFF      the page: the firewall of Azure does NOT decide now: {why}. The machine's own list decides.", lines[first]);
        Assert.Equal("         fix: run the guided setup again from your workstation, or restart the machine from the portal; nothing tries again by itself", lines[first + 1]);
        Assert.Equal(inForce + 1, OffCount(run));
        Assert.False(File.Exists(host.Marker), "the check turned the lock on");
    }

    private static int OffCount(Run run)
    {
        var count = Regex.Match(run.Output, @"NOT WHOLE: (\d+) part\(s\) off");
        return count.Success ? int.Parse(count.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) : 0;
    }

    // ------------------------------------------------------- M2: nginx has not taken the change (the mark .pending)

    // The one sentence of a change nginx has not taken, and the one retry it names.
    private const string NotTaken = "lock: nginx has not taken the change of who may open the page, which may answer as before. To apply it: sudo nginx -t, then sudo xrc-page lock verify";
    private const string NotTakenFacts = "nginx has not taken the change of who may open the page, which may answer as before";
    private const string Retry = "sudo xrc-page lock verify";
    private const string ListDecides = "lock: the machine's own list decides";

    // The mode on, then a way to give the decision back while nginx refuses its configuration.
    private static Run Refused(Host host, string way)
    {
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.NginxRefuses = true;
        if (way == "check") host.Answers(Other);
        string[] args = way switch { "person" => ["lock", "machine"], "setup" => ["lock", "machine", "--by", "setup"], _ => ["lock", "verify"] };
        var run = host.Page(args);
        Assert.Contains("WARNING: nginx refuses its configuration", run.Output);
        return run;
    }

    [Theory]
    [InlineData("person")]
    [InlineData("setup")]
    [InlineData("check")]
    public void A_removal_nginx_did_not_take_leaves_an_empty_mark_in_memory(string way)
    {
        if (NoBash()) return;
        using var host = new Host();

        Refused(host, way);

        Assert.False(File.Exists(host.Marker), "the marker stayed");
        Assert.True(File.Exists(host.Pending), "no mark");
        Assert.Equal(0, new FileInfo(host.Pending).Length);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_change_nginx_takes_or_need_not_take_leaves_no_mark(bool stopped)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        // A stopped nginx reads the files when it starts: there is nothing for it to take now.
        host.NginxStopped = stopped;
        host.NginxRefuses = stopped;

        var run = host.Page("lock", "machine");

        Assert.True(run.Exit == 0, run.Output);
        Assert.False(File.Exists(host.Pending), "a mark");
        Assert.Contains("lock: the machine's own list decides (chosen by a person", host.Page("lock").Output);
    }

    [Theory]
    [InlineData("person")]
    [InlineData("setup")]
    [InlineData("check")]
    public void Lock_does_not_say_that_the_list_decides_while_nginx_has_not_taken_it(string way)
    {
        if (NoBash()) return;
        using var host = new Host();
        Refused(host, way);

        var run = host.Page("lock");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(NotTaken, run.Output);
        Assert.DoesNotContain(ListDecides, run.Output);
        Assert.True(File.Exists(host.Pending), "showing the lock forgot the mark");
    }

    [Theory]
    [InlineData("")]
    [InlineData("--quiet")]
    public void The_check_says_that_nginx_has_not_taken_the_change_and_names_lock_verify(string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        var before = OffCount(host.Check(option));
        host.NginxRefuses = true;
        host.Page("lock", "machine");
        host.NginxRefuses = false;

        var run = host.Check(option);

        Assert.Equal(1, run.Exit);
        var lines = run.Output.Split('\n').ToList();
        var first = lines.IndexOf(FirstOfThePage(run));
        Assert.StartsWith("OFF      the page", lines[first]);
        Assert.Contains(NotTakenFacts, lines[first]);
        Assert.StartsWith("         fix: ", lines[first + 1]);
        Assert.Contains("sudo nginx -t", lines[first + 1]);
        Assert.Contains(Retry, lines[first + 1]);
        Assert.DoesNotContain("sudo xrc-page lock machine", run.Output);
        Assert.DoesNotContain("the page: the machine's own list decides", run.Output);
        Assert.Equal(before + 1, OffCount(run));
    }

    [Fact]
    public void Lock_verify_gives_nginx_the_change_again_and_says_when_it_still_does_not_take_it()
    {
        if (NoBash()) return;
        using var host = new Host();
        Refused(host, "person");
        host.ForgetCalls();

        var still = host.Page("lock", "verify");

        Assert.Contains(host.Calls, c => c.StartsWith("nginx -t", StringComparison.Ordinal));
        Assert.Equal(1, still.Exit);
        Assert.Contains(NotTaken, still.Output);
        Assert.DoesNotContain(ListDecides, still.Output);
        Assert.True(File.Exists(host.Pending), "the mark is gone although nginx refused");

        host.NginxRefuses = false;
        host.ForgetCalls();
        var taken = host.Page("lock", "verify");

        Assert.Equal(0, taken.Exit);
        Assert.Contains(host.Calls, IsReload);
        Assert.Contains(ListDecides, taken.Output);
        Assert.False(File.Exists(host.Pending), "the mark stayed");
    }

    [Fact]
    public void A_removal_at_a_check_that_nginx_did_not_take_is_tried_again_at_the_next_check()
    {
        if (NoBash()) return;
        using var host = new Host();
        Refused(host, "check");
        host.NginxRefuses = false;
        host.ForgetCalls();

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains(host.Calls, IsReload);
        Assert.False(File.Exists(host.Pending), "the mark stayed");
    }

    [Theory]
    [InlineData("machine")]
    [InlineData("azure")]
    public void A_command_nginx_takes_clears_the_mark(string command)
    {
        if (NoBash()) return;
        using var host = new Host();
        Refused(host, "setup");
        Assert.True(File.Exists(host.Pending), "no mark");
        host.NginxRefuses = false;
        host.ForgetCalls();

        var run = host.Page(command == "azure" ? SetupArgs : ["lock", "machine", "--by", "setup"]);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(host.Calls, IsReload);
        Assert.False(File.Exists(host.Pending), "the mark stayed");
    }

    [Fact]
    public void A_start_of_the_machine_leaves_nothing_for_nginx_to_take()
    {
        if (NoBash()) return;
        using var host = new Host();
        Refused(host, "person");
        Assert.True(File.Exists(host.Pending), "no mark");
        host.NginxRefuses = false;

        host.Boot();

        Assert.Contains("lock: the machine's own list decides (chosen by a person", host.Page("lock").Output);
        Assert.Contains(ListDecides, host.Page("lock", "verify").Output);
    }

    // The state decision 13 exists to prevent: a password in front of a page nginx still leaves open to everyone.
    [Fact]
    public void Turning_Entra_off_again_keeps_the_sign_in_until_nginx_has_taken_the_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        var args = SetupArgs.ToArray();
        args[Array.IndexOf(args, "--verdict") + 1] = "everyone";
        Assert.Equal(0, host.Page(args).Exit);
        host.NginxRefuses = true;

        foreach (var run in new[] { host.Page("entra", "off"), host.Page("entra", "off") })
        {
            Assert.Equal(1, run.Exit);
            Assert.Contains("the Microsoft Entra ID sign-in stays on", run.Output);
            Assert.DoesNotContain("signs in with a user name and a password again", run.Output);
            Assert.True(File.Exists(host.EnvFile), "the sign-in was turned off");
        }

        host.NginxRefuses = false;
        host.ForgetCalls();
        var third = host.Page("entra", "off");

        Assert.True(third.Exit == 0, third.Output);
        Assert.False(File.Exists(host.EnvFile));
        Assert.Contains(host.Calls, IsReload);
        Assert.False(File.Exists(host.Pending), "the mark stayed");
        Assert.Contains("by=setup", File.ReadAllText(host.Record));
    }

    [Fact]
    public void Turning_Entra_off_retries_a_person_s_pending_choice_whatever_was_read_and_keeps_who_chose()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        // The reading is "some": with it alone the sign-in would change without a look at the lock.
        Refused(host, "person");

        var refused = host.Page("entra", "off");

        Assert.Equal(1, refused.Exit);
        Assert.True(File.Exists(host.EnvFile), "the sign-in was turned off");

        host.NginxRefuses = false;
        host.ForgetCalls();
        var taken = host.Page("entra", "off");

        Assert.True(taken.Exit == 0, taken.Output);
        Assert.Contains(host.Calls, IsReload);
        Assert.Contains("by=person", File.ReadAllText(host.Record));
    }

    // --------------------------------------------------------------------- L5: a refused lock azure, byte for byte

    [Theory]
    [InlineData("nothing")]
    [InlineData("cloud")]
    [InlineData("list")]
    public void A_lock_azure_that_nginx_refuses_leaves_the_record_the_reading_and_the_marker_as_they_were(string before)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (before != "nothing")
        {
            var old = SetupArgs.ToArray();
            old[Array.IndexOf(old, "--verdict") + 1] = "closed";
            old[Array.IndexOf(old, "--read-at") + 1] = "2025-06-01T08:00:00Z";
            Assert.Equal(0, host.Page(old).Exit);
            if (before == "list") Assert.Equal(0, host.Page("lock", "machine", "--by", "setup").Exit);
        }
        var was = host.Snapshot(host.Record, host.Reading, host.Marker);
        host.NginxRefuses = true;
        host.ForgetCalls();

        var run = host.Page(SetupArgs);

        Assert.Equal(1, run.Exit);
        Assert.Contains("xrc-page: nginx refuses its configuration (see: sudo nginx -t). Nothing changed.", run.Output);
        Assert.Equal(was, host.Snapshot(host.Record, host.Reading, host.Marker));
        Assert.DoesNotContain(host.Calls, IsReload);
        Assert.False(File.Exists(host.Pending), "a mark for a change that was put back");
        Assert.DoesNotContain(host.Kept, f => f.Contains(".before", StringComparison.Ordinal));
    }

    // -------------------------------------------------------------------------- L8: the setup and a person's choice

    [Fact]
    public void The_setup_s_lock_azure_does_not_overwrite_a_person_s_choice_of_the_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        Assert.Equal(0, host.Page("lock", "machine").Exit);
        var was = host.Snapshot(host.Record, host.Reading, host.Marker);

        var run = host.Page(SetupArgs);

        Assert.Equal(1, run.Exit);
        Assert.Contains("Nothing changed.", run.Output);
        Assert.Equal(was, host.Snapshot(host.Record, host.Reading, host.Marker));
    }

    [Theory]
    [InlineData("setup", true)]
    [InlineData("person", false)]
    public void Lock_azure_still_takes_over_a_list_the_setup_gave_back_and_by_hand_a_person_s(string by, bool fromTheSetup)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        Assert.Equal(0, host.Page("lock", "machine", "--by", by).Exit);

        var run = host.Page(fromTheSetup ? SetupArgs : ["lock", "azure"]);

        Assert.True(run.Exit == 0, run.Output);
        AssertMarker(host);
    }

    // ------------------------------------------------------- L1: what the setup reads of the lock, script on script

    [Theory]
    [InlineData("nothing", "none", "none", "-")]
    [InlineData("cloud", "cloud", "cloud", "setup")]
    [InlineData("cloud by a person", "cloud", "cloud", "person")]
    [InlineData("list by a person", "list", "list", "person")]
    [InlineData("list by the setup", "list", "list", "setup")]
    [InlineData("unreadable", "none", "unreadable", "-")]
    [InlineData("another", "off", "cloud", "setup")]
    [InlineData("no answer", "off", "cloud", "setup")]
    [InlineData("not Azure", "off", "cloud", "setup")]
    [InlineData("marker without a record", "open", "none", "-")]
    [InlineData("marker beside a person's list", "open", "list", "person")]
    [InlineData("pending person", "pending", "list", "person")]
    [InlineData("pending setup", "pending", "list", "setup")]
    [InlineData("pending check", "pending", "cloud", "setup")]
    public void The_setup_s_state_script_copies_the_three_lines_of_lock_state(string state, string value, string choice, string by)
    {
        if (NoBash()) return;
        using var host = new Host();
        switch (state)
        {
            case "nothing": break;
            case "cloud": Assert.Equal(0, host.Page(SetupArgs).Exit); break;
            case "cloud by a person":
                host.SignInWithEntra();
                Assert.Equal(0, host.Page("lock", "azure").Exit);
                break;
            case "unreadable": host.Arrange("unreadable", marker: false, mark: false); break;
            case "list by a person":
            case "list by the setup":
                Assert.Equal(0, host.Page(SetupArgs).Exit);
                Assert.Equal(0, host.Page("lock", "machine", "--by", state == "list by a person" ? "person" : "setup").Exit);
                break;
            case "marker without a record":
                Assert.Equal(0, host.Page(SetupArgs).Exit);
                File.Delete(host.Record);
                break;
            case "marker beside a person's list":
                host.Arrange("list by a person", marker: true, mark: false);
                break;
            case "pending person": Refused(host, "person"); break;
            case "pending setup": Refused(host, "setup"); break;
            case "pending check": Refused(host, "check"); break;
            default: host.CloudChosenThenBoot(state); break;
        }

        var run = host.SetupState();

        var lines = run.Output.Split('\n');
        Assert.Contains("page\tyes", lines);
        Assert.Equal("state\t" + value, Assert.Single(lines, l => l.StartsWith("state\t", StringComparison.Ordinal)));
        Assert.Equal("choice\t" + choice, Assert.Single(lines, l => l.StartsWith("choice\t", StringComparison.Ordinal)));
        Assert.Equal("by\t" + by, Assert.Single(lines, l => l.StartsWith("by\t", StringComparison.Ordinal)));
    }

    // ------------------------------------------------------------------------------ L7: what the installer says

    private const string KeptWords = "the choice of the firewall of Azure is kept";

    [Fact]
    public void The_installer_says_that_the_choice_is_kept_when_it_is_in_force()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);

        var run = host.InstallerLock();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains($"page: {KeptWords} (lock: in force)", run.Output);
    }

    [Fact]
    public void The_installer_says_not_in_force_in_other_words_than_kept()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.Answers(Other);

        var run = host.InstallerLock();

        Assert.True(run.Exit == 0, run.Output);
        Assert.DoesNotContain(KeptWords, run.Output);
        Assert.Matches("(?i)not in force", run.Output);
        Assert.Contains("this is another machine", run.Output);
    }

    [Fact]
    public void The_installer_says_that_nginx_has_not_taken_a_chosen_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        Refused(host, "person");

        var run = host.InstallerLock();

        Assert.True(run.Exit == 0, run.Output);
        // The installer's own sentence: the warning of xrc-page beside it names nginx too.
        Assert.Contains("WARNING: nginx has not taken the change of who may open the page", run.Output);
        Assert.Contains("sudo nginx -t, then sudo xrc-page lock verify", run.Output);
        Assert.DoesNotContain("sudo xrc-page lock machine", run.Output);
        Assert.DoesNotContain(KeptWords, run.Output);
    }

    // D3: the installer runs lock verify and then reads the fixed words of lock state, never a sentence. The stand-in
    // command answers a sentence no installer knows.
    private const string Unknown = "lock: words the installer does not read";
    private const string InstallerPending = "WARNING: nginx has not taken the change of who may open the page";

    [Fact]
    public void The_installer_says_pending_from_the_state_and_not_from_a_sentence()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.InstallerLock(verifyExit: 1, Unknown, "pending", "list", "person");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(InstallerPending, run.Output);
        Assert.Contains("sudo nginx -t, then sudo xrc-page lock verify", run.Output);
        Assert.DoesNotContain(KeptWords, run.Output);
    }

    [Fact]
    public void The_installer_says_kept_when_the_state_is_cloud()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.InstallerLock(verifyExit: 0, Unknown, "cloud", "cloud", "setup");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains($"page: {KeptWords}", run.Output);
        Assert.Contains("lock state", host.Calls.Where(c => c.StartsWith("xrc-page ", StringComparison.Ordinal)).Select(c => c["xrc-page ".Length..]));
    }

    [Fact]
    public void The_installer_says_not_in_force_when_the_state_is_off()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.InstallerLock(verifyExit: 0, Unknown, "off", "cloud", "setup");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("the firewall of Azure was chosen and is not in force", run.Output);
        Assert.DoesNotContain(KeptWords, run.Output);
    }

    [Theory]
    [InlineData("list", "list", "person")]
    [InlineData("none", "none", "-")]
    public void The_installer_says_nothing_of_a_kept_choice_where_the_state_is_the_list_s(string state, string choice, string by)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.InstallerLock(verifyExit: 0, Unknown, state, choice, by);

        Assert.True(run.Exit == 0, run.Output);
        Assert.DoesNotContain(KeptWords, run.Output);
        Assert.DoesNotContain("in force", run.Output);
        Assert.DoesNotContain(InstallerPending, run.Output);
    }

    [Theory]
    [InlineData("cloud", "cloud", "setup")]
    [InlineData("off", "cloud", "setup")]
    [InlineData("list", "list", "person")]
    [InlineData("none", "none", "-")]
    public void The_installer_says_that_the_lock_could_not_be_checked_when_lock_verify_fails_and_nothing_is_pending(string state, string choice, string by)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.InstallerLock(verifyExit: 1, Unknown, state, choice, by);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("WARNING: who may open the page could not be checked: sudo xrc-page lock says which lock decides", run.Output);
        Assert.DoesNotContain(KeptWords, run.Output);
        Assert.DoesNotContain(InstallerPending, run.Output);
    }

    // T053: the note about Azure is not said in a container, decided by the same three tests as xrc-page's in_container.
    [Theory]
    [InlineData("none", true)]
    [InlineData("the variable container", false)]
    [InlineData("/.dockerenv", false)]
    [InlineData("systemd-detect-virt", false)]
    public void The_installer_s_note_about_Azure_is_not_said_in_a_container(string sign, bool said)
    {
        if (NoBash()) return;
        using var host = new Host { ContainerVariable = sign == "the variable container" };
        if (sign == "/.dockerenv") host.LeaveDockerEnv();
        if (sign == "systemd-detect-virt") host.SystemdSaysContainer();

        var run = host.InstallerLock();

        Assert.True(run.Exit == 0, run.Output);
        if (said) Assert.Contains("page: on Azure ", run.Output);
        else Assert.DoesNotContain("page: on Azure ", run.Output);
    }

    // ------------------------------------------------------------------- L9: the same name is not the same machine

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Turning_the_mode_on_records_the_vm_id_the_machine_reads_of_itself(bool fromTheSetup)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();

        var run = host.Page(fromTheSetup ? SetupArgs : ["lock", "azure"]);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("vmid=" + VmId, File.ReadAllLines(host.Record));
        Assert.NotEmpty(host.AskedVmId);
        Assert.All(host.AskedVmId, asked =>
        {
            Assert.Contains("Metadata: true", asked);
            Assert.Contains("--noproxy", asked);
            Assert.Contains("--max-time 5", asked);
        });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_machine_made_again_with_the_same_identifier_is_another_machine(bool atABoot)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        if (atABoot) host.Boot();
        host.AnswersVmId(OtherVmId);
        host.ForgetCalls();

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: not in force (this is another machine)", run.Output);
        Assert.False(File.Exists(host.Marker));
        if (!atABoot) Assert.Contains(host.Calls, IsReload);
        Assert.Contains("lock: the firewall of Azure was chosen, and is NOT in force: this is another machine.", host.Page("lock").Output);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("vmid=not-a-uuid")]
    [InlineData("vmid=" + VmId + "; allow all")]
    [InlineData("vmid=$(touch was-run)")]
    public void A_record_without_a_vm_id_of_the_form_is_not_in_force(string? line)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        File.WriteAllText(host.Record, $"lock=cloud\nmachine={Machine}\n{(line is null ? "" : line + "\n")}set={ReadAt}\nby=setup\n");
        host.Boot();

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: not in force (", run.Output);
        Assert.False(File.Exists(host.Marker));
        Assert.False(File.Exists(host.Witness), "text of the record was run");
        Assert.Contains("lock: the firewall of Azure was chosen, and is NOT in force:", host.Page("lock").Output);
        var check = host.Check("--quiet");
        var lines = check.Output.Split('\n').ToList();
        var first = lines.IndexOf(FirstOfThePage(check));
        Assert.StartsWith("OFF      the page: the firewall of Azure does NOT decide now:", lines[first]);
        Assert.Contains("guided setup", lines[first + 1]);
    }

    public static TheoryData<string?> NotVmIds() => new()
    {
        (string?)null, "", "not-a-uuid", "<html>sign in to the network</html>", VmId + "/x", VmId + "\nallow all;", "$(touch was-run)",
    };

    [Theory]
    [MemberData(nameof(NotVmIds))]
    public void A_vm_id_that_has_not_the_form_of_a_uuid_turns_nothing_on_and_is_never_kept(string? answer)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.AnswersVmId(answer);

        var run = host.Page(SetupArgs);

        Assert.Equal(1, run.Exit);
        Assert.Contains("Nothing changed.", run.Output);
        AssertNothingTurnedOn(host);
        Assert.False(File.Exists(host.Witness), "text of the answer was run");
    }

    [Theory]
    [MemberData(nameof(NotVmIds))]
    public void At_a_boot_a_vm_id_that_has_not_the_form_of_a_uuid_writes_no_marker(string? answer)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        var record = host.Snapshot(host.Record);
        host.Boot();
        host.AnswersVmId(answer);

        var run = host.Page("lock", "verify");

        Assert.Equal(0, run.Exit);
        Assert.Contains("lock: not in force", run.Output);
        Assert.False(File.Exists(host.Marker));
        Assert.Equal(record, host.Snapshot(host.Record));
        Assert.False(File.Exists(host.Witness), "text of the answer was run");
    }

    // ------------------------------------------------------------------------- third round: one rule for the mark
    // The mark means only "a running nginx may not have what is on disk". Who chose is read only from the record. The one
    // retry a text prints is lock verify, which never rewrites the record.

    private const string Accepts = "accepts";
    private const string Refuses = "nginx -t refuses";
    private const string ReloadFails = "reload fails";

    private const string Stopped = "stopped (is-active 3)";
    private const string Unknowable = "unknown (is-active 1)";

    private static readonly string[] Records = ["none", "cloud", "cloud by a person", "list by the setup", "list by a person", "unreadable"];

    public static TheoryData<string, bool, bool, string> Grid()
    {
        var grid = new TheoryData<string, bool, bool, string>();
        foreach (var record in Records)
            foreach (var marker in new[] { false, true })
                foreach (var mark in new[] { false, true })
                    foreach (var nginx in new[] { Accepts, Refuses, ReloadFails, Stopped, Unknowable })
                        grid.Add(record, marker, mark, nginx);
        return grid;
    }

    private const string ByHand = "lock azure by hand";
    private const string AllowAdd = "allow add 198.51.100.20";
    private const string ForSetup = "lock machine --for-setup";

    private static readonly string[] Commands =
        ["lock verify", "lock machine", "lock machine --by setup", ForSetup, "lock azure", ByHand, "lock", "lock --check", "lock state", "allow list", AllowAdd, "entra off"];

    // One command on one state of the machine, and what is there before and after it.
    private sealed record Seen(string Record, string Command, string Nginx, Run Run, List<string> Calls,
        string RecordBefore, string RecordAfter, string MarkerBefore, string MarkerAfter, bool MarkBefore, bool MarkAfter)
    {
        public string Broke(string check, string what) =>
            $"{check} [{Command}]: {what} (exit {Run.Exit}: {Run.Output.Trim().Replace("\n", " | ", StringComparison.Ordinal)})";
    }

    [Theory]
    [MemberData(nameof(Grid))]
    public void Every_command_on_every_state_keeps_the_four_rules_of_the_mark(string record, bool marker, bool mark, string nginx)
    {
        if (NoBash()) return;
        // The machines are made before any process starts; each command has its own, so they run side by side.
        var machines = Commands.Select(command => (command, host: new Host())).ToList();
        try
        {
            var broken = machines.AsParallel().AsOrdered().SelectMany(m => Broken(m.host, record, marker, mark, nginx, m.command)).ToList();
            Assert.True(broken.Count == 0, string.Join('\n', broken));
        }
        finally
        {
            foreach (var (_, host) in machines) host.Dispose();
        }
    }

    private static List<string> Broken(Host host, string record, bool marker, bool mark, string nginx, string command)
    {
        var broken = new List<string>();
        host.Arrange(record, marker, mark);
        host.NginxRefuses = nginx == Refuses;
        host.NginxReloadFails = nginx == ReloadFails;
        host.NginxStopped = nginx == Stopped;
        host.NginxIsActiveExit = nginx == Unknowable ? 1 : null;
        if (command is "entra off" or ByHand) host.SignInWithEntra();
        var recordBefore = host.Snapshot(host.Record)[0];
        var markerBefore = host.Snapshot(host.Marker)[0];

        // lock azure is the setup's command, with its options.
        var run = host.Page(command switch { "lock azure" => SetupArgs, ByHand => ["lock", "azure"], _ => command.Split(' ') });

        var seen = new Seen(record, command, nginx, run, host.Calls, recordBefore, host.Snapshot(host.Record)[0],
            markerBefore, host.Snapshot(host.Marker)[0], mark, File.Exists(host.Pending));
        Check2_while_the_mark_is_there_nothing_says_that_a_lock_decides(seen, broken);
        Check3_the_mark_goes_only_when_nginx_has_taken_what_is_on_disk(seen, broken);
        Check4_a_recorded_choice_is_replaced_only_by_who_may(seen, broken);
        Check5_every_reader_agrees_with_lock_state(host, seen, broken);
        // Last: it runs the retry on the same machine.
        Check1_the_retry_is_lock_verify_and_never_changes_the_record(host, seen, broken);
        return broken;
    }

    // The text of a record as Snapshot keeps it, and what it chose.
    private static string Text(string snapshot) =>
        snapshot == "absent" ? "" : System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(snapshot));
    private static string Chosen(string snapshot) => Regex.Match(Text(snapshot), "(?m)^lock=(cloud|list)$").Groups[1].Value;

    private static void Check1_the_retry_is_lock_verify_and_never_changes_the_record(Host host, Seen seen, List<string> broken)
    {
        const string check = "check 1 (the retry)";
        var output = seen.Run.Output;
        if (seen.Command == "lock verify" && seen.RecordAfter != seen.RecordBefore)
            broken.Add(seen.Broke(check, "lock verify changed the record"));
        var everyAddress = seen.MarkerAfter != "absent" && Chosen(seen.RecordAfter) != "cloud";
        if ((seen.MarkAfter || everyAddress) && output.Contains("sudo xrc-page lock machine", StringComparison.Ordinal))
            broken.Add(seen.Broke(check, "lock machine is printed as the fix"));
        if (!seen.MarkAfter) return;
        if (seen.Command is "lock" or "lock verify" or "lock machine" or "lock machine --by setup" or ForSetup or "allow list" or AllowAdd
            && !output.Contains(NotTaken, StringComparison.Ordinal))
            broken.Add(seen.Broke(check, "the pending sentence, with lock verify, is not printed"));
        if (seen.Command == "lock --check" && !(output.Contains(NotTakenFacts, StringComparison.Ordinal) && output.Contains(Retry, StringComparison.Ordinal)))
            broken.Add(seen.Broke(check, "the pending facts and lock verify are not printed"));

        host.NginxRefuses = false;
        host.NginxReloadFails = false;
        host.NginxStopped = false;
        host.NginxIsActiveExit = null;
        var retry = host.Page("lock", "verify");
        if (host.Snapshot(host.Record)[0] != seen.RecordAfter)
            broken.Add(seen.Broke(check, "the retry after this command changed the record"));
        if (retry.Exit != 0 || File.Exists(host.Pending))
            broken.Add(seen.Broke(check, $"the retry, with nginx accepting, left the change pending: {retry.Output.Trim()}"));
    }

    private static void Check2_while_the_mark_is_there_nothing_says_that_a_lock_decides(Seen seen, List<string> broken)
    {
        if (!seen.MarkAfter) return;
        // The refusal of the setup's command tells of a choice, not of what answers now: its words are the contract's.
        var said = seen.Run.Output.Replace("a person chose on this machine that its own list decides.", "", StringComparison.Ordinal);
        if (Regex.IsMatch(said, @"\bdecides\b|(?<!not )\bin force\b", RegexOptions.IgnoreCase))
            broken.Add(seen.Broke("check 2 (no lock decides while the mark is there)", "the output says that a lock decides"));
    }

    private static void Check3_the_mark_goes_only_when_nginx_has_taken_what_is_on_disk(Seen seen, List<string> broken)
    {
        const string check = "check 3 (the mark goes only after an accepted reload)";
        var reloaded = seen.Calls.Any(IsReload);
        // The exception (the mark this very command wrote, when nginx -t refused and no reload was asked) is a mark that
        // was not there before: it never covers one that was.
        if (seen.MarkBefore && !seen.MarkAfter && !(seen.Nginx == Accepts && reloaded) && seen.Nginx != Stopped)
            broken.Add(seen.Broke(check, "the mark is gone with no accepted reload"));
        if (seen.Nginx is Refuses or ReloadFails or Unknowable && seen.MarkerAfter != seen.MarkerBefore && !seen.MarkAfter)
            broken.Add(seen.Broke(check, "the marker changed, nginx has not taken it, and there is no mark"));
        if (seen.Nginx == ReloadFails && reloaded && !seen.MarkAfter)
            broken.Add(seen.Broke(check, "a reload failed and there is no mark"));
        if (seen.MarkAfter && seen.Command is not ("lock" or "lock --check" or "lock state") && seen.Run.Exit == 0)
            broken.Add(seen.Broke(check, "the command reports success and leaves the mark"));
    }

    // D8. A person's list is replaced only by a person's command; a choice of the firewall of Azure, whoever made it, by
    // a person's command or by the setup after an unsafe reading (--for-setup); never by a failure.
    private static void Check4_a_recorded_choice_is_replaced_only_by_who_may(Seen seen, List<string> broken)
    {
        const string check = "check 4 (who may replace a recorded choice)";
        // lock machine (also with --by setup), lock azure by hand and entra off are commands a person types.
        var person = seen.Command is "lock machine" or "lock machine --by setup" or ByHand or "entra off";
        if (seen.Record == "list by a person" && !person && seen.RecordAfter != seen.RecordBefore)
            broken.Add(seen.Broke(check, "the record of a person's list changed"));
        if (Chosen(seen.RecordBefore) == "cloud" && !person && seen.Command != ForSetup && Chosen(seen.RecordAfter) != "cloud")
            broken.Add(seen.Broke(check, "a recorded choice of the firewall of Azure was replaced"));
        if (seen.Command is "lock azure" or ByHand && seen.Run.Exit != 0 && seen.RecordAfter != seen.RecordBefore)
            broken.Add(seen.Broke(check, "a command that failed changed the record"));
    }

    // D3: every reader takes the state from one function, the one lock state prints.
    private static void Check5_every_reader_agrees_with_lock_state(Host host, Seen seen, List<string> broken)
    {
        const string check = "check 5 (every reader agrees with lock state)";
        var words = host.Page("lock", "state");
        var said = Regex.Match(words.Out, "\\Astate\t(pending|cloud|open|off|list|none)\nchoice\t(cloud|list|none|unreadable)\nby\t(setup|person|-)\n\\z");
        if (words.Exit != 0 || !said.Success)
        {
            broken.Add(seen.Broke(check, $"lock state does not give its three lines: {words.Output.Trim().Split('\n')[0]}"));
            return;
        }
        var state = said.Groups[1].Value;
        var by = said.Groups[3].Value;
        if (seen.Command == "lock verify" && seen.Run.Output.Contains("lock: in force", StringComparison.Ordinal) && state != "cloud")
            broken.Add(seen.Broke(check, $"lock verify says in force and the state is {state}"));

        var (lockSays, checkSays, allowSays, allowExit) = state switch
        {
            "pending" => (NotTaken, "OFF      the page: " + NotTakenFacts, NotTaken, 1),
            "cloud" => ($"lock: the firewall of Azure decides. Set by {(by == "setup" ? "the guided setup" : "a person")} on ",
                "lock     the page: the firewall of Azure decides.", "On this machine the firewall of Azure decides who reaches the page.", 0),
            "open" => (EveryAddress, "OFF      the page: every address reaches the sign-in", EveryAddress, 1),
            "off" => ("lock: the firewall of Azure was chosen, and is NOT in force:",
                "OFF      the page: the firewall of Azure does NOT decide now:", AllowListing, 0),
            _ => (state == "list" && by == "person" ? ListDecides + " (chosen by a person on " : ListDecides + ".",
                ListLine, AllowListing, 0),
        };
        var shown = host.Page("lock");
        if (!shown.Output.StartsWith(lockSays, StringComparison.Ordinal))
            broken.Add(seen.Broke(check, $"state {state}, and lock says: {shown.Output.Trim()}"));
        var checkedOne = host.Page("lock", "--check");
        if (!checkedOne.Output.StartsWith(checkSays, StringComparison.Ordinal)
            || checkSays == ListLine && !Regex.IsMatch(checkedOne.Output[ListLine.Length..], @"\A(?: \(|, and |\.)"))
            broken.Add(seen.Broke(check, $"state {state}, and lock --check says: {checkedOne.Output.Trim().Split('\n')[0]}"));
        var allow = host.Page("allow", "list");
        if (allow.Exit != allowExit || !allow.Output.Contains(allowSays, StringComparison.Ordinal))
            broken.Add(seen.Broke(check, $"state {state}, and allow list exits {allow.Exit} saying: {allow.Output.Trim().Split('\n')[0]}"));
    }

    // The common start of the three forms of the list's line (contracts/check-lines.md): " (", ", and " or "." follows.
    private const string ListLine = "lock     the page: the machine's own list decides";
    private const string EveryAddress = "lock: every address reaches the sign-in, and no choice of the firewall of Azure is recorded. To close it: sudo xrc-page lock verify";
    // The head of `allow list` where the machine's list decides (contracts/page-command.md), on the page's port here.
    private const string AllowListing = "lock: the machine's own list decides\nport: 9443\nalways let in: this machine (127.0.0.1, ::1)\n";

    // --------------------------------------------------------------------------------------- D2: the fixed words

    public static TheoryData<string, bool, bool> EveryState()
    {
        var states = new TheoryData<string, bool, bool>();
        foreach (var record in Records)
            foreach (var marker in new[] { false, true })
                foreach (var mark in new[] { false, true })
                    states.Add(record, marker, mark);
        return states;
    }

    [Theory]
    [MemberData(nameof(EveryState))]
    public void Lock_state_says_three_fixed_lines_and_asks_and_writes_nothing(string record, bool marker, bool mark)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker, mark);
        var cloud = record.StartsWith("cloud", StringComparison.Ordinal);
        var list = record.StartsWith("list", StringComparison.Ordinal);
        // The table of D1: the first row that matches wins.
        var state = mark ? "pending" : marker ? (cloud ? "cloud" : "open") : cloud ? "off" : list ? "list" : "none";
        var choice = cloud ? "cloud" : list ? "list" : record;
        var by = record is "none" or "unreadable" ? "-" : record.EndsWith("person", StringComparison.Ordinal) ? "person" : "setup";
        var before = host.Everything();

        var run = host.Page("lock", "state");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal($"state\t{state}\nchoice\t{choice}\nby\t{by}\n", run.Out);
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("curl ", StringComparison.Ordinal));
        Assert.Equal(before, host.Everything());
        Assert.False(File.Exists(host.Witness), "text of the record was run");
    }

    // --------------------------------------------------------------------------------------- D3: the readers

    [Theory]
    [InlineData("cloud", true, "add")]
    [InlineData("cloud", true, "remove")]
    [InlineData("cloud", true, "list")]
    [InlineData("list by a person", false, "add")]
    [InlineData("list by a person", false, "remove")]
    [InlineData("list by a person", false, "list")]
    public void Allow_while_nginx_has_not_taken_a_change_says_pending_and_fails(string record, bool marker, string verb)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker, mark: true);
        var before = host.Everything();

        var run = host.Page(verb == "list" ? ["allow", verb] : ["allow", verb, "198.51.100.20"]);

        Assert.Equal(1, run.Exit);
        Assert.Contains(NotTaken, run.Output);
        Assert.DoesNotContain("the firewall of Azure decides", run.Output);
        Assert.Equal(before, host.Everything());
    }

    [Theory]
    [InlineData("none", "add")]
    [InlineData("none", "list")]
    [InlineData("list by a person", "add")]
    [InlineData("list by a person", "remove")]
    [InlineData("list by a person", "list")]
    public void Allow_where_every_address_reaches_the_sign_in_says_so_and_fails(string record, string verb)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker: true, mark: false);
        var before = host.Everything();

        var run = host.Page(verb == "list" ? ["allow", verb] : ["allow", verb, "198.51.100.20"]);

        Assert.Equal(1, run.Exit);
        Assert.Contains(EveryAddress, run.Output);
        Assert.DoesNotContain("the firewall of Azure decides", run.Output);
        Assert.Equal(before, host.Everything());
    }

    private const string Note = "NOTE: the firewall of Azure still decides";

    // L7 and L10: pending and open are cleared first, and a record that already says list is not written again.
    [Theory]
    [InlineData("list by a person", false, true)]
    [InlineData("list by a person", true, true)]
    [InlineData("list by a person", true, false)]
    [InlineData("list by the setup", false, true)]
    [InlineData("list by the setup", true, false)]
    public void Turning_Entra_off_over_a_list_not_in_force_clears_it_and_leaves_the_record_as_it_was(string record, bool marker, bool mark)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        host.Arrange(record, marker, mark);
        var was = host.Snapshot(host.Record);

        var run = host.Page("entra", "off");

        Assert.True(run.Exit == 0, run.Output);
        Assert.False(File.Exists(host.Marker), "the marker stayed: " + run.Output);
        Assert.False(File.Exists(host.Pending), "the mark stayed: " + run.Output);
        Assert.Equal(was, host.Snapshot(host.Record));
        Assert.False(File.Exists(host.EnvFile), "the sign-in stayed on");
        Assert.DoesNotContain(Note, run.Output);
    }

    [Theory]
    [InlineData("cloud", false)]
    [InlineData("cloud by a person", false)]
    [InlineData("list by the setup", false)]
    [InlineData("none", false)]
    public void Turning_Entra_off_does_not_say_that_Azure_decides_where_it_does_not(string record, bool marker)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        host.Arrange(record, marker, mark: false);

        var run = host.Page("entra", "off");

        Assert.True(run.Exit == 0, run.Output);
        Assert.False(File.Exists(host.EnvFile), "the sign-in stayed on");
        Assert.DoesNotContain(Note, run.Output);
    }

    [Theory]
    [InlineData("cloud")]
    [InlineData("cloud by a person")]
    public void Turning_Entra_off_where_the_cloud_firewall_still_decides_says_so(string record)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.SignInWithEntra();
        host.Arrange(record, marker: true, mark: false);
        var was = host.Snapshot(host.Record, host.Marker);

        var run = host.Page("entra", "off");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(Note, run.Output);
        Assert.Equal(was, host.Snapshot(host.Record, host.Marker));
    }

    // L10: the date of a choice is the date it was made.
    [Theory]
    [InlineData("list by a person", "person", false)]
    [InlineData("list by a person", "person", true)]
    [InlineData("list by the setup", "setup", true)]
    public void Lock_machine_over_the_same_choice_keeps_its_date_and_still_takes_the_marker_away(string record, string by, bool marker)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker, mark: false);
        var was = host.Snapshot(host.Record);

        var run = host.Page("lock", "machine", "--by", by);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(was, host.Snapshot(host.Record));
        Assert.False(File.Exists(host.Marker), "the marker stayed");
    }

    // ------------------------------------------------------------------------------ D4: the mark before the marker

    // The three commands that add the marker, on a machine with the Entra sign-in.
    private static string[] Adding(Host host, string command)
    {
        host.SignInWithEntra();
        if (command == "verify") host.Arrange("cloud", marker: false, mark: false);
        return command switch { "setup" => SetupArgs, "by hand" => ["lock", "azure"], _ => ["lock", "verify"] };
    }

    [Theory]
    [InlineData("setup")]
    [InlineData("by hand")]
    [InlineData("verify")]
    public void The_mark_is_there_when_the_marker_is_written(string command)
    {
        if (NoBash()) return;
        using var host = new Host();
        var args = Adding(host, command);
        host.WatchMove();

        var run = host.Page(args);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["marker written, mark there"], host.Writes);
        Assert.False(File.Exists(host.Pending), "the mark stayed after an accepted reload");
    }

    [Theory]
    [InlineData("setup")]
    [InlineData("by hand")]
    [InlineData("verify")]
    public void A_mark_that_cannot_be_written_means_no_marker_and_the_command_fails(string command)
    {
        if (NoBash()) return;
        using var host = new Host();
        var args = Adding(host, command);
        host.MarkCannotBeWritten();
        var was = host.Snapshot(host.Record, host.Reading);

        var run = host.Page(args);

        Assert.False(File.Exists(host.Marker), "the marker was added: " + run.Output);
        Assert.Equal(1, run.Exit);
        Assert.Equal(was, host.Snapshot(host.Record, host.Reading));
        Assert.DoesNotContain(NowDecides, run.Output);
        Assert.DoesNotContain("lock: in force", run.Output);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("cloud")]
    public void A_lock_azure_that_nginx_refuses_keeps_a_mark_that_was_there_before(string record)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker: false, mark: true);
        host.NginxRefuses = true;

        var run = host.Page(SetupArgs);

        Assert.Equal(1, run.Exit);
        Assert.True(File.Exists(host.Pending), "a mark this command did not write is gone: " + run.Output);
        Assert.False(File.Exists(host.Marker), "the marker stayed");
    }

    // The run is killed right after it has written the marker: nginx was never given it.
    [Theory]
    [InlineData("setup")]
    [InlineData("by hand")]
    [InlineData("verify")]
    public void A_run_killed_after_the_marker_is_written_reads_pending_and_lock_verify_repairs_it(string command)
    {
        if (NoBash()) return;
        using var host = new Host();
        var args = Adding(host, command);
        host.KillAfterTheMarkerIsWritten();

        var killed = host.Page(args);

        Assert.NotEqual(0, killed.Exit);
        AssertMarker(host);
        Assert.DoesNotContain(host.Calls, IsReload);
        Assert.True(File.Exists(host.Pending), "no mark: the marker nginx never took is never applied");
        host.WorkAgain();
        AssertPendingThenRepaired(host, marker: true);
    }

    [Fact]
    public void A_run_killed_after_the_marker_is_removed_reads_pending_and_lock_verify_repairs_it()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: true, mark: false);
        host.KillAfterTheMarkerIsRemoved();

        var killed = host.Page("lock", "machine");

        Assert.NotEqual(0, killed.Exit);
        Assert.False(File.Exists(host.Marker), "the marker stayed");
        host.WorkAgain();
        AssertPendingThenRepaired(host, marker: false);
    }

    // The files as a stop after a single write leaves them.
    [Theory]
    [InlineData("cloud", false, true)]          // adding: the mark only
    [InlineData("cloud", true, false)]          // adding: the mark and the marker
    [InlineData("list by a person", true, false)] // removing: the record and the mark, the marker still there
    [InlineData("list by a person", false, false)] // removing: the marker gone, nginx not told
    public void The_files_of_a_stopped_run_read_pending_and_lock_verify_repairs_them(string record, bool marker, bool markerAfter)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker, mark: true);

        AssertPendingThenRepaired(host, marker: record == "cloud" || markerAfter);
    }

    private static void AssertPendingThenRepaired(Host host, bool marker)
    {
        var said = host.Page("lock", "state");
        Assert.StartsWith("state\tpending\n", said.Out);
        var was = host.Snapshot(host.Record);
        host.ForgetCalls();

        var run = host.Page("lock", "verify");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(host.Calls, IsReload);
        Assert.False(File.Exists(host.Pending), "the mark stayed");
        Assert.Equal(marker, File.Exists(host.Marker));
        Assert.Equal(was, host.Snapshot(host.Record));
    }

    // L8.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Lock_verify_that_cannot_write_the_marker_says_pending(bool marked)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: false, mark: marked);
        host.MarkerCannotBeWritten();

        var run = host.Page("lock", "verify");

        Assert.Equal(1, run.Exit);
        Assert.Contains(NotTaken, run.Output);
        Assert.DoesNotContain("not in force", run.Output);
        Assert.False(File.Exists(host.Marker), "a marker");
        Assert.True(File.Exists(host.Pending), "no mark");
    }

    // L11.
    [Theory]
    [InlineData("lock machine")]
    [InlineData("lock machine --by setup")]
    [InlineData(ForSetup)]
    [InlineData("lock verify")]
    public void A_marker_that_cannot_be_removed_is_said_the_mark_stays_and_the_command_fails(string command)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("list by a person", marker: true, mark: false);
        host.MarkerCannotBeRemoved();

        var run = host.Page(command.Split(' '));

        Assert.Equal(1, run.Exit);
        Assert.Contains($"xrc-page: {host.Marker} could not be removed.", run.Output);
        Assert.True(File.Exists(host.Marker));
        Assert.True(File.Exists(host.Pending), "the mark is not kept");
        Assert.DoesNotContain(ListDecides, run.Output);
        Assert.DoesNotContain("list decides now", run.Output);
    }

    // --------------------------------------------------------------------------- D5: two warnings and a reason word

    private const string RefusedWarning = "WARNING: nginx refuses its configuration: until it is corrected, the page answers as before. See: sudo nginx -t";
    private const string UnconfirmedWarning = "WARNING: nginx did not confirm the reload, or it cannot be known whether it runs: the page may answer as before.";

    [Theory]
    [InlineData("machine", Refuses)]
    [InlineData("machine", ReloadFails)]
    [InlineData("machine", Unknowable)]
    [InlineData("verify removing", Refuses)]
    [InlineData("verify removing", ReloadFails)]
    [InlineData("verify removing", Unknowable)]
    [InlineData("verify adding", Refuses)]
    [InlineData("verify adding", ReloadFails)]
    [InlineData("verify adding", Unknowable)]
    [InlineData("azure", ReloadFails)]
    [InlineData("azure", Unknowable)]
    public void The_warning_says_whether_nginx_refused_or_did_not_confirm(string command, string nginx)
    {
        if (NoBash()) return;
        using var host = new Host();
        var args = Failing(host, command, nginx);

        var run = host.Page(args);

        var lines = run.Output.Split('\n');
        Assert.Contains(nginx == Refuses ? RefusedWarning : UnconfirmedWarning, lines);
        Assert.DoesNotContain(nginx == Refuses ? UnconfirmedWarning : RefusedWarning, lines);
    }

    private static string[] Failing(Host host, string command, string nginx)
    {
        if (command == "machine") host.Arrange("cloud", marker: true, mark: false);
        if (command == "verify removing") host.Arrange("list by a person", marker: true, mark: false);
        if (command == "verify adding") host.Arrange("cloud", marker: false, mark: false);
        host.NginxRefuses = nginx == Refuses;
        host.NginxReloadFails = nginx == ReloadFails;
        host.NginxIsActiveExit = nginx == Unknowable ? 1 : null;
        return command switch { "machine" => ["lock", "machine"], "azure" => SetupArgs, _ => ["lock", "verify"] };
    }

    // One case for each command and each cause: the word the setup reads instead of a sentence.
    [Theory]
    [InlineData("machine, nginx refuses", "refused")]
    [InlineData("verify removing, nginx refuses", "refused")]
    [InlineData("verify adding, nginx refuses", "refused")]
    [InlineData("azure, nginx refuses", "refused")]
    [InlineData("machine, reload fails", "unconfirmed")]
    [InlineData("machine, nginx unknown", "unconfirmed")]
    [InlineData("verify adding, reload fails", "unconfirmed")]
    [InlineData("azure, reload fails", "unconfirmed")]
    [InlineData("azure, nginx unknown", "unconfirmed")]
    [InlineData("azure, no answer", "azure")]
    [InlineData("azure, not a machine of Azure", "azure")]
    [InlineData("azure by hand, not a machine of Azure", "azure")]
    [InlineData("azure, another machine named", "another")]
    [InlineData("azure, container", "container")]
    [InlineData("azure by hand, container", "container")]
    [InlineData("azure, a person's list", "person")]
    [InlineData("azure by hand, a person's list and a password", "person")]
    [InlineData("azure by hand, a password", "password")]
    [InlineData("azure, everyone and a password", "password")]
    [InlineData("machine, the record cannot be written", "write")]
    [InlineData("machine, the marker cannot be removed", "write")]
    [InlineData("verify, the marker cannot be removed", "write")]
    [InlineData("verify, the marker cannot be written", "write")]
    [InlineData("verify, the mark cannot be written", "write")]
    [InlineData("azure, the marker cannot be written", "write")]
    [InlineData("azure, the mark cannot be written", "write")]
    public void A_lock_command_that_fails_prints_one_reason_line(string cause, string word)
    {
        if (NoBash()) return;
        var parts = cause.Split(", ", 2);
        var (command, why) = (parts[0], parts[1]);
        using var host = new Host { Container = why == "container" };
        string[] args = command switch
        {
            "azure" => SetupArgs.ToArray(),
            "azure by hand" => ["lock", "azure"],
            "machine" => ["lock", "machine"],
            _ => ["lock", "verify"],
        };
        switch (why)
        {
            case "nginx refuses": args = Failing(host, command, Refuses); break;
            case "reload fails": args = Failing(host, command, ReloadFails); break;
            case "nginx unknown": args = Failing(host, command, Unknowable); break;
            case "no answer": host.Answers((string?)null); break;
            case "not a machine of Azure": host.SignInWithEntra(); host.Change("not Azure"); break;
            case "another machine named": args[Array.IndexOf(args, "--machine") + 1] = Other; break;
            case "container": host.SignInWithEntra(); break;
            case "a person's list":
            case "a person's list and a password": host.Arrange("list by a person", marker: false, mark: false); break;
            case "a password": break;
            case "everyone and a password": args[Array.IndexOf(args, "--verdict") + 1] = "everyone"; break;
            case "the record cannot be written": host.Arrange("cloud", marker: true, mark: false); host.RecordCannotBeWritten(); break;
            case "the marker cannot be removed": host.Arrange("list by a person", marker: true, mark: false); host.MarkerCannotBeRemoved(); break;
            case "the marker cannot be written":
            case "the mark cannot be written":
                if (command == "verify") host.Arrange("cloud", marker: false, mark: false);
                if (why == "the marker cannot be written") host.MarkerCannotBeWritten();
                else host.MarkCannotBeWritten();
                break;
            default: throw new ArgumentOutOfRangeException(nameof(cause), cause, null);
        }

        var run = host.Page(args);

        Assert.True(run.Exit == 1, $"exit {run.Exit}: {run.Output}");
        Assert.Equal(["reason\t" + word], run.Out.Split('\n').Where(l => l.StartsWith("reason\t", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("lock azure")]
    [InlineData("lock machine")]
    [InlineData("lock verify")]
    public void A_lock_command_that_does_its_work_prints_no_reason_line(string command)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: false, mark: false);

        var run = host.Page(command == "lock azure" ? SetupArgs : command.Split(' '));

        Assert.True(run.Exit == 0, run.Output);
        Assert.DoesNotContain("reason\t", run.Output);
    }

    // --------------------------------------------------------------------------------- D7: the guarded give-back

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public void The_setup_s_give_back_over_a_person_s_list_keeps_the_record_and_takes_the_marker_away(bool marker, bool mark)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("list by a person", marker, mark);
        var was = host.Snapshot(host.Record);

        var run = host.Page("lock", "machine", "--for-setup");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(was, host.Snapshot(host.Record));
        Assert.False(File.Exists(host.Marker), "the marker stayed");
        Assert.False(File.Exists(host.Pending), "the mark stayed");
    }

    [Theory]
    [InlineData("none")]
    [InlineData("cloud")]
    [InlineData("cloud by a person")]
    [InlineData("list by the setup")]
    [InlineData("unreadable")]
    public void The_setup_s_give_back_over_anything_else_records_the_list_by_the_setup(string record)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker: true, mark: false);

        var run = host.Page("lock", "machine", "--for-setup");

        Assert.True(run.Exit == 0, run.Output);
        var kept = File.ReadAllLines(host.Record);
        Assert.Contains("lock=list", kept);
        Assert.Contains("by=setup", kept);
        Assert.False(File.Exists(host.Marker), "the marker stayed");
    }

    // L4: a person chooses while the setup is reading Azure.
    [Fact]
    public void A_person_s_choice_made_during_the_setup_survives_its_give_back_and_its_next_lock_azure()
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        Assert.Equal(0, host.Page("lock", "machine").Exit);
        var was = host.Snapshot(host.Record);

        var back = host.Page("lock", "machine", "--for-setup");
        var again = host.Page(SetupArgs);

        Assert.True(back.Exit == 0, back.Output);
        Assert.Equal(1, again.Exit);
        Assert.Contains("xrc-page: a person chose on this machine that its own list decides. Nothing changed.", again.Output);
        Assert.Equal(was, host.Snapshot(host.Record));
        Assert.False(File.Exists(host.Marker), "the marker was written");
    }

    [Fact]
    public void The_usage_lists_for_setup_as_what_the_guided_setup_runs()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("--help");

        Assert.True(run.Exit == 0, run.Output);
        var line = Assert.Single(run.Output.Split('\n'), l => l.Contains("--for-setup", StringComparison.Ordinal));
        Assert.Contains("guided setup", line);
    }

    // L9: only "not active" (3) and "no such unit" (4) say that nginx is stopped.
    [Theory]
    [InlineData("lock machine")]
    [InlineData("lock verify")]
    public void When_it_cannot_be_known_whether_nginx_runs_the_mark_stays_and_nothing_reports_success(string command)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (command == "lock verify") host.Arrange("list by a person", marker: false, mark: true);
        else host.Arrange("cloud", marker: true, mark: false);
        host.NginxIsActiveExit = 1;

        var run = host.Page(command.Split(' '));

        Assert.True(File.Exists(host.Pending), "the mark is gone: " + run.Output);
        Assert.Equal(1, run.Exit);
        Assert.Contains(NotTaken, run.Output);
        Assert.DoesNotContain("decides", run.Output);
    }

    [Fact]
    public void When_it_cannot_be_known_whether_nginx_runs_lock_azure_does_not_turn_the_mode_on()
    {
        if (NoBash()) return;
        using var host = new Host { NginxIsActiveExit = 1 };

        var run = host.Page(SetupArgs);

        Assert.Equal(1, run.Exit);
        AssertNothingTurnedOn(host);
        Assert.True(File.Exists(host.Pending), "no mark");
        Assert.DoesNotContain(NowDecides, run.Output);
        Assert.DoesNotContain("Nothing changed", run.Output);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(4)]
    public void A_stopped_or_absent_nginx_leaves_nothing_to_take(int isActive)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: true, mark: true);
        host.NginxIsActiveExit = isActive;

        var run = host.Page("lock", "machine");

        Assert.True(run.Exit == 0, run.Output);
        Assert.False(File.Exists(host.Pending), "a mark");
        Assert.False(File.Exists(host.Marker));
        Assert.DoesNotContain(host.Calls, IsReload);
    }

    // M1: the setup's give-back is pending; the person does what the tool prints.
    [Theory]
    [InlineData(Refuses)]
    [InlineData(ReloadFails)]
    public void Following_the_printed_fix_after_the_setup_s_give_back_keeps_by_setup_and_the_setup_turns_the_mode_on_again(string nginx)
    {
        if (NoBash()) return;
        using var host = new Host();
        Assert.Equal(0, host.Page(SetupArgs).Exit);
        host.NginxRefuses = nginx == Refuses;
        host.NginxReloadFails = nginx == ReloadFails;
        host.Page("lock", "machine", "--by", "setup");
        var said = host.Page("lock").Output;
        var fix = Regex.Match(said, @"then sudo xrc-page ([a-z][a-z \-]*[a-z])");
        Assert.True(fix.Success, "no fix is printed: " + said);
        host.NginxRefuses = false;
        host.NginxReloadFails = false;

        var followed = host.Page(fix.Groups[1].Value.Split(' '));

        Assert.True(followed.Exit == 0, followed.Output);
        Assert.Contains("by=setup", File.ReadAllLines(host.Record));
        var again = host.Page(SetupArgs);
        Assert.True(again.Exit == 0, again.Output);
        AssertMarker(host);
    }

    // The marker with no choice of the firewall of Azure: the fix closes the page and rewrites nothing.
    [Theory]
    [InlineData("none", "")]
    [InlineData("none", "--check")]
    [InlineData("list by a person", "")]
    [InlineData("list by a person", "--check")]
    public void Where_every_address_reaches_the_sign_in_the_fix_is_lock_verify_and_it_closes_the_page(string record, string option)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker: true, mark: false);
        var was = host.Snapshot(host.Record);

        var said = host.Page(option.Length == 0 ? ["lock"] : ["lock", option]);

        Assert.Contains("every address reaches the sign-in", said.Output);
        Assert.Contains(Retry, said.Output);
        Assert.DoesNotContain("sudo xrc-page lock machine", said.Output);
        var followed = host.Page("lock", "verify");
        Assert.True(followed.Exit == 0, followed.Output);
        Assert.False(File.Exists(host.Marker), "the page is still open");
        Assert.Equal(was, host.Snapshot(host.Record));
    }

    // L2: there was nothing for nginx to take.
    [Theory]
    [InlineData("none", "person")]
    [InlineData("list by the setup", "person")]
    [InlineData("list by the setup", "setup")]
    [InlineData("list by a person", "person")]
    public void Lock_machine_where_the_list_already_decides_leaves_no_mark_and_Entra_can_be_turned_off(string record, string by)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(record, marker: false, mark: false);
        host.SignInWithEntra();
        host.NginxRefuses = true;

        var run = host.Page("lock", "machine", "--by", by);

        Assert.False(File.Exists(host.Pending), "a mark with nothing to take: " + run.Output);
        Assert.True(run.Exit == 0, run.Output);
        var off = host.Page("entra", "off");
        Assert.True(off.Exit == 0, off.Output);
        Assert.False(File.Exists(host.EnvFile), "the sign-in stayed on");
    }

    // A mark that cannot be written (here: it leads into a folder that is not there) does not keep the page open.
    [Theory]
    [InlineData("machine")]
    [InlineData("verify")]
    public void A_mark_that_cannot_be_written_does_not_keep_the_marker(string command)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("list by a person", marker: true, mark: false);
        File.CreateSymbolicLink(host.Pending, Path.Combine(host.Witness, "not-there"));

        var run = host.Page("lock", command);

        Assert.False(File.Exists(host.Marker), "the marker stayed: " + run.Output);
        Assert.Contains(host.Calls, IsReload);
        Assert.True(run.Exit == 0, run.Output);
    }

    // L3: at lock verify nginx does not take the marker it has just written.
    [Theory]
    [InlineData(Refuses, false)]
    [InlineData(Refuses, true)]
    [InlineData(ReloadFails, false)]
    [InlineData(ReloadFails, true)]
    public void Lock_verify_that_cannot_apply_the_marker_says_pending_and_never_in_force(string nginx, bool marked)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: false, mark: marked);
        host.NginxRefuses = nginx == Refuses;
        host.NginxReloadFails = nginx == ReloadFails;

        var run = host.Page("lock", "verify");

        Assert.Contains(NotTaken, run.Output);
        Assert.DoesNotContain("lock: in force", run.Output);
        Assert.DoesNotContain("list was chosen", run.Output);
        Assert.Equal(1, run.Exit);
        Assert.True(File.Exists(host.Pending), "no mark");
    }

    // L7: the identifier answers and the vmId does not, with the marker there.
    [Fact]
    public void Another_identifier_with_a_silent_vm_id_takes_the_marker_away()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: true, mark: false);
        host.Answers(Other);
        host.AnswersVmId(null);

        var run = host.Page("lock", "verify");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("lock: not in force (this is another machine)", run.Output);
        Assert.False(File.Exists(host.Marker));
        Assert.Contains(host.Calls, IsReload);
    }

    // L7: a record with no vmId, with the marker there.
    [Fact]
    public void A_record_without_a_vm_id_takes_the_marker_away()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: true, mark: false);
        File.WriteAllText(host.Record, $"lock=cloud\nmachine={Machine}\nset={ReadAt}\nby=setup\n");

        var run = host.Page("lock", "verify");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("lock: not in force (the record does not say which virtual machine it was made for)", run.Output);
        Assert.False(File.Exists(host.Marker));
        Assert.Contains(host.Calls, IsReload);
    }

    // L7: no answer, the marker and the mark there.
    [Theory]
    [InlineData(Accepts)]
    [InlineData(Refuses)]
    [InlineData(ReloadFails)]
    public void With_no_answer_and_the_mark_there_lock_verify_gives_nginx_the_change_again(string nginx)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("cloud", marker: true, mark: true);
        host.Answers((string?)null);
        host.NginxRefuses = nginx == Refuses;
        host.NginxReloadFails = nginx == ReloadFails;

        var run = host.Page("lock", "verify");

        AssertMarker(host);
        Assert.Contains(host.Calls, c => c.StartsWith("nginx -t", StringComparison.Ordinal));
        if (nginx == Accepts)
        {
            Assert.True(run.Exit == 0, run.Output);
            Assert.Contains("lock: as it was (Azure did not say which machine this is, in three tries)", run.Output);
            Assert.False(File.Exists(host.Pending), "the mark stayed");
        }
        else
        {
            Assert.Equal(1, run.Exit);
            Assert.Contains(NotTaken, run.Output);
            Assert.DoesNotContain("as it was", run.Output);
            Assert.True(File.Exists(host.Pending), "the mark is gone");
        }
    }

    // L8: nginx -t passed and the reload was not confirmed: nginx may have the marker already.
    [Theory]
    [InlineData("none")]
    [InlineData("cloud")]
    [InlineData("list by the setup")]
    public void A_lock_azure_whose_reload_fails_puts_the_files_back_leaves_the_mark_and_Entra_stays_on(string before)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange(before, marker: before == "cloud", mark: false);
        host.SignInWithEntra();
        var was = host.Snapshot(host.Record, host.Reading, host.Marker);
        host.NginxReloadFails = true;

        var run = host.Page(SetupArgs);

        Assert.Equal(1, run.Exit);
        Assert.Equal(was, host.Snapshot(host.Record, host.Reading, host.Marker));
        Assert.DoesNotContain(host.Kept, f => f.Contains(".before", StringComparison.Ordinal));
        Assert.True(File.Exists(host.Pending), "no mark: " + run.Output);
        Assert.DoesNotContain("Nothing changed", run.Output);
        var off = host.Page("entra", "off");
        Assert.Equal(1, off.Exit);
        Assert.Contains("the Microsoft Entra ID sign-in stays on", off.Output);
        Assert.True(File.Exists(host.EnvFile), "the sign-in was turned off");
    }

    [Fact]
    public void A_lock_azure_whose_reload_fails_gives_nginx_the_files_put_back_once_more()
    {
        if (NoBash()) return;
        using var host = new Host { NginxReloadFailsOnce = true };

        var run = host.Page(SetupArgs);

        Assert.Equal(1, run.Exit);
        AssertNothingTurnedOn(host);
        Assert.Equal(2, host.Calls.Count(IsReload));
        Assert.False(File.Exists(host.Pending), "a mark although nginx took the files put back");
        Assert.DoesNotContain("Nothing changed", run.Output);
    }

    // L10: a person's choice, the password sign-in: the refusal names a way back that works.
    [Fact]
    public void The_refusal_of_lock_azure_over_a_person_s_choice_names_the_way_back_and_it_works()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.Arrange("list by a person", marker: false, mark: false);
        var was = host.Snapshot(host.Record);

        var run = host.Page("lock", "azure");

        Assert.Equal(1, run.Exit);
        Assert.Equal(was, host.Snapshot(host.Record));
        Assert.Matches(@"(?s)sudo xrc-page lock machine --by setup.*guided setup", run.Output);
        var back = host.Page("lock", "machine", "--by", "setup");
        Assert.True(back.Exit == 0, back.Output);
        var setup = host.Page(SetupArgs);
        Assert.True(setup.Exit == 0, setup.Output);
    }

    [Fact]
    public void The_usage_lists_who_lock_machine_records()
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Page("--help");

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains("--by setup|person", run.Output);
    }

    // ------------------------------------------------------------- a site of an older version (T044)

    // The words of `reason` there were before this refusal: its own word is none of them.
    private static readonly string[] EarlierReasons = ["refused", "unconfirmed", "azure", "another", "container", "person", "password", "write"];

    private static string ReasonOf(Run run) => Regex.Match(run.Out, "(?m)^reason\t([a-z-]+)$").Groups[1].Value;

    /// <summary>The word the machine gives when <c>lock azure</c> meets a site of an older version: what the guided setup
    /// reads. Empty when it gives none.</summary>
    internal static string ReasonOnAnOlderSite()
    {
        using var host = new Host();
        host.OldSite("sites-available");
        return ReasonOf(host.Page(SetupArgs));
    }

    // A claim that the firewall of Azure decides; "not in force" is none.
    private static void AssertNoCloudClaim(string said)
    {
        Assert.DoesNotContain("the firewall of Azure decides", said, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("the firewall of Azure now decides", said, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotMatch(@"(?i)(?<!\bnot )\bin force\b", said);
    }

    [Theory]
    [InlineData("sites-available", true)]
    [InlineData("sites-available", false)]
    [InlineData("sites-enabled", true)]
    [InlineData("conf.d", true)]
    [InlineData("include in a comment", true)]
    [InlineData("include in a comment", false)]
    public void On_a_site_of_an_older_version_lock_azure_refuses_before_its_first_write(string site, bool fromTheSetup)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite(site);
        // By hand the sign-in has to be Entra for the command to get that far.
        host.SignInWithEntra();
        var before = host.Everything();

        var run = fromTheSetup ? host.Page(SetupArgs) : host.Page("lock", "azure");

        Assert.True(run.Exit == 1, $"exit {run.Exit}:\n{run.Output}");
        Assert.Contains("install.sh", run.Output);
        Assert.Contains("--no-dashboard", run.Output);
        var word = ReasonOf(run);
        Assert.Single(run.Out.Split('\n'), l => l.StartsWith("reason\t", StringComparison.Ordinal));
        Assert.NotEqual("", word);
        Assert.DoesNotContain(word, EarlierReasons);
        AssertNothingTurnedOn(host);
        Assert.False(File.Exists(host.Pending), "the mark was written");
        Assert.Equal(before, host.Everything());
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("nginx", StringComparison.Ordinal) || IsReload(c));
    }

    // T052: what is seen cannot tell an older site from a line changed by hand, so neither is said as the fact.
    private static void AssertOlderOrChangedByHand(Run run)
    {
        Assert.Contains("by hand", run.Output);
        Assert.All(run.Output.Split('\n').Where(l => l.Contains("older version", StringComparison.Ordinal)),
            l => Assert.Contains("by hand", l));
        Assert.Contains("install.sh", run.Output);
        Assert.Contains("--no-dashboard", run.Output);
    }

    [Theory]
    [InlineData("sites-available", true)]
    [InlineData("sites-available", false)]
    [InlineData("include in a comment", true)]
    [InlineData("two spaces", true)]
    public void The_refusal_of_lock_azure_over_the_site_says_an_older_version_or_a_line_changed_by_hand(string site, bool fromTheSetup)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (site == "two spaces") host.IncludeTheMarkerAs(site);
        else host.OldSite(site);
        host.SignInWithEntra();

        var run = fromTheSetup ? host.Page(SetupArgs) : host.Page("lock", "azure");

        Assert.Equal(1, run.Exit);
        Assert.Equal("site", ReasonOf(run));
        AssertOlderOrChangedByHand(run);
        AssertNothingTurnedOn(host);
    }

    [Theory]
    [InlineData("lock", "sites-available")]
    [InlineData("lock", "include in a comment")]
    [InlineData("lock verify", "sites-available")]
    [InlineData("lock verify", "include in a comment")]
    public void Lock_over_a_site_that_does_not_read_the_choice_says_an_older_version_or_a_line_changed_by_hand(string command, string site)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite(site);
        host.Arrange("cloud", marker: false, mark: false);

        var run = host.Page(command.Split(' '));

        Assert.True(run.Exit == 0, run.Output);
        AssertOlderOrChangedByHand(run);
    }

    // The file of sites-enabled is the one nginx has, whatever sites-available still holds.
    [Fact]
    public void A_site_of_this_version_in_sites_enabled_lets_lock_azure_turn_the_mode_on()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.NewSiteInSitesEnabledOverAnOldOne();

        var run = host.Page(SetupArgs);

        Assert.True(run.Exit == 0, run.Output);
        AssertMarker(host);
    }

    [Fact]
    public void An_include_of_the_marker_with_a_comment_after_it_counts()
    {
        if (NoBash()) return;
        using var host = new Host();
        File.WriteAllText(host.Site, File.ReadAllText(host.Site).Replace("cloud*.conf;", "cloud*.conf; # the marker", StringComparison.Ordinal));

        var run = host.Page(SetupArgs);

        Assert.True(run.Exit == 0, run.Output);
        AssertMarker(host);
    }

    [Theory]
    [InlineData("lock", false)]
    [InlineData("lock", true)]
    [InlineData("lock --check", false)]
    [InlineData("lock --check", true)]
    [InlineData("lock verify", false)]
    [InlineData("lock verify", true)]
    public void A_recorded_choice_on_a_site_of_an_older_version_is_never_said_to_be_in_force(string command, bool marker)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("sites-available");
        host.Arrange("cloud", marker, mark: false);

        var run = host.Page(command.Split(' '));

        AssertNoCloudClaim(run.Output);
        Assert.Contains("install.sh", run.Output);
    }

    // lock state has three lines and no other: it names no installer, and never says that the cloud firewall decides.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Lock_state_on_a_site_of_an_older_version_is_not_cloud(bool marker)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("sites-available");
        host.Arrange("cloud", marker, mark: false);

        var run = host.Page("lock", "state");

        Assert.True(run.Exit == 0, run.Output);
        var said = Regex.Match(run.Out, "\\Astate\t([a-z]+)\nchoice\tcloud\nby\tsetup\n\\z");
        Assert.True(said.Success, run.Output);
        var state = said.Groups[1].Value;
        Assert.NotEqual("cloud", state);
        if (state == "list") Assert.Contains("the machine's own list decides", host.Page("lock").Output, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("", false)]
    [InlineData("", true)]
    [InlineData("--quiet", false)]
    [InlineData("--quiet", true)]
    public void The_check_on_a_site_of_an_older_version_names_the_installer_and_no_cloud_lock(string option, bool marker)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("sites-available");
        host.Arrange("cloud", marker, mark: false);

        var run = host.Check(option);

        // What is said of the page before the line of nginx: the other parts of this host name the installer too.
        var page = string.Join('\n', run.Output.Split('\n')
            .SkipWhile(l => !Regex.IsMatch(l, @"(?i)\bpage\b")).TakeWhile(l => !l.Contains("the monitoring page:", StringComparison.Ordinal)));
        AssertNoCloudClaim(page);
        Assert.Contains("install.sh", page);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Allow_on_a_site_of_an_older_version_refuses_also_with_the_cloud_firewall_recorded(bool marker)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("sites-available");
        host.Arrange("cloud", marker, mark: false);
        var before = host.Snapshot(host.Network, host.Site);

        var run = host.Page("allow", "add", "198.51.100.20");

        Assert.True(run.Exit == 1, $"exit {run.Exit}:\n{run.Output}");
        Assert.Contains("install.sh", run.Output);
        AssertNoCloudClaim(run.Output);
        Assert.Equal(before, host.Snapshot(host.Network, host.Site));
    }

    // ------------------------------------------------- an include of the marker written in another form nginx accepts

    // nginx reads the marker in each of these: a site that has one of them is not one that does not read it.
    // `lock azure` may keep refusing there, and nothing is asked of it.
    [Theory]
    [InlineData("two spaces")]
    [InlineData("quotes")]
    [InlineData("no asterisk")]
    public void A_marker_nginx_reads_with_no_record_is_an_open_page(string form)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.IncludeTheMarkerAs(form);
        host.Arrange("none", marker: true, mark: false);

        var state = host.Page("lock", "state");
        var check = host.Page("lock", "--check");

        Assert.Equal("state\topen\nchoice\tnone\nby\t-\n", state.Out);
        Assert.Contains("OFF      the page: every address reaches the sign-in, and no choice of the firewall of Azure is recorded on this machine",
            check.Output.Split('\n'));
    }

    [Theory]
    [InlineData("two spaces")]
    [InlineData("quotes")]
    [InlineData("no asterisk")]
    public void A_marker_nginx_reads_with_the_choice_recorded_is_the_cloud_firewall(string form)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.IncludeTheMarkerAs(form);
        host.Arrange("cloud", marker: true, mark: false);

        var run = host.Page("lock", "state");

        Assert.Equal("state\tcloud\nchoice\tcloud\nby\tsetup\n", run.Out);
    }

    [Theory]
    [InlineData("two spaces")]
    [InlineData("quotes")]
    [InlineData("no asterisk")]
    public void Turning_Entra_off_takes_away_a_marker_nginx_reads_before_the_sign_in_changes(string form)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.IncludeTheMarkerAs(form);
        host.SignInWithEntra();
        host.Arrange("none", marker: true, mark: false);

        var run = host.Page("entra", "off");

        Assert.True(run.Exit == 0, run.Output);
        Assert.False(File.Exists(host.Marker), "the marker stayed");
        Assert.Equal(["without the marker"], host.Reloads);
        Assert.False(File.Exists(host.EnvFile), "the sign-in did not change");
        var calls = host.Calls;
        var reload = calls.FindIndex(IsReload);
        var restart = calls.FindIndex(c => c.StartsWith("systemctl restart ", StringComparison.Ordinal));
        Assert.True(reload >= 0 && restart > reload, string.Join('\n', calls));
    }

    // A marker is never left to a password sign-in, whether or not the site reads it today.
    [Fact]
    public void Turning_Entra_off_on_a_site_of_an_older_version_takes_away_a_marker_with_no_record()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("sites-available");
        host.SignInWithEntra();
        host.Arrange("none", marker: true, mark: false);

        var run = host.Page("entra", "off");

        Assert.True(run.Exit == 0, run.Output);
        Assert.False(File.Exists(host.Marker), "the marker stayed");
        Assert.False(File.Exists(host.EnvFile), "the sign-in did not change");
    }

    // T047: the marker is gone, and only nginx's answer is missing. The sentence says that, and what to do.
    [Theory]
    [InlineData("none", "nginx refuses")]
    [InlineData("cloud", "nginx refuses")]
    [InlineData("none", "the reload fails")]
    [InlineData("none", "nginx may or may not run")]
    public void Turning_Entra_off_says_that_nginx_has_not_confirmed_the_marker_taken_away(string record, string nginx)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("sites-available");
        host.SignInWithEntra();
        host.Arrange(record, marker: true, mark: false);
        if (nginx == "nginx refuses") host.NginxRefuses = true;
        else if (nginx == "the reload fails") host.NginxReloadFails = true;
        else host.NginxIsActiveExit = 1;

        var run = host.Page("entra", "off");

        Assert.Equal(1, run.Exit);
        Assert.True(File.Exists(host.EnvFile), "the sign-in changed");
        Assert.False(File.Exists(host.Marker), "the marker stayed");
        Assert.True(File.Exists(host.Pending), "no mark");
        Assert.DoesNotContain("could not be taken away", run.Output);
        var said = Assert.Single(run.Output.Split('\n'), l => l.StartsWith("xrc-page: ", StringComparison.Ordinal));
        Assert.Matches("(?i)nginx (has |did )?not (yet )?confirm", said);
        Assert.Contains("sudo nginx -t", said);
        Assert.Contains("entra off", said);

        // And doing that works.
        host.NginxRefuses = false;
        host.NginxReloadFails = false;
        host.NginxIsActiveExit = null;
        var again = host.Page("entra", "off");
        Assert.True(again.Exit == 0, again.Output);
        Assert.False(File.Exists(host.EnvFile), "the sign-in did not change");
    }

    [Fact]
    public void Turning_Entra_off_with_a_marker_that_cannot_be_removed_still_says_that_it_could_not()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.OldSite("sites-available");
        host.SignInWithEntra();
        host.Arrange("none", marker: true, mark: false);
        host.MarkerCannotBeRemoved();

        var run = host.Page("entra", "off");

        Assert.Equal(1, run.Exit);
        Assert.True(File.Exists(host.Marker));
        Assert.True(File.Exists(host.EnvFile), "the sign-in changed");
        Assert.Contains("could not be", run.Output);
    }

    // ------------------------------------------------------------------------------------------------------ helpers

    private static bool IsReload(string call) => call is "systemctl reload nginx" or "nginx -s reload" || call.StartsWith("systemctl reload nginx.", StringComparison.Ordinal);

    // Its presence means "the cloud firewall decides now"; its content is fixed.
    private static void AssertMarker(Host host)
    {
        Assert.True(File.Exists(host.Marker), "no marker");
        var directives = File.ReadAllLines(host.Marker).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
        Assert.Contains("allow all;", directives);
        Assert.All(directives, l => Assert.Contains(l, new[] { "allow all;", "set $sentinel_page_open 1;" }));
    }

    private static void AssertNothingTurnedOn(Host host)
    {
        Assert.False(File.Exists(host.Marker), "the marker was written");
        Assert.False(File.Exists(host.Record), "the record was written");
        Assert.False(File.Exists(host.Reading), "the reading was written");
    }

    private static bool NoBash() => OperatingSystem.IsWindows() || !File.Exists("/bin/bash");

    // Output is both streams; Out is standard output only.
    private sealed record Run(int Exit, string Output, string Out);

    private sealed class Host : IDisposable
    {
        private const string AzureTag = "7783-7084-3265-9085-8269-3286-77";
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-lock-");

        public Host()
        {
            foreach (var folder in new[]
                     {
                         "bin", "run", "stub", "sys/class/dmi/id", "usr/local/lib/intrusion-sentinel", "opt/intrusion-sentinel",
                         "etc/intrusion-sentinel", "etc/nginx/sentinel-dashboard", "etc/nginx/sites-available", "etc/nginx/sites-enabled",
                         "etc/fail2ban/jail.d", "run/sentinel-page",
                     })
                Directory.CreateDirectory(At(folder));
            File.WriteAllText(Tag, AzureTag + "\n");
            // One entry beyond the first list, which is taken from the library so that it is written in one place.
            var first = Regex.Match(File.ReadAllText(RepoFile("deploy", "linux", "page-network.sh")), "(?m)^DASHBOARD_FIRST_ALLOW=\"([^\"]+)\"").Groups[1].Value;
            // The three files say one list, as the installer leaves them.
            string[] entries = [.. first.Split(' '), "203.0.113.10"];
            File.WriteAllText(Network, $"DASHBOARD_ALLOW=\"{string.Join(' ', entries)}\"\nDASHBOARD_PORT=9443\n");
            EditAllowConfByHand(entries);
            File.WriteAllText(ListedConf, string.Concat(entries.Where(a => a is not ("127.0.0.1" or "::1")).Select(a => $"{a} 1;\n")));
            File.WriteAllText(At("etc/nginx/sentinel-dashboard/tls.crt"), "");
            File.WriteAllText(At("etc/nginx/sentinel-dashboard/key.conf"), "");
            File.WriteAllText(At("etc/intrusion-sentinel/dashboard.env"), "");
            // The three lines of a site of this version, with the paths as this host writes them.
            File.WriteAllText(Site, ThisVersion);
            File.CreateSymbolicLink(At("etc/nginx/sites-enabled/sentinel-dashboard"), Site);
            File.WriteAllText(Jail, "[sentinel-page]\nenabled = true\n");
            StandIns();
            Answers(Machine);
            AnswersVmId(VmId);
        }

        /// <summary>allow.conf alone: a change of one of the two files that was not applied to the other.</summary>
        public void EditAllowConfByHand(params string[] entries) =>
            File.WriteAllText(AllowConf, "# of the installer\nallow 127.0.0.1;\nallow ::1;\n" +
                                         string.Concat(entries.Where(a => a is not ("127.0.0.1" or "::1")).Select(a => $"allow {a};\n")));

        private string At(string path) => Path.Combine(_dir.FullName, path);
        private string Tag => At("sys/class/dmi/id/chassis_asset_tag");
        public string Record => At("etc/intrusion-sentinel/page-lock");
        public string Reading => At("etc/intrusion-sentinel/page-firewall.reading");
        public string Network => At("etc/intrusion-sentinel/page-network.env");
        public string Marker => At("run/sentinel-page/cloud.conf");
        public string AllowConf => At("etc/nginx/sentinel-dashboard/allow.conf");
        public string ListedConf => At("etc/nginx/sentinel-dashboard/listed.conf");
        public string Site => At("etc/nginx/sites-available/sentinel-dashboard");
        public string Jail => At("etc/fail2ban/jail.d/sentinel-page.conf");
        public string Witness => At("was-run");
        /// <summary>Empty, in memory: a running nginx may not have what is on disk.</summary>
        public string Pending => At("run/sentinel-page/.pending");
        public string EnvFile => At("etc/intrusion-sentinel/page.env");
        /// <summary>The names of the files kept with the settings.</summary>
        public string[] Kept => [.. Directory.GetFiles(At("etc/intrusion-sentinel")).Select(f => Path.GetFileName(f))];

        // The three lines of a site of this version. Both includes name the files where they are on this host, as a copy
        // of a script names them.
        private string ThisVersion => $"server {{\n    listen 9443 ssl;\n    include {At("run")}/sentinel-page/cloud*.conf;\n" +
                                      $"    include {AllowConf};\n    deny all;\n}}\n";

        // The site of release 0.22.x: the list inline, and no include.
        private const string Inline = "server {\n    listen 9443 ssl;\n    allow 127.0.0.1;\n    allow ::1;\n    allow 203.0.113.10;\n    deny all;\n}\n";

        public void OldSite(string where)
        {
            var enabled = At("etc/nginx/sites-enabled/sentinel-dashboard");
            switch (where)
            {
                case "sites-available": File.WriteAllText(Site, Inline); break;
                case "include in a comment":
                    File.WriteAllText(Site, Inline.Replace("    deny all;", $"    # include {At("run")}/sentinel-page/cloud*.conf;\n    deny all;", StringComparison.Ordinal));
                    break;
                // A file of its own where the link was: it is the site in use, and sites-available is left over.
                case "sites-enabled": File.Delete(enabled); File.WriteAllText(enabled, Inline); break;
                case "conf.d":
                    Directory.CreateDirectory(At("etc/nginx/conf.d"));
                    File.Delete(enabled);
                    File.Delete(Site);
                    File.WriteAllText(At("etc/nginx/conf.d/sentinel-dashboard.conf"), Inline);
                    break;
                default: throw new ArgumentOutOfRangeException(nameof(where), where, null);
            }
        }

        /// <summary>The site of this version with its include of the marker edited by hand.</summary>
        public void IncludeTheMarkerAs(string form)
        {
            var written = $"include {At("run")}/sentinel-page/cloud*.conf;";
            var edited = form switch
            {
                "two spaces" => $"include  {At("run")}/sentinel-page/cloud*.conf;",
                "quotes" => $"include \"{At("run")}/sentinel-page/cloud*.conf\";",
                "no asterisk" => $"include {At("run")}/sentinel-page/cloud.conf;",
                _ => throw new ArgumentOutOfRangeException(nameof(form), form, null),
            };
            Assert.Contains(written, ThisVersion);
            File.WriteAllText(Site, ThisVersion.Replace(written, edited, StringComparison.Ordinal));
        }

        public void NewSiteInSitesEnabledOverAnOldOne()
        {
            var enabled = At("etc/nginx/sites-enabled/sentinel-dashboard");
            File.Delete(enabled);
            File.WriteAllText(enabled, ThisVersion);
            File.WriteAllText(Site, Inline);
        }

        public bool Container { get; init; }
        /// <summary>Only the variable container, without /.dockerenv.</summary>
        public bool ContainerVariable { get; init; }
        public void LeaveDockerEnv() => File.WriteAllText(At(".dockerenv"), "");
        /// <summary>Neither the variable nor the file: only systemd-detect-virt knows.</summary>
        public void SystemdSaysContainer() => Program("systemd-detect-virt", "echo lxc\nexit 0\n");
        public bool NginxRefuses { get; set; }
        public bool NginxStopped { get; set; }
        /// <summary>nginx -t passes and the reload fails.</summary>
        public bool NginxReloadFails { get; set; }
        /// <summary>The first reload fails, the ones after it do not.</summary>
        public bool NginxReloadFailsOnce { get; set; }
        /// <summary>What systemctl is-active exits with for nginx, when not 0.</summary>
        public int? NginxIsActiveExit { get; set; }

        /// <summary>A state of the machine written as it is kept, without running the command.</summary>
        public void Arrange(string record, bool marker, bool mark)
        {
            if (record != "none")
            {
                File.WriteAllText(Record, record switch
                {
                    "cloud" => $"lock=cloud\nmachine={Machine}\nvmid={VmId}\nset={ReadAt}\nby=setup\n",
                    "cloud by a person" => $"lock=cloud\nmachine={Machine}\nvmid={VmId}\nset={ReadAt}\nby=person\n",
                    "unreadable" => $"allow all;\n$(touch {Witness})\n",
                    "list by the setup" => $"lock=list\nset={ReadAt}\nby=setup\n",
                    "list by a person" => $"lock=list\nset={ReadAt}\nby=person\n",
                    _ => throw new ArgumentOutOfRangeException(nameof(record), record, null),
                });
                File.WriteAllText(Reading, $"at={ReadAt}\nverdict=some\ngroups=1\nsources=3\nnetwork=yes\nport=9443\n");
            }
            if (marker) File.WriteAllText(Marker, "allow all;\n");
            if (mark) File.WriteAllText(Pending, "");
        }

        /// <summary>Every file of the settings and of memory, with its content.</summary>
        public string[] Everything() =>
        [
            .. new[] { "etc/intrusion-sentinel", "run" }
                .SelectMany(folder => Directory.GetFiles(At(folder), "*", SearchOption.AllDirectories))
                // A lock file is empty and changes nothing of who may open the page: taking it is not a write.
                .Where(f => !f.EndsWith(".lock", StringComparison.Ordinal))
                .Order(StringComparer.Ordinal)
                .Select(f => f + ":" + Snapshot(f)[0]),
        ];

        // Stand-ins of mv and rm, made only where a test needs a write to fail, to be watched or to be the last thing the
        // command does. They act on the marker (or the record) and pass everything else to the real program.
        private void Move()
        {
            Program("mv", "to=\"${!#}\"\n" +
                          "if [[ -f \"$STUB/mv-fails\" && \"$to\" == */\"$(cat \"$STUB/mv-fails\")\" ]]; then exit 1; fi\n" +
                          "if [[ \"$to\" == */sentinel-page/cloud.conf ]]; then\n" +
                          "  if [[ -e \"${to%/*}/.pending\" ]]; then echo 'marker written, mark there'; else echo 'marker written, no mark'; fi >> \"$STUB/writes\"\n" +
                          "fi\n" +
                          "/bin/mv \"$@\" || exit $?\n" +
                          "if [[ -f \"$STUB/mv-kills\" && \"$to\" == */sentinel-page/cloud.conf ]]; then kill -9 \"$PPID\"; fi\n" +
                          "exit 0\n");
        }

        private void Remove()
        {
            Program("rm", "for a; do\n" +
                          "  if [[ \"$a\" == */sentinel-page/cloud.conf ]]; then\n" +
                          "    [[ ! -f \"$STUB/rm-fails\" ]] || exit 1\n" +
                          "    if [[ -f \"$STUB/rm-kills\" ]]; then /bin/rm \"$@\"; kill -9 \"$PPID\"; exit 0; fi\n" +
                          "  fi\n" +
                          "done\n" +
                          "exec /bin/rm \"$@\"\n");
        }

        /// <summary>Another command writes the record while the metadata service is asked, or while nginx reloads.</summary>
        public void RecordBecomesDuringTheQuestion(string record) => File.WriteAllText(At("stub/during-question"), record);
        public void RecordBecomesDuringTheReload(string record) => File.WriteAllText(At("stub/during-reload"), record);
        /// <summary>Every reload of nginx: whether the marker was there to be loaded.</summary>
        public string[] Reloads => File.Exists(At("stub/reloads")) ? File.ReadAllLines(At("stub/reloads")) : [];

        public void WatchMove() => Move();
        public string[] Writes => File.Exists(At("stub/writes")) ? File.ReadAllLines(At("stub/writes")) : [];
        public void MarkerCannotBeWritten() { Move(); File.WriteAllText(At("stub/mv-fails"), "cloud.conf"); }
        public void RecordCannotBeWritten() { Move(); File.WriteAllText(At("stub/mv-fails"), "page-lock"); }
        public void KillAfterTheMarkerIsWritten() { Move(); File.WriteAllText(At("stub/mv-kills"), ""); }
        public void MarkerCannotBeRemoved() { Remove(); File.WriteAllText(At("stub/rm-fails"), ""); }
        public void KillAfterTheMarkerIsRemoved() { Remove(); File.WriteAllText(At("stub/rm-kills"), ""); }
        public void WorkAgain()
        {
            File.Delete(At("stub/mv-kills"));
            File.Delete(At("stub/rm-kills"));
        }
        /// <summary>The mark leads into a folder that is not there.</summary>
        public void MarkCannotBeWritten() => File.CreateSymbolicLink(Pending, Path.Combine(Witness, "not-there"));

        public List<string> Calls => File.Exists(At("stub/calls")) ? [.. File.ReadAllLines(At("stub/calls"))] : [];
        /// <summary>The calls to the metadata service that ask which machine this is.</summary>
        public List<string> Asked => Calls.Where(c => c.StartsWith("curl ", StringComparison.Ordinal) && !c.Contains("healthz") && !c.Contains("/compute/vmId?")).ToList();
        /// <summary>The calls to the metadata service that ask the vmId.</summary>
        public List<string> AskedVmId => Calls.Where(c => c.StartsWith("curl ", StringComparison.Ordinal) && c.Contains("/compute/vmId?")).ToList();

        /// <summary>What the metadata service answers as the vmId; null is no answer.</summary>
        public void AnswersVmId(string? answer)
        {
            if (answer is null) File.Delete(At("stub/vmid"));
            else File.WriteAllText(At("stub/vmid"), answer);
        }
        public void ForgetCalls() => File.Delete(At("stub/calls"));

        public string[] Snapshot(params string[] files) =>
            files.Select(f => File.Exists(f) ? Convert.ToBase64String(File.ReadAllBytes(f)) : "absent").ToArray();

        /// <summary>What the metadata service answers, call by call; null is no answer. The last one stays.</summary>
        public void Answers(params string?[] answers)
        {
            foreach (var old in Directory.GetFiles(At("stub"), "answer*")) File.Delete(old);
            File.Delete(At("stub/asked"));
            for (var i = 0; i < answers.Length; i++) Write("stub/answer-" + (i + 1), answers[i]);
            Write("stub/answer", answers[^1]);

            void Write(string name, string? answer)
            {
                if (answer is null) File.WriteAllText(At(name + ".none"), "");
                else File.WriteAllText(At(name), answer);
            }
        }

        public void SignInWithEntra() => File.WriteAllText(EnvFile, "Page__SignIn=entra\n");

        /// <summary>/run is memory: after a boot the marker is not there.</summary>
        public void Boot()
        {
            File.Delete(Marker);
            File.Delete(Pending);
            File.Delete(At("stub/asked"));
        }

        /// <summary>What the machine is at its next start.</summary>
        public void Change(string state)
        {
            switch (state)
            {
                case "another": Answers(PageLockScriptTests.Other); break;
                case "no answer": Answers((string?)null); break;
                case "not Azure": File.WriteAllText(Tag, "To Be Filled By O.E.M.\n"); break;
                default: throw new ArgumentOutOfRangeException(nameof(state), state, null);
            }
        }

        public void CloudChosenThenBoot(string state)
        {
            var on = Page(SetupArgs);
            Assert.True(on.Exit == 0, on.Output);
            Boot();
            Change(state);
            ForgetCalls();
        }

        private void Program(string name, string body)
        {
            var path = At("bin/" + name);
            File.WriteAllText(path, "#!/bin/bash\n" + body);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        private void StandIns()
        {
            const string log = "printf '%s\\n' \"${0##*/} $*\" >> \"$STUB/calls\"\n";
            var rewrite = (string hook) => $"[[ ! -f \"$STUB/{hook}\" ]] || cat \"$STUB/{hook}\" > '{Record}'\n";
            Program("curl", "printf '%s\\n' \"curl $*\" >> \"$STUB/calls\"\n" +
                            "[[ \"$*\" != *healthz* ]] || exit 0\n" +
                            rewrite("during-question") +
                            "if [[ \"$*\" == *\"/compute/vmId?\"* ]]; then [[ -f \"$STUB/vmid\" ]] || exit 28; cat \"$STUB/vmid\"; exit 0; fi\n" +
                            "n=$(cat \"$STUB/asked\" 2>/dev/null || echo 0); n=$((n + 1)); echo \"$n\" > \"$STUB/asked\"\n" +
                            "f=\"$STUB/answer-$n\"; [[ -f \"$f\" || -f \"$f.none\" ]] || f=\"$STUB/answer\"\n" +
                            "[[ -f \"$f\" ]] || exit 28\ncat \"$f\"\n");
            Program("nginx", log + "[[ \"$1\" != -t || -z \"${NGINX_REFUSES:-}\" ]] || { echo 'nginx: [emerg] refused by the stand-in' >&2; exit 1; }\n");
            Program("systemctl", log +
                                 "if [[ \"$1\" == is-active && \"${!#}\" == nginx ]]; then exit \"${NGINX_IS_ACTIVE:-0}\"; fi\n" +
                                 "if [[ \"$*\" == \"reload nginx\" ]]; then\n" +
                                 $"  if [[ -e '{Marker}' ]]; then echo 'with the marker'; else echo 'without the marker'; fi >> \"$STUB/reloads\"\n" +
                                 "  " + rewrite("during-reload") +
                                 "  [[ -z \"${NGINX_RELOAD_FAILS:-}\" ]] || exit 1\n" +
                                 "  if [[ -n \"${NGINX_RELOAD_FAILS_ONCE:-}\" && ! -f \"$STUB/reload-failed\" ]]; then : > \"$STUB/reload-failed\"; exit 1; fi\n" +
                                 "fi\n");
            Program("sleep", log);
            Program("fail2ban-client", log);
            Program("chgrp", "exit 0\n");
            Program("chown", "exit 0\n");
            Program("flock", "exit 0\n");
            Program("timeout", "shift\nexec \"$@\"\n");
            Program("runuser", "shift 2\n[[ \"${1:-}\" != -- ]] || shift\nexec \"$@\"\n");
            Program("sudo", "echo 'stand-in: sudo is never run' >&2\nexit 99\n");
            Program("systemd-detect-virt", "if [[ -n \"${container:-}\" ]]; then echo docker; exit 0; fi\necho none\nexit 1\n");
            Program("hostname", "if [[ \"${1:-}\" == -I ]]; then echo 192.0.2.10; else echo host.example; fi\n");
            // The machines of the package have GNU date. Where this computer's has no -d, it is given the same answer.
            Program("date", "if /bin/date -d '2000-01-01T00:00:00Z' +%s >/dev/null 2>&1; then exec /bin/date \"$@\"; fi\n" +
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
            var server = At("opt/intrusion-sentinel/IntrusionSentinel.Server");
            File.WriteAllText(server, "#!/bin/bash\n[[ \"$1 $2\" != \"page list\" ]] || printf 'anna\\tadministrator\\n'\n");
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(server, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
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
            var copy = At("bin/" + name);
            File.WriteAllText(copy, text);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(copy, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            return copy;
        }

        private void Library() => File.WriteAllText(At("usr/local/lib/intrusion-sentinel/page-network.sh"),
            Moved(File.ReadAllText(RepoFile("deploy", "linux", "page-network.sh"))));

        private Run Bash(string script, string[] args)
        {
            var psi = new ProcessStartInfo("/bin/bash", [script, .. args])
                { RedirectStandardError = true, RedirectStandardOutput = true, RedirectStandardInput = true, WorkingDirectory = _dir.FullName };
            foreach (var name in psi.Environment.Keys.Where(k => k.StartsWith("DASHBOARD_", StringComparison.Ordinal)).ToList())
                psi.Environment.Remove(name);
            psi.Environment.Remove("container");
            if (Container)
            {
                psi.Environment["container"] = "docker";
                File.WriteAllText(At(".dockerenv"), "");
            }
            if (ContainerVariable) psi.Environment["container"] = "docker";
            psi.Environment.Remove("NGINX_REFUSES");
            psi.Environment.Remove("NGINX_IS_ACTIVE");
            psi.Environment.Remove("NGINX_RELOAD_FAILS");
            psi.Environment.Remove("NGINX_RELOAD_FAILS_ONCE");
            if (NginxRefuses) psi.Environment["NGINX_REFUSES"] = "1";
            var isActive = NginxStopped ? 3 : NginxIsActiveExit;
            if (isActive is { } code) psi.Environment["NGINX_IS_ACTIVE"] = code.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (NginxReloadFails) psi.Environment["NGINX_RELOAD_FAILS"] = "1";
            if (NginxReloadFailsOnce) psi.Environment["NGINX_RELOAD_FAILS_ONCE"] = "1";
            psi.Environment["STUB"] = At("stub");
            psi.Environment["PATH"] = At("bin") + ":/usr/bin:/bin";
            using var p = Process.Start(psi)!;
            p.StandardInput.Close();
            var errors = p.StandardError.ReadToEndAsync();
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return new Run(p.ExitCode, output + errors.Result, output);
        }

        public Run Page(params string[] args)
        {
            Library();
            return Bash(Command("xrc-page"), args);
        }

        public Run Check(string option)
        {
            Library();
            Command("xrc-page");
            return Bash(Command("xrc-check"), option.Length == 0 ? [] : [option]);
        }

        /// <summary>The page's part of install.sh, with no list and no port given.</summary>
        public Run Dashboard()
        {
            Library();
            var dashboard = At("dashboard.sh");
            File.WriteAllText(dashboard, Moved(File.ReadAllText(RepoFile("deploy", "linux", "dashboard.sh"))));
            var run = At("install-run.sh");
            File.WriteAllText(run,
                "set -euo pipefail\nopenssl() { return 97; }\napt_install() { return 97; }\nUSER_NAME=nobody\n" +
                $". '{At("usr/local/lib/intrusion-sentinel/page-network.sh")}'\n. '{dashboard}'\n" +
                "dashboard_accounts() { :; }\ndashboard_jail() { :; }\n" +
                "dashboard_network_check || exit $(( $? + 1 ))\n" +
                "[[ 1 -eq 1 ]] && dashboard_setup\n");
            return Bash(run, []);
        }

        /// <summary>The real text of the script the guided setup sends to read the page, against the copy of xrc-page.</summary>
        public Run SetupState()
        {
            Library();
            Command("xrc-page");
            var setup = File.ReadAllText(RepoFile("deploy", "azure", "setup.sh")).Replace("\r", "", StringComparison.Ordinal);
            const string opens = "<<'PAGE'\n";
            var start = setup.IndexOf(opens, StringComparison.Ordinal);
            var end = start < 0 ? -1 : setup.IndexOf("\nPAGE\n", start, StringComparison.Ordinal);
            Assert.True(end > start, "setup.sh writes the state script between <<'PAGE' and PAGE");
            var script = At("page-state.sh");
            File.WriteAllText(script, Moved(setup[(start + opens.Length)..(end + 1)]));
            return Bash(script, []);
        }

        /// <summary>The real lines of install.sh that check the lock and say it, against the copy of xrc-page.</summary>
        public Run InstallerLock()
        {
            Library();
            Command("xrc-page");
            return InstallerLines();
        }

        /// <summary>The same lines, against a stand-in of xrc-page: what lock verify prints and exits with, and the three
        /// words of lock state.</summary>
        public Run InstallerLock(int verifyExit, string verifySays, string state, string choice, string by)
        {
            Program("xrc-page", "printf '%s\\n' \"xrc-page $*\" >> \"$STUB/calls\"\n" +
                                $"if [[ \"$*\" == \"lock verify\" ]]; then echo '{verifySays}'; exit {verifyExit}; fi\n" +
                                $"if [[ \"$*\" == \"lock state\" ]]; then printf 'state\\t{state}\\nchoice\\t{choice}\\nby\\t{by}\\n'; exit 0; fi\n" +
                                "exit 2\n");
            return InstallerLines();
        }

        // What stands between the enabling of the unit and the end of the page's block.
        private Run InstallerLines()
        {
            var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh")).Replace("\r", "", StringComparison.Ordinal);
            var enable = install.IndexOf("systemctl enable sentinel-page-lock.service", StringComparison.Ordinal);
            var start = enable < 0 ? -1 : install.IndexOf('\n', enable) + 1;
            var end = start <= 0 ? -1 : install.IndexOf("\nfi\n", start, StringComparison.Ordinal);
            Assert.True(end > start && start > 0, "install.sh checks the lock after it enables the unit, in the block of the page");
            var script = At("install-lock.sh");
            File.WriteAllText(script, $"set -euo pipefail\nETC_DIR='{At("etc/intrusion-sentinel")}'\nHERE='{At("bin")}'\n" +
                                      Moved(install[start..(end + 1)]));
            return Bash(script, []);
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
