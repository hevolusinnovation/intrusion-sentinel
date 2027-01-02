using IntrusionSentinel.Core.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>
/// The rules of the network security groups in front of the machine, for the page's port (specification 019, FR-006 and
/// FR-008). A rule is one line of nine tab-separated fields: group, priority, direction, access, protocol, sources,
/// destination ports, destinations, source ports; lists are separated by commas. No name of a rule or of a group is in it.
/// </summary>
public sealed class PageFirewallTests
{
    private const int Port = 8471;

    private static string Rule(int priority, string source, string ports = "8471", string access = "Allow",
        string direction = "Inbound", string protocol = "Tcp", int group = 1, string destinations = "*", string sourcePorts = "*") =>
        string.Join('\t', group, priority, direction, access, protocol, source, ports, destinations, sourcePorts);

    // The three rules every group of Azure has.
    private static string[] Defaults(int group = 1) =>
    [
        Rule(65000, "VirtualNetwork", "*", protocol: "*", group: group),
        Rule(65001, "AzureLoadBalancer", "*", protocol: "*", group: group),
        Rule(65500, "*", "*", access: "Deny", protocol: "*", group: group),
    ];

    private static PageFirewallReading Read(params string[] rules) => PageFirewall.Evaluate(rules, Port);
    private static PageFirewallReading One(params string[] custom) => Read([.. custom, .. Defaults()]);

    [Fact]
    public void With_no_group_in_front_the_verdict_is_none()
    {
        var reading = Read();

        Assert.Equal("none", reading.Verdict);
        Assert.Equal(0, reading.Groups);
        Assert.Equal(0, reading.Sources);
    }

    [Fact]
    public void Only_the_default_rules_close_the_port_to_the_internet_and_let_the_virtual_network_in()
    {
        var reading = One();

        Assert.Equal("closed", reading.Verdict);
        Assert.Equal(1, reading.Groups);
        Assert.Equal(0, reading.Sources);
        Assert.True(reading.Network);
        Assert.Empty(reading.Shown);
    }

    [Fact]
    public void One_rule_from_three_addresses_is_some_and_they_are_counted_and_shown()
    {
        var reading = One(Rule(100, "203.0.113.10,203.0.113.11,198.51.100.20"));

        Assert.Equal("some", reading.Verdict);
        Assert.Equal(3, reading.Sources);
        Assert.Equal(["198.51.100.20", "203.0.113.10", "203.0.113.11"], reading.Shown.Order(StringComparer.Ordinal));
        Assert.True(reading.Network);
    }

    [Theory]
    [InlineData("*")]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    // The service tag of the whole public internet: "open to everyone" (FR-007, AC-004).
    [InlineData("Internet")]
    public void A_rule_that_lets_everyone_in_is_everyone(string source) =>
        Assert.Equal("everyone", One(Rule(100, source)).Verdict);

    [Theory]
    [InlineData("198.51.0.0/15", "wide")]
    [InlineData("198.51.0.0/16", "some")]
    [InlineData("2001:db8::/31", "wide")]
    [InlineData("2001:db8::/32", "some")]
    // A service tag that is not the virtual network or the load balancer.
    [InlineData("AzureCloud", "wide")]
    [InlineData("Storage.westeurope", "wide")]
    public void A_wide_range_or_a_service_tag_is_wide(string source, string verdict) =>
        Assert.Equal(verdict, One(Rule(100, source)).Verdict);

    // What is not understood counts as wider, never as narrower.
    [Theory]
    [InlineData("office", "8471")]
    [InlineData("203.0.113.300", "8471")]
    [InlineData("203.0.113.0/40", "8471")]
    [InlineData("", "8471")]
    [InlineData("203.0.113.10", "eight")]
    public void A_rule_that_cannot_be_parsed_is_wide(string source, string ports) =>
        Assert.Equal("wide", One(Rule(100, source, ports)).Verdict);

    [Fact]
    public void A_line_that_is_not_a_rule_is_never_read_as_narrower()
    {
        var reading = Read([.. Defaults(), "1\tfirst\tInbound"]);

        Assert.Contains(reading.Verdict, new[] { "wide", "everyone" });
    }

    [Theory]
    [InlineData("443")]
    [InlineData("8470,8472")]
    [InlineData("1000-8470")]
    public void A_rule_for_another_port_does_not_open_the_page_s(string ports) =>
        Assert.Equal("closed", One(Rule(100, "*", ports)).Verdict);

    [Theory]
    [InlineData("*")]
    [InlineData("8000-9000")]
    [InlineData("443,8471")]
    [InlineData("443,8000-8500")]
    public void A_range_or_a_list_that_holds_the_page_s_port_opens_it(string ports) =>
        Assert.Equal("some", One(Rule(100, "203.0.113.10", ports)).Verdict);

    [Theory]
    [InlineData("Outbound", "Tcp", "closed")]
    [InlineData("Inbound", "Udp", "closed")]
    [InlineData("Inbound", "Icmp", "closed")]
    [InlineData("Inbound", "*", "everyone")]
    public void Only_an_inbound_rule_for_TCP_counts(string direction, string protocol, string verdict) =>
        Assert.Equal(verdict, One(Rule(100, "*", direction: direction, protocol: protocol)).Verdict);

    [Fact]
    public void The_rule_with_the_lowest_priority_number_decides()
    {
        Assert.Equal("closed", One(Rule(200, "*"), Rule(100, "*", access: "Deny")).Verdict);
        Assert.Equal("everyone", One(Rule(200, "*", access: "Deny"), Rule(100, "*")).Verdict);
        // Refusing some before letting everyone in does not make it narrower.
        Assert.Equal("everyone", One(Rule(100, "203.0.113.66", access: "Deny"), Rule(200, "*")).Verdict);
    }

    [Fact]
    public void A_rule_that_refuses_the_virtual_network_says_that_it_is_not_let_in()
    {
        var reading = One(Rule(100, "203.0.113.10"), Rule(200, "VirtualNetwork", access: "Deny"));

        Assert.Equal("some", reading.Verdict);
        Assert.False(reading.Network);
    }

    // Traffic passes the subnet's group, then the card's: the narrower verdict wins.
    [Theory]
    [InlineData("*", "203.0.113.10", "some", 1)]
    [InlineData("203.0.113.10", "*", "some", 1)]
    [InlineData("*", "198.51.0.0/15", "wide", 1)]
    [InlineData("*", "*", "everyone", 0)]
    public void Of_two_groups_the_narrower_verdict_wins(string first, string second, string verdict, int sources)
    {
        var reading = Read([Rule(100, first), .. Defaults(), Rule(100, second, group: 2), .. Defaults(2)]);

        Assert.Equal(verdict, reading.Verdict);
        Assert.Equal(2, reading.Groups);
        if (verdict == "some")
        {
            Assert.Equal(sources, reading.Sources);
            Assert.Equal(["203.0.113.10"], reading.Shown);
        }
    }

    [Fact]
    public void A_second_group_with_no_rule_for_the_port_closes_it()
    {
        var reading = Read([Rule(100, "*"), .. Defaults(), .. Defaults(2)]);

        Assert.Equal("closed", reading.Verdict);
        Assert.Equal(2, reading.Groups);
    }

    // A rule matches only when destination and source port match too: a deny limited by either refuses nobody for sure.
    // The deny of a zero prefix stands before an allow of the same, so that a deny that counted would show.
    public static TheoryData<string, string, string, string> LimitedDenies()
    {
        var data = new TheoryData<string, string, string, string>();
        foreach (var (denied, allowed) in new[] { ("*", "*"), ("Internet", "*"), ("0.0.0.0/0", "0.0.0.0/0") })
        {
            data.Add(denied, allowed, "192.0.2.10", "*");
            data.Add(denied, allowed, "192.0.2.10,192.0.2.11", "*");
            data.Add(denied, allowed, "?", "*");
            // A destination made of application security groups has no prefix at all.
            data.Add(denied, allowed, "", "*");
            data.Add(denied, allowed, "*", "80");
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(LimitedDenies))]
    public void A_deny_limited_by_destination_or_source_port_does_not_keep_anyone_out(string denied, string allowed, string destinations, string sourcePorts)
    {
        var reading = One(Rule(100, denied, access: "Deny", destinations: destinations, sourcePorts: sourcePorts), Rule(200, allowed));

        Assert.Equal("everyone", reading.Verdict);
    }

    [Fact]
    public void A_deny_limited_by_destination_in_one_of_two_groups_does_not_hide_that_both_are_open()
    {
        var reading = Read(
        [
            Rule(100, "*"), .. Defaults(),
            Rule(100, "*", access: "Deny", destinations: "192.0.2.10", group: 2), Rule(200, "*", group: 2), .. Defaults(2),
        ]);

        Assert.Equal("everyone", reading.Verdict);
        Assert.Equal(2, reading.Groups);
    }

    [Theory]
    [InlineData("*", "*")]
    [InlineData("Any", "*")]
    [InlineData("*", "0-65535")]
    [InlineData("192.0.2.10,*", "*")]
    public void A_deny_of_every_destination_and_every_source_port_still_closes(string destinations, string sourcePorts)
    {
        var reading = One(Rule(100, "*", access: "Deny", destinations: destinations, sourcePorts: sourcePorts), Rule(200, "*"));

        Assert.Equal("closed", reading.Verdict);
        Assert.False(reading.Network);
    }

    [Theory]
    [InlineData("*", "192.0.2.10", "*")]
    [InlineData("*", "*", "80")]
    [InlineData("VirtualNetwork", "192.0.2.10", "*")]
    public void A_limited_deny_leaves_the_virtual_network_let_in(string denied, string destinations, string sourcePorts)
    {
        var reading = One(Rule(100, denied, access: "Deny", destinations: destinations, sourcePorts: sourcePorts));

        Assert.True(reading.Network);
    }

    // Towards wider: what an allow says of destination and source port narrows nothing.
    [Theory]
    [InlineData("192.0.2.10", "*")]
    [InlineData("", "*")]
    [InlineData("?", "*")]
    [InlineData("*", "80")]
    public void An_allow_counts_whatever_its_destination_and_source_ports(string destinations, string sourcePorts)
    {
        var reading = One(Rule(100, "203.0.113.10", destinations: destinations, sourcePorts: sourcePorts));

        Assert.Equal("some", reading.Verdict);
        Assert.Equal(1, reading.Sources);
    }

    [Theory]
    [InlineData("1\t100\tInbound\tDeny\tTcp\t*\t8471")]
    [InlineData("1\t100\tInbound\tDeny\tTcp\t*\t8471\t*")]
    [InlineData("1\t100\tInbound\tDeny\tTcp\t*\t8471\t*\t*\tname")]
    public void A_line_of_another_number_of_fields_than_nine_is_never_read_as_narrower(string line)
    {
        var reading = Read([line, .. Defaults()]);

        Assert.Contains(reading.Verdict, new[] { "wide", "everyone" });
    }

    // L2: plan decision 6 reused for an allow. Shorter than /8 (IPv4) or /16 (IPv6) is everyone, except inside fc00::/7.
    [Theory]
    [InlineData("198.51.100.0/1", "everyone")]
    [InlineData("198.51.100.0/7", "everyone")]
    [InlineData("198.51.100.0/8", "wide")]
    [InlineData("2000::/3", "everyone")]
    [InlineData("2001:db8::/15", "everyone")]
    [InlineData("2001:db8::/16", "wide")]
    [InlineData("fc00::/7", "wide")]
    [InlineData("fd00::/8", "wide")]
    [InlineData("fc00::/6", "everyone")]
    public void A_very_wide_network_let_in_is_everyone(string source, string verdict) =>
        Assert.Equal(verdict, One(Rule(100, source)).Verdict);

    [Fact]
    public void Two_halves_of_the_internet_are_everyone() =>
        Assert.Equal("everyone", One(Rule(100, "0.0.0.0/1,198.51.100.0/1")).Verdict);

    // A deny keeps the prefix of zero only: a very wide one narrows nothing.
    [Fact]
    public void A_deny_of_a_very_wide_network_does_not_close() =>
        Assert.Equal("everyone", One(Rule(100, "198.51.100.0/1", access: "Deny"), Rule(200, "0.0.0.0/0")).Verdict);

    // L3: what makes the range wide is told first.
    [Theory]
    [InlineData("AzureCloud")]
    [InlineData("198.51.100.0/8")]
    [InlineData("2001:db8::/31")]
    public void A_tag_or_a_wide_network_is_the_first_source_shown(string wide)
    {
        var reading = One(Rule(100, "192.0.2.1,192.0.2.2," + wide));

        Assert.Equal(wide, reading.Shown[0]);
        Assert.Equal(3, reading.Shown.Count);
    }

    // L6 (specification 019): whether a rule that lets in has a source that could not be read. Read by reflection, so
    // that the project builds where the member is not there yet.
    private static bool Unread(PageFirewallReading reading)
    {
        var member = typeof(PageFirewallReading).GetProperty("Unread");
        Assert.True(member is not null, "PageFirewallReading has no member Unread");
        return Assert.IsType<bool>(member.GetValue(reading));
    }

    [Fact]
    public void An_unreadable_source_beside_an_address_is_told_and_the_address_is_still_shown()
    {
        var reading = One(Rule(100, "203.0.113.10"), Rule(110, "?"));

        Assert.True(Unread(reading));
        Assert.Equal("wide", reading.Verdict);
        Assert.Equal(["203.0.113.10"], reading.Shown);
    }

    [Fact]
    public void An_unreadable_source_in_the_same_rule_as_an_address_is_told()
    {
        var reading = One(Rule(100, "203.0.113.10,?"));

        Assert.True(Unread(reading));
        Assert.Equal(["203.0.113.10"], reading.Shown);
    }

    [Theory]
    // Every source is read.
    [InlineData("203.0.113.10", "8471", "Allow")]
    // The unreadable source is of a rule for another port.
    [InlineData("?", "80", "Allow")]
    // A refusal that is understood, and one for another port.
    [InlineData("203.0.113.10", "8471", "Deny")]
    [InlineData("?", "80", "Deny")]
    public void With_no_unreadable_source_on_the_port_nothing_unread_is_told(string source, string ports, string access) =>
        Assert.False(Unread(One(Rule(100, source, ports, access))));

    [Fact]
    public void With_no_group_in_front_nothing_unread_is_told() => Assert.False(Unread(Read()));

    // D9: any rule on the port that is not understood, whatever the field and whatever it does, is told.
    [Theory]
    [InlineData("?")]
    [InlineData("203.0.113.10,?")]
    public void A_refusal_with_a_source_that_cannot_be_read_is_told(string source)
    {
        var reading = One(Rule(90, source, access: "Deny"), Rule(100, "203.0.113.10"));

        Assert.True(Unread(reading));
        Assert.Equal("wide", reading.Verdict);
        Assert.Equal(["203.0.113.10"], reading.Shown);
    }

    // Fields of a rule as the line has them: priority, direction, access, protocol, ports.
    [Theory]
    [InlineData("100", "Inbound", "Allow", "?", "8471")]
    [InlineData("100", "Inbound", "Allow", "Tcp", "?")]
    [InlineData("?", "Inbound", "Allow", "Tcp", "8471")]
    [InlineData("100", "?", "Allow", "Tcp", "8471")]
    [InlineData("100", "Inbound", "?", "Tcp", "8471")]
    [InlineData("100", "Inbound", "Deny", "?", "8471")]
    [InlineData("100", "Inbound", "Deny", "Tcp", "?")]
    [InlineData("?", "Inbound", "Deny", "Tcp", "8471")]
    public void A_rule_with_a_field_that_cannot_be_read_is_told(string priority, string direction, string access, string protocol, string ports)
    {
        var odd = string.Join('\t', "1", priority, direction, access, protocol, "203.0.113.10", ports, "*", "*");

        var reading = One(odd, Rule(110, "203.0.113.10"));

        Assert.True(Unread(reading));
        Assert.Equal("wide", reading.Verdict);
    }

    [Theory]
    [InlineData("1\tfirst\tInbound")]
    [InlineData("3\t100\tInbound\tDeny\tTcp\t*\t8471\t*\t*")]
    public void A_line_that_cannot_be_read_is_told(string line) => Assert.True(Unread(One(line, Rule(100, "203.0.113.10"))));

    // Only a rule for an inbound TCP connection to the port counts.
    [Theory]
    [InlineData("Inbound", "?", "80")]
    [InlineData("Outbound", "Tcp", "?")]
    [InlineData("Inbound", "Udp", "?")]
    public void A_rule_that_cannot_touch_the_page_s_port_is_not_told(string direction, string protocol, string ports) =>
        Assert.False(Unread(One(Rule(90, "?", ports, direction: direction, protocol: protocol), Rule(100, "203.0.113.10"))));

    [Fact]
    public void A_rule_not_understood_in_the_group_that_does_not_decide_is_not_told()
    {
        var reading = Read([Rule(100, "203.0.113.10", protocol: "?"), .. Defaults(), Rule(100, "203.0.113.11", group: 2), .. Defaults(2)]);

        Assert.Equal("some", reading.Verdict);
        Assert.False(Unread(reading));
    }
}
