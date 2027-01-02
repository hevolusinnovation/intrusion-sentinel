using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace IntrusionSentinel.Core.Page;

/// <summary>What the network security groups in front of the machine let in on the page's port.</summary>
/// <param name="Verdict"><c>none</c> (no group), <c>closed</c>, <c>some</c>, <c>wide</c> or <c>everyone</c>.</param>
/// <param name="Groups">The groups in front: 0, 1 or 2.</param>
/// <param name="Sources">The addresses and networks let in; service tags are not counted.</param>
/// <param name="Network">Whether the machine's own virtual network is let in.</param>
/// <param name="Shown">The addresses, networks and service tags let in that pass the pattern of their kind: service tags
/// and wide networks first.</param>
/// <param name="Unread">Whether a rule on the port, in the group that decides, was not understood in any field, a
/// refusal included, or a line could not be read.</param>
public sealed record PageFirewallReading(string Verdict, int Groups, int Sources, bool Network, IReadOnlyList<string> Shown, bool Unread);

/// <summary>
/// Reads the rules of one or two network security groups for one TCP port (specification 019). One rule a line, fields
/// separated by tabs: group (1 or 2), priority, direction, access, protocol, sources, destination ports, destinations,
/// source ports; lists by commas. A rule that refuses counts only for every destination and every source port: limited by
/// either, it keeps nobody out for sure. A rule that lets in counts whatever it says of the two.
/// The lines are data. What is not understood counts as wider, never as narrower: a rule with a field that cannot be read
/// never refuses, lets in what can be read of it, and makes the verdict at least <c>wide</c>.
/// </summary>
public static partial class PageFirewall
{
    // The order is from the narrowest to the widest: they are compared.
    private enum Reach { Closed, Some, Wide, Everyone }

    private enum Kind { Any, Internet, VirtualNetwork, LoadBalancer, Tag, Address, Unknown }

    private sealed record Source(Kind Kind, string Text, bool V6 = false, int Prefix = 0);

    private sealed record Rule(int Group, int Priority, bool Allow, bool Understood, IReadOnlyList<Source> Sources);

    private sealed record Group(Reach Reach, bool Network, IReadOnlyList<string> Addresses, IReadOnlyList<string> Shown, bool Unread);

    private const int MostSources = 9999;

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9.]{0,59}\z")]
    private static partial Regex ServiceTag();

    [GeneratedRegex(@"^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\z")]
    private static partial Regex Ipv4();

    [GeneratedRegex(@"^[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,45}\z")]
    private static partial Regex Ipv6();

    public static PageFirewallReading Evaluate(IEnumerable<string> lines, int port)
    {
        var rules = new List<Rule>();
        var groups = new SortedSet<int>();
        var unreadable = false;
        foreach (var line in lines)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            var fields = line.Split('\t');
            if (fields.Length != 9 || fields[0] is not ("1" or "2"))
            {
                unreadable = true;
                continue;
            }
            var group = fields[0] == "1" ? 1 : 2;
            groups.Add(group);
            if (Read(group, fields, port) is { } rule) rules.Add(rule);
        }
        // With no group nothing refuses anyone, whatever else the lines say.
        if (groups.Count == 0) return new("none", 0, 0, false, [], unreadable);

        var read = groups.Select(g => Evaluate(rules.Where(r => r.Group == g))).ToList();
        // Traffic passes every group: the narrowest decides. Of two alike, the one that lets more in is told.
        var decides = read.OrderBy(g => g.Reach).ThenByDescending(g => g.Addresses.Count).First();
        var reach = unreadable && decides.Reach < Reach.Wide ? Reach.Wide : decides.Reach;
        var verdict = reach switch { Reach.Closed => "closed", Reach.Some => "some", Reach.Wide => "wide", _ => "everyone" };
        return new(verdict, groups.Count, Math.Min(decides.Addresses.Count, MostSources), read.All(g => g.Network), decides.Shown, unreadable || decides.Unread);
    }

    // Null for a rule that has nothing to do with an inbound TCP connection to the port.
    private static Rule? Read(int group, string[] fields, int port)
    {
        var understood = int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out var priority);

        var direction = fields[2].ToUpperInvariant();
        if (direction == "OUTBOUND") return null;
        understood &= direction == "INBOUND";

        var protocol = fields[4].ToUpperInvariant();
        if (protocol is "UDP" or "ICMP" or "ESP" or "AH") return null;
        understood &= protocol is "TCP" or "*";

        var holds = Holds(fields[6], port);
        if (holds == false) return null;
        understood &= holds == true;

        var access = fields[3].ToUpperInvariant();
        understood &= access is "ALLOW" or "DENY";

        var sources = fields[5].Split(',', StringSplitOptions.TrimEntries).Select(Parse).ToList();
        understood &= sources.All(s => s.Kind != Kind.Unknown);

        // Azure applies a rule only when the destination and the source port match too.
        if (understood && access == "DENY" && !(Every(fields[7], "*", "Any") && Every(fields[8], "*", "0-65535"))) return null;

        // A rule that is not understood is never taken as a refusal.
        return new(group, priority, access != "DENY" || !understood, understood, sources);
    }

    // Whether one of the items of the list is one of the two forms that mean all of them.
    private static bool Every(string list, string one, string other) =>
        list.Split(',', StringSplitOptions.TrimEntries).Any(i => i == one || i.Equals(other, StringComparison.OrdinalIgnoreCase));

    // Whether the destination ports hold the port; null when they cannot be read.
    private static bool? Holds(string ports, int port)
    {
        var holds = false;
        foreach (var item in ports.Split(',', StringSplitOptions.TrimEntries))
        {
            if (item == "*")
            {
                holds = true;
                continue;
            }
            var ends = item.Split('-');
            if (ends.Length > 2 || !Port(ends[0], out var from) || !Port(ends[^1], out var to) || from > to) return null;
            holds |= port >= from && port <= to;
        }
        return holds;

        static bool Port(string text, out int value) =>
            int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value <= 65535;
    }

    private static Source Parse(string text)
    {
        if (text == "*" || text.Equals("Any", StringComparison.OrdinalIgnoreCase)) return new(Kind.Any, text);
        if (text.Equals("Internet", StringComparison.OrdinalIgnoreCase)) return new(Kind.Internet, text);
        if (text.Equals("VirtualNetwork", StringComparison.OrdinalIgnoreCase)) return new(Kind.VirtualNetwork, text);
        if (text.Equals("AzureLoadBalancer", StringComparison.OrdinalIgnoreCase)) return new(Kind.LoadBalancer, text);
        if (ServiceTag().IsMatch(text)) return new(Kind.Tag, text);

        var parts = text.Split('/');
        var v6 = Ipv6().IsMatch(parts[0]);
        var isAddress = v6
            ? IPAddress.TryParse(parts[0], out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6
            : Ipv4().IsMatch(parts[0]);
        var bits = v6 ? 128 : 32;
        var prefix = bits;
        if (!isAddress || parts.Length > 2 ||
            (parts.Length == 2 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > bits)))
            return new(Kind.Unknown, text);
        return new(Kind.Address, text, v6, prefix);
    }

    // One group: the rules by priority, the first that matches a source decides for it. Simpler than Azure, always towards
    // wider: a refusal of some addresses or of a service tag before a rule that lets in narrows nothing.
    private static Group Evaluate(IEnumerable<Rule> rules)
    {
        var reach = Reach.Closed;
        var unread = false;
        bool refusedV4 = false, refusedV6 = false, refusedInternet = false;
        bool? network = null;
        var addresses = new SortedSet<string>(StringComparer.Ordinal);
        // What is shown: the service tags and wide networks apart, to be told first.
        var broad = new SortedSet<string>(StringComparer.Ordinal);
        var shown = new SortedSet<string>(StringComparer.Ordinal);

        // Of two rules with one priority (Azure has none) the one that lets in is read first.
        foreach (var rule in rules.OrderBy(r => r.Priority).ThenByDescending(r => r.Allow))
        {
            if (!rule.Understood) Widen(Reach.Wide);
            unread |= !rule.Understood;
            foreach (var source in rule.Sources)
            {
                if (!rule.Allow)
                {
                    switch (source.Kind)
                    {
                        case Kind.Any:
                            refusedV4 = refusedV6 = true;
                            network ??= false;
                            break;
                        case Kind.Internet:
                            refusedInternet = true;
                            break;
                        case Kind.VirtualNetwork:
                            network ??= false;
                            break;
                        case Kind.Address when source.Prefix == 0:
                            if (source.V6) refusedV6 = true;
                            else refusedV4 = true;
                            break;
                    }
                    continue;
                }

                var closed = refusedV4 && refusedV6;
                switch (source.Kind)
                {
                    case Kind.Any:
                        network ??= true;
                        if (!closed && !refusedInternet) Widen(Reach.Everyone);
                        break;
                    case Kind.Internet:
                        if (!closed && !refusedInternet) Widen(Reach.Everyone);
                        break;
                    case Kind.VirtualNetwork:
                        network ??= true;
                        break;
                    case Kind.Tag when !closed:
                        Widen(Reach.Wide);
                        broad.Add(source.Text);
                        break;
                    case Kind.Address when !(source.V6 ? refusedV6 : refusedV4):
                        if (source.Prefix == 0)
                        {
                            network ??= true;
                            if (!refusedInternet) Widen(Reach.Everyone);
                            break;
                        }
                        var wide = source.Prefix < (source.V6 ? 32 : 16);
                        Widen(VeryWide(source) && !refusedInternet ? Reach.Everyone : wide ? Reach.Wide : Reach.Some);
                        addresses.Add(source.Text);
                        (wide ? broad : shown).Add(source.Text);
                        break;
                }
            }
        }
        return new(reach, network ?? false, [.. addresses], [.. broad, .. shown], unread);

        void Widen(Reach to)
        {
            if (to > reach) reach = to;
        }
    }

    // A network let in that means everyone: shorter than /8 (IPv4) or /16 (IPv6), except inside fc00::/7, the IPv6 range
    // for private networks. The thresholds of what is refused as a new entry of the machine's list (plan, decision 6).
    private static bool VeryWide(Source source)
    {
        if (!source.V6) return source.Prefix < 8;
        var first = IPAddress.Parse(source.Text.Split('/')[0]).GetAddressBytes()[0];
        var privateRange = source.Prefix >= 7 && (first & 0xFE) == 0xFC;
        return source.Prefix < 16 && !privateRange;
    }
}
