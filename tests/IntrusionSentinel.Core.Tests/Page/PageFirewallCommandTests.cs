using IntrusionSentinel.Server.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary><c>… page firewall --rules &lt;file&gt; --port &lt;n&gt;</c> (specification 019, contracts/page-command.md, "The
/// program behind it"): it reads one file of rules and prints fixed words and numbers.</summary>
public sealed class PageFirewallCommandTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-page-firewall-");

    public void Dispose() => _dir.Delete(true);

    private string Rules(params string[] lines)
    {
        var file = Path.Combine(_dir.FullName, "rules");
        File.WriteAllText(file, string.Concat(lines.Select(l => l + "\n")));
        return file;
    }

    private static (int Exit, string[] Lines, string Error) Run(params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = PageCommand.Run(["firewall", .. args], new StringReader(""), output, error, (_, _) => Task.FromResult<string?>(null));
        return (exit, output.ToString().ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries), error.ToString());
    }

    [Fact]
    public void It_prints_the_verdict_the_numbers_and_the_sources_and_changes_nothing()
    {
        var file = Rules("1\t100\tInbound\tAllow\tTcp\t203.0.113.10,198.51.100.0/24\t8471\t*\t*", "1\t65500\tInbound\tDeny\t*\t*\t*\t*\t*");
        var before = File.ReadAllBytes(file);

        var (exit, lines, error) = Run("--rules", file, "--port", "8471");

        Assert.True(exit == 0, error);
        Assert.Equal(["verdict\tsome", "groups\t1", "sources\t2", "network\tno"], lines[..4]);
        Assert.Equal(["more\tno", "unread\tno"], lines[4..6]);
        Assert.Equal(["source\t198.51.100.0/24", "source\t203.0.113.10"], lines[6..].Order(StringComparer.Ordinal));
        Assert.Equal(before, File.ReadAllBytes(file));
        Assert.Single(Directory.GetFiles(_dir.FullName));
    }

    [Fact]
    public void At_most_twenty_sources_are_printed_and_all_are_counted()
    {
        var sources = string.Join(',', Enumerable.Range(1, 30).Select(i => "203.0.113." + i));

        var (exit, lines, error) = Run("--rules", Rules($"1\t100\tInbound\tAllow\tTcp\t{sources}\t8471\t*\t*"), "--port", "8471");

        Assert.True(exit == 0, error);
        Assert.Contains("sources\t30", lines);
        Assert.Equal(20, lines.Count(l => l.StartsWith("source\t", StringComparison.Ordinal)));
        Assert.Contains("more\tyes", lines);
    }

    // L3: twenty sources and no more: nothing is left out, and it is said so.
    [Fact]
    public void With_exactly_twenty_sources_nothing_more_is_said_to_be_there()
    {
        var sources = string.Join(',', Enumerable.Range(1, 20).Select(i => "203.0.113." + i));

        var (exit, lines, error) = Run("--rules", Rules($"1\t100\tInbound\tAllow\tTcp\t{sources}\t8471\t*\t*"), "--port", "8471");

        Assert.True(exit == 0, error);
        Assert.Contains("more\tno", lines);
        Assert.Equal(20, lines.Count(l => l.StartsWith("source\t", StringComparison.Ordinal)));
    }

    // L3: the source that makes the range wide is among the twenty that are shown.
    [Theory]
    [InlineData("AzureCloud")]
    [InlineData("203.0.113.0/8")]
    [InlineData("2001:db8::/31")]
    public void A_tag_or_a_wide_network_is_printed_also_beside_twenty_addresses(string wide)
    {
        var sources = string.Join(',', Enumerable.Range(1, 20).Select(i => "198.51.100." + i).Append(wide));

        var (exit, lines, error) = Run("--rules", Rules($"1\t100\tInbound\tAllow\tTcp\t{sources}\t8471\t*\t*"), "--port", "8471");

        Assert.True(exit == 0, error);
        Assert.Contains("verdict\twide", lines);
        Assert.Contains("source\t" + wide, lines);
        Assert.Equal(20, lines.Count(l => l.StartsWith("source\t", StringComparison.Ordinal)));
        Assert.Contains("more\tyes", lines);
    }

    [Fact]
    public void A_source_that_is_not_an_address_a_network_or_a_tag_is_never_printed()
    {
        var (exit, lines, error) = Run("--rules", Rules("1\t100\tInbound\tAllow\tTcp\t$(id); rm -rf /\t8471\t*\t*"), "--port", "8471");

        Assert.True(exit == 0, error);
        Assert.Contains("verdict\twide", lines);
        Assert.All(lines, l => Assert.Matches(@"^(verdict|groups|sources|network|more|unread|source)\t[A-Za-z0-9.:/]+$", l));
    }

    // L6: one more fixed line, after "more" and before the sources, whatever the verdict.
    [Theory]
    [InlineData("none", "no", null)]
    [InlineData("closed", "no", "1\t65500\tInbound\tDeny\t*\t*\t*\t*\t*")]
    [InlineData("some", "no", "1\t100\tInbound\tAllow\tTcp\t203.0.113.10\t8471\t*\t*")]
    [InlineData("wide", "yes", "1\t100\tInbound\tAllow\tTcp\t203.0.113.10,?\t8471\t*\t*")]
    [InlineData("everyone", "no", "1\t100\tInbound\tAllow\tTcp\t*\t8471\t*\t*")]
    [InlineData("everyone", "yes", "1\t100\tInbound\tAllow\tTcp\t*,?\t8471\t*\t*")]
    // D9: a refusal, a protocol or a line that is not understood counts too.
    [InlineData("wide", "yes", "1\t90\tInbound\tDeny\tTcp\t?\t8471\t*\t*\n1\t100\tInbound\tAllow\tTcp\t203.0.113.10\t8471\t*\t*")]
    [InlineData("wide", "yes", "1\t100\tInbound\tAllow\t?\t203.0.113.10\t8471\t*\t*")]
    [InlineData("wide", "yes", "1\tfirst\tInbound\n1\t100\tInbound\tAllow\tTcp\t203.0.113.10\t8471\t*\t*")]
    public void Whether_a_rule_could_not_be_read_is_printed_after_more_and_before_the_sources(string verdict, string unread, string? rule)
    {
        var (exit, lines, error) = Run("--rules", rule is null ? Rules() : Rules(rule), "--port", "8471");

        Assert.True(exit == 0, error);
        Assert.Equal("verdict\t" + verdict, lines[0]);
        Assert.Equal(["more\tno", "unread\t" + unread], lines.Skip(4).Take(2));
        Assert.All(lines.Skip(6), l => Assert.StartsWith("source\t", l));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("65536")]
    [InlineData("https")]
    public void A_port_that_is_not_one_is_refused(string port)
    {
        var (exit, lines, _) = Run("--rules", Rules("1\t100\tInbound\tAllow\tTcp\t*\t8471\t*\t*"), "--port", port);

        Assert.NotEqual(0, exit);
        Assert.Empty(lines);
    }

    [Fact]
    public void A_file_of_rules_that_is_not_there_gives_no_verdict()
    {
        var (exit, lines, error) = Run("--rules", Path.Combine(_dir.FullName, "missing"), "--port", "8471");

        Assert.Equal(1, exit);
        Assert.Empty(lines);
        Assert.NotEqual("", error);
    }
}
