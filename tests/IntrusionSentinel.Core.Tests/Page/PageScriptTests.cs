using System.Diagnostics;
using System.Text.RegularExpressions;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Models;
using IntrusionSentinel.Core.Parsing;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>The scripts of the page's sign-in, read as text and run with stand-ins: <c>dashboard.sh</c> (the nginx site, the
/// accounts, the jail), <c>xrc-page</c>, and the lab's copy of the site.</summary>
public sealed class PageScriptTests
{
    private static readonly string DashboardPath = RepoFile("deploy", "linux", "dashboard.sh");
    private static readonly string Dashboard = File.ReadAllText(DashboardPath);
    private static readonly string XrcPagePath = RepoFile("deploy", "linux", "xrc-page");
    private static readonly string XrcPage = File.ReadAllText(XrcPagePath);
    private static readonly string LabSite = File.ReadAllText(RepoFile("lab", "server", "nginx-sites", "tunnel"));

    private static string Site(string script) =>
        script[script.IndexOf("<<SITE", StringComparison.Ordinal)..script.IndexOf("\nSITE\n", StringComparison.Ordinal)];

    // Each "location … { … }" of a site, by its header.
    private static Dictionary<string, string> Locations(string site) =>
        Regex.Matches(site, @"location ([^{]+)\{((?:[^{}]|\{[^{}]*\})*)\}").ToDictionary(m => m.Groups[1].Value.Trim(), m => m.Groups[2].Value);

    [Fact]
    public void The_site_asks_for_no_password_of_its_own_and_opens_no_route_to_anyone()
    {
        var site = Site(Dashboard);

        Assert.DoesNotContain("auth_basic", site);
        Assert.DoesNotContain("htpasswd", site);
        // Every place that passes a request to the server's data adds the page's key, which makes the server ask who it is.
        foreach (var (where, body) in Locations(site).Where(l => l.Key.Contains("api") || l.Key.StartsWith("/auth", StringComparison.Ordinal)))
        {
            Assert.True(body.Contains("include $DASHBOARD_DIR/key.conf;"), $"location {where} passes no key");
            Assert.True(body.Contains(@"proxy_set_header X-Real-IP \$remote_addr;"), $"location {where} does not say the browser's address");
        }
        Assert.Contains(@"location ~ ^/(api/|brand\$|logo\$)", site);
        Assert.DoesNotContain("/mcp", Regex.Replace(site, @"#.*", ""));
    }

    // "return" and "rewrite" run before "allow" and "deny": with one of them here, a refused address reads a bare 404 on an
    // unknown path and not the refusal. "try_files" runs after them.
    [Fact]
    public void An_unknown_path_passes_the_access_check_before_its_404()
    {
        var site = Regex.Replace(Site(Dashboard), @"(?m)#.*$", "");
        var catchAll = Locations(site)["/"];

        Assert.DoesNotMatch(@"\b(return|rewrite)\b", catchAll);
        // Nothing of its own decides who comes in, and nothing is served: the server's list stays in force.
        Assert.DoesNotMatch(@"\b(allow|deny|satisfy|proxy_pass)\b", catchAll);
        // No variable: "$uri" would serve the files of nginx's own folder to who is let in.
        Assert.Matches(@"\btry_files\s+[^;$]*[^;$\s]\s+=404\s*;", catchAll);
        // The refusal's own place is reached only from inside: asked for directly, it is a 404.
        Assert.Contains("internal;", Locations(site)["= /_sentinel_refused"]);
    }

    [Fact]
    public void Only_the_sign_in_takes_a_POST_and_what_the_page_reads_is_GET_only()
    {
        var locations = Locations(Site(Dashboard));

        Assert.Contains("limit_except GET POST { deny all; }", locations["/auth/"]);
        Assert.Contains("limit_except GET { deny all; }", locations.Single(l => l.Key.Contains("api")).Value);
    }

    [Fact]
    public void The_site_lets_in_by_the_marker_and_by_the_list_file_then_refuses_everyone_else()
    {
        // The directives of the site, one a line, without comments.
        var lines = Site(Dashboard).Split('\n').Select(l => Regex.Replace(l, "#.*", "").Trim()).ToList();

        var server = lines.IndexOf("server {");
        var cloud = lines.IndexOf("include /run/sentinel-page/cloud*.conf;");
        var list = lines.FindIndex(l => l is "include $DASHBOARD_DIR/allow.conf;" or "include /etc/nginx/sentinel-dashboard/allow.conf;");
        var deny = lines.IndexOf("deny all;");
        var location = lines.FindIndex(l => l.StartsWith("location ", StringComparison.Ordinal));
        Assert.True(server >= 0 && cloud > server && list > cloud && deny > list && location > deny,
            $"in the server block, before the locations: the marker, the list, deny all (lines {server}, {cloud}, {list}, {deny}, {location})");
        // No address is let in by the site itself, written out or put in by the script.
        Assert.DoesNotContain(lines, l => l.StartsWith("allow ", StringComparison.Ordinal) || l.Contains("$allow", StringComparison.Ordinal));
    }

    [Fact]
    public void The_upgrade_keeps_the_old_account_and_says_that_the_map_is_closed()
    {
        Assert.Contains("page_accounts adopt --htpasswd \"$DASHBOARD_DIR/htpasswd\"", Dashboard);
        Assert.Contains("grep -q 'auth_basic' \"$site\"; then DASHBOARD_CLOSED=1", Dashboard);
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
        Assert.Contains("CHANGED: the map of the monitoring page is no longer open.", install);
        Assert.Contains("is an administrator with the same password", install);
    }

    [Fact]
    public void A_password_goes_to_the_program_on_its_input_and_never_on_a_command_line()
    {
        Assert.Contains("printf '%s\\n' \"$DASHBOARD_PASSWORD\" | page_accounts \"${how[@]}\"", Dashboard);
        Assert.Contains("printf '%s\\n' \"$password\" | \"$BIN\" page \"$@\" --file \"$USERS\"", XrcPage);
        Assert.Contains("read -r -s -p", XrcPage);
        foreach (var script in new[] { Dashboard, XrcPage })
            Assert.DoesNotMatch(@"(page_accounts|\$BIN"" page)[^\n|]*\$(DASHBOARD_PASSWORD|password|one)\b", script);
    }

    [Fact]
    public void The_accounts_file_is_for_root_and_the_service_only()
    {
        Assert.Contains("chgrp \"$USER_NAME\" \"$PAGE_USERS\" && chmod 0640 \"$PAGE_USERS\"", Dashboard);
        Assert.Contains("own \"$USERS\"", XrcPage);
        Assert.Contains("own \"$ENV_FILE\"", XrcPage);
        Assert.Contains("chgrp \"$USER_NAME\" \"$1\" && chmod 0640 \"$1\"", XrcPage);
    }

    [Fact]
    public void The_entra_sign_in_is_checked_before_anything_is_written_and_undone_when_the_service_does_not_start()
    {
        var check = XrcPage.IndexOf("\"$BIN\" \"${check[@]}\"; then exit 1; fi", StringComparison.Ordinal);
        var written = XrcPage.IndexOf("echo \"Page__SignIn=entra\"", StringComparison.Ordinal);
        var undone = XrcPage.IndexOf("put back what there was", StringComparison.Ordinal);

        Assert.True(check > 0 && written > check && undone > written, "checked, then written, then put back on a failed start");
        Assert.DoesNotMatch("(?i)secret=|ClientSecret", XrcPage);
        Assert.Contains("sudo xrc-page entra off", XrcPage);
    }

    // ------------------------------------------------- the answer to an address that the list refuses (FR-023, refusal.md)

    // The body of contracts/refusal.md, whole: nginx's $remote_addr is what it puts in the two places.
    private const string RefusalText =
        "A monitoring page is on this port. This address is not let in.\n" +
        "The lock that is closed: the list kept on the machine itself.\n" +
        "The address the machine saw: $remote_addr\n" +
        "An administrator of the machine lets it in with: sudo xrc-page allow add $remote_addr\n" +
        "\n" +
        "Su questa porta c'\u00e8 una pagina di monitoraggio. Questo indirizzo non pu\u00f2 entrare.\n" +
        "La serratura chiusa: l'elenco tenuto sulla macchina stessa.\n" +
        "L'indirizzo visto dalla macchina: $remote_addr\n" +
        "Un amministratore della macchina lo fa entrare con: sudo xrc-page allow add $remote_addr";

    private const string RefusalHeader = "location = /_sentinel_refused {";

    // The site as dashboard_setup writes it: a copy of the two scripts whose folders are in a temporary one, run with
    // stand-ins. The temporary folder is taken out of its paths again, and the comments out of its lines.
    private static string WrittenSite()
    {
        var dir = Directory.CreateTempSubdirectory("xrc-page-site-");
        try
        {
            var etc = Path.Combine(dir.FullName, "etc");
            foreach (var folder in new[] { "etc/nginx/sentinel-dashboard", "etc/nginx/sites-available", "etc/nginx/sites-enabled", "etc/intrusion-sentinel", "run/lock", "var/lock", "var/lib/intrusion-sentinel" })
                Directory.CreateDirectory(Path.Combine(dir.FullName, folder));
            // The certificate and the page's key of an earlier run: nothing to generate.
            foreach (var file in new[] { "nginx/sentinel-dashboard/tls.crt", "nginx/sentinel-dashboard/key.conf", "intrusion-sentinel/dashboard.env" })
                File.WriteAllText(Path.Combine(etc, file), "");
            string Copy(string name)
            {
                var text = File.ReadAllText(RepoFile("deploy", "linux", name)).Replace("\r", "", StringComparison.Ordinal);
                // The site's include of the marker stays as written.
                text = Regex.Replace(text, "(?<!include )/(run|var/lock|var/lib)/", m => $"{dir.FullName}/{m.Groups[1].Value}/").Replace("/etc/", etc + "/");
                var copy = Path.Combine(dir.FullName, name);
                File.WriteAllText(copy, text);
                return copy;
            }
            var run = Path.Combine(dir.FullName, "run.sh");
            File.WriteAllText(run,
                "set -euo pipefail\nnginx() { :; }\nsystemctl() { :; }\nflock() { :; }\nchgrp() { :; }\n" +
                "hostname() { if [[ \"${1:-}\" == -I ]]; then echo 192.0.2.10; else echo host.example; fi; }\n" +
                "openssl() { return 97; }\napt_install() { return 97; }\nfail2ban-client() { :; }\nUSER_NAME=nobody\n" +
                $". '{Copy("page-network.sh")}'\n. '{Copy("dashboard.sh")}'\n" +
                "dashboard_accounts() { :; }\ndashboard_jail() { :; }\ndashboard_network_check\ndashboard_setup\n");
            var psi = new ProcessStartInfo("/bin/bash", [run])
                { RedirectStandardError = true, RedirectStandardOutput = true, WorkingDirectory = dir.FullName };
            foreach (var name in psi.Environment.Keys.Where(k => k.StartsWith("DASHBOARD_", StringComparison.Ordinal)).ToList())
                psi.Environment.Remove(name);
            using var p = Process.Start(psi)!;
            var errors = p.StandardError.ReadToEndAsync();
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, output + errors.Result);
            var site = File.ReadAllText(Path.Combine(etc, "nginx", "sites-available", "sentinel-dashboard")).Replace(etc + "/", "/etc/", StringComparison.Ordinal);
            return Regex.Replace(site, @"(?m)^\s*#.*$|[ \t]+#[^""'\n]*$", "");
        }
        finally
        {
            dir.Delete(true);
        }
    }

    private static bool NoBash() => OperatingSystem.IsWindows() || !File.Exists("/bin/bash");

    // The lines of a block of the site, without the empty ones.
    private static List<string> Block(string site, string header) =>
        [.. Inside(site, header).Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0)];

    // A block as it is written, from its header to the brace that closes it.
    private static string Inside(string site, string header)
    {
        var start = site.IndexOf(header, StringComparison.Ordinal);
        Assert.True(start >= 0, $"no \"{header}\" in the site:\n{site}");
        var depth = 0;
        var quoted = false;
        for (var i = start + header.Length - 1; i < site.Length; i++)
        {
            if (site[i] == '\\') { i++; continue; }
            if (site[i] == '"') quoted = !quoted;
            if (quoted) continue;
            if (site[i] == '{') depth++;
            else if (site[i] == '}' && --depth == 0)
                return site[(start + header.Length)..i];
        }
        throw new InvalidOperationException($"\"{header}\" is not closed");
    }

    // What the refusal returns outside its two "if": the directive whole, also when it is written on several lines.
    private static string ReturnedText(string site)
    {
        var body = Regex.Replace(Inside(site, RefusalHeader), @"(?m)^[ \t]*if \([^)]*\) *\{[^\n]*\}$", "");
        var returns = Regex.Matches(body, """return\s+403\s+("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*;""", RegexOptions.Singleline);
        var quoted = Assert.Single(returns).Groups[1].Value[1..^1];
        // As nginx reads a quoted string, and ${name} is the same variable as $name.
        var text = Regex.Replace(quoted, @"\\(.)", m => m.Groups[1].Value switch { "n" => "\n", "t" => "\t", "r" => "\r", var c => c }, RegexOptions.Singleline);
        return text.Replace("${remote_addr}", "$remote_addr", StringComparison.Ordinal);
    }

    [Fact]
    public void The_refusal_of_the_list_is_the_fixed_text_of_the_contract_in_both_languages()
    {
        if (NoBash()) return;

        Assert.Equal(RefusalText, ReturnedText(WrittenSite()).TrimEnd('\n'));
    }

    [Fact]
    public void The_refusal_is_a_403_of_plain_UTF_8_text_with_the_site_s_headers_and_only_from_inside()
    {
        if (NoBash()) return;
        var site = WrittenSite();
        var location = Block(site, RefusalHeader);

        // One error_page in the whole site, for every path and method, and the status stays 403 (no "=").
        Assert.Equal("error_page 403 /_sentinel_refused;", Assert.Single(site.Split('\n').Select(l => l.Trim()), l => l.StartsWith("error_page", StringComparison.Ordinal)));
        Assert.True(site.IndexOf("error_page", StringComparison.Ordinal) > site.IndexOf("server {", StringComparison.Ordinal));
        Assert.Contains("internal;", location);
        var typed = location.Contains("default_type \"text/plain; charset=utf-8\";") || location.Contains("default_type 'text/plain; charset=utf-8';")
                    || (location.Contains("default_type text/plain;") && site.Split('\n').Any(l => l.Trim() == "charset utf-8;"));
        Assert.True(typed, "not text/plain; charset=utf-8:\n" + string.Join('\n', location));
        Assert.Contains("add_header X-Content-Type-Options nosniff always;", site);
        // An add_header of its own would take the site's headers away from this answer.
        Assert.DoesNotContain(location, l => l.StartsWith("add_header", StringComparison.Ordinal) || l.StartsWith("limit_except", StringComparison.Ordinal));
    }

    [Fact]
    public void The_table_of_the_listed_addresses_is_the_machine_itself_and_listed_conf_before_the_server()
    {
        if (NoBash()) return;
        var site = WrittenSite();

        var table = Block(site, "geo $sentinel_page_listed {");

        Assert.Equal(new[] { "127.0.0.1 1;", "::1 1;", "default 0;", "include /etc/nginx/sentinel-dashboard/listed.conf;" },
            table.Order(StringComparer.Ordinal).ToArray());
        Assert.True(site.IndexOf("geo $sentinel_page_listed", StringComparison.Ordinal) < site.IndexOf("server {", StringComparison.Ordinal),
            "nginx takes a geo table only outside the server block");
    }

    [Fact]
    public void Where_the_cloud_decides_or_the_address_is_in_the_list_the_403_stays_plain()
    {
        if (NoBash()) return;
        var site = WrittenSite();
        var lines = site.Split('\n').Select(l => l.Trim()).ToList();
        var location = Block(site, RefusalHeader);

        // 0 first, then the marker, which may say 1.
        var closed = lines.IndexOf("set $sentinel_page_open 0;");
        Assert.True(closed > lines.IndexOf("server {") && closed < lines.IndexOf("include /run/sentinel-page/cloud*.conf;"),
            "set to 0 in the server block before the marker:\n" + site);
        var text = location.FindIndex(l => l.StartsWith("return 403", StringComparison.Ordinal));
        foreach (var variable in new[] { "$sentinel_page_open", "$sentinel_page_listed" })
        {
            var at = location.FindIndex(l => l == $"if ({variable}) {{ return 403 \"Forbidden\\n\"; }}");
            Assert.True(at >= 0 && at < text, $"no plain 403 for {variable} before the text:\n" + string.Join('\n', location));
        }
    }

    [Fact]
    public void The_service_s_own_403_is_not_replaced()
    {
        if (NoBash()) return;
        var site = WrittenSite();

        Assert.Contains("error_page 403 /_sentinel_refused;", site);
        // With it nginx would put this text in place of the 403 of the server behind it.
        Assert.DoesNotMatch(@"(proxy_intercept_errors|recursive_error_pages)\s+on", site);
    }

    // AC-012: nothing a request carries comes back in the answer.
    [Fact]
    public void The_refusal_repeats_nothing_of_the_request()
    {
        if (NoBash()) return;
        var site = WrittenSite();
        var location = string.Join('\n', Block(site, RefusalHeader));

        var variables = Regex.Matches(location, @"\$\{?(\w+)\}?").Select(m => m.Groups[1].Value).Distinct().Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(new[] { "remote_addr", "sentinel_page_listed", "sentinel_page_open" }, variables);
        Assert.Equal(new[] { "remote_addr" }, Regex.Matches(ReturnedText(site), @"\$\{?(\w*)\}?").Select(m => m.Groups[1].Value).Distinct().ToArray());
        // The table and the address are those of the connection, never of a forwarded header.
        Assert.Matches(@"(?m)^\s*geo \$sentinel_page_listed \{", site);
        Assert.DoesNotMatch(@"(?m)^\s*(real_ip_header|set_real_ip_from|proxy\s|ranges)", site);
    }

    // The marker, as lock verify writes it: without its second line the refusal would name a lock that does not decide.
    [Fact]
    public void The_marker_says_to_the_refusal_that_the_list_refuses_nobody()
    {
        if (NoBash()) return;
        var function = Regex.Match(XrcPage.Replace("\r", "", StringComparison.Ordinal), @"(?ms)^write_marker\(\) \{.*?^\}$");
        Assert.True(function.Success, "no write_marker in xrc-page");
        var dir = Directory.CreateTempSubdirectory("xrc-page-marker-");
        try
        {
            var marker = Path.Combine(dir.FullName, "cloud.conf");
            var run = Path.Combine(dir.FullName, "run.sh");
            File.WriteAllText(run, $"set -euo pipefail\nPAGE_RUN='{dir.FullName}'\nPAGE_MARKER='{marker}'\n{function.Value}\nwrite_marker\n");
            var psi = new ProcessStartInfo("/bin/bash", [run]) { RedirectStandardError = true };
            using var p = Process.Start(psi)!;
            var errors = p.StandardError.ReadToEnd();
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, errors);

            var directives = File.ReadAllLines(marker).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToArray();

            Assert.Equal(new[] { "allow all;", "set $sentinel_page_open 1;" }, directives);
        }
        finally
        {
            dir.Delete(true);
        }
    }

    // The jail's pattern, as fail2ban reads it: <HOST> is the address, at the start of nginx's line.
    private static Regex JailPattern()
    {
        var line = Dashboard.Split('\n').Single(l => l.StartsWith("failregex = ", StringComparison.Ordinal))["failregex = ".Length..];
        return new Regex(line.Replace("<HOST>", @"(?<host>[0-9a-fA-F:.]+)"));
    }

    [Theory]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/login HTTP/1.1" 401 34 "https://192.0.2.10:8471/" "Mozilla/5.0" """, "198.51.100.7")]
    [InlineData("""2001:db8::42 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/login HTTP/2.0" 429 70 "-" "curl/8.5.0" """, "2001:db8::42")]
    // The same sign-in, spelled so as not to be counted: another form of the address, a user name with a space in it.
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/login?x=1 HTTP/1.1" 401 34 "-" "curl/8.5.0" """, "198.51.100.7")]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/./login/ HTTP/1.1" 401 34 "-" "curl/8.5.0" """, "198.51.100.7")]
    [InlineData("""198.51.100.7 - a user 203.0.113.9 [30/Dec/2026:10:15:02 +0100] "POST /auth/login HTTP/1.1" 401 34 "-" "curl/8.5.0" """, "198.51.100.7")]
    public void A_refused_sign_in_in_nginx_s_log_counts_for_the_jail(string line, string address)
    {
        var match = JailPattern().Match(line.TrimEnd());
        Assert.True(match.Success);
        Assert.Equal(address, match.Groups["host"].Value);
    }

    [Theory]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/login HTTP/1.1" 200 46 "-" "Mozilla/5.0" """)]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "GET /api/summary HTTP/1.1" 401 34 "-" "Mozilla/5.0" """)]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "GET /?x="POST /auth/login HTTP/1.1" 401 HTTP/1.1" 200 34 "-" "Mozilla/5.0" """)]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "GET / HTTP/1.1" 200 34 "-" "203.0.113.9 - - [x] \"POST /auth/login HTTP/1.1\" 401 " """)]
    public void A_sign_in_that_worked_or_a_line_that_only_quotes_one_does_not(string line) =>
        Assert.DoesNotMatch(JailPattern(), line.TrimEnd());

    [Fact]
    public void A_ban_of_the_page_s_jail_is_a_password_attack_on_a_web_sign_in()
    {
        Assert.Equal(AttackType.WebLoginBruteForce, AttackCatalog.FromJail("sentinel-page"));
        Assert.True(Fail2banLogParser.TryParse("2026-12-30 10:16:40,120 fail2ban.actions [812]: NOTICE [sentinel-page] Ban 198.51.100.7",
            TimeZoneInfo.Utc, out var ban));
        Assert.Equal("sentinel-page", ban!.Jail);
        Assert.Equal("198.51.100.7", ban.SourceIp);
        Assert.Contains("[sentinel-page]", Dashboard);
        Assert.Contains("fail2ban-client -t", Dashboard);
    }

    [Fact]
    public void The_lab_s_copy_of_the_site_follows_the_same_rule()
    {
        var page = LabSite[LabSite.IndexOf("listen 8093;", StringComparison.Ordinal)..];

        Assert.DoesNotContain("auth_basic", page);
        Assert.DoesNotContain("htpasswd", page);
        Assert.Contains("location /auth/ {", page);
        // The tunnel's controls are another program's: asked only for an administrator of the page, and their place wins
        // over the pattern that sends /api/ to the toolkit.
        Assert.Contains("location ^~ /api/tunnel/ {\n        auth_request /_page_admin;", page);
        Assert.Contains("location = /_page_admin {\n        internal;", page);
    }

    [Fact]
    public void The_script_explains_itself_and_refuses_what_it_does_not_know()
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        // Run as an ordinary user it would call sudo: only its text is checked for the commands, and bash for its grammar.
        var psi = new ProcessStartInfo("/bin/bash", ["-n", XrcPagePath]) { RedirectStandardError = true };
        using var p = Process.Start(psi)!;
        var errors = p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, errors);

        var first = XrcPage.Split('\n');
        // The usage prints the comment at the top, from line 2 to the line before "set -euo pipefail".
        var usage = Regex.Match(XrcPage, @"usage\(\) \{ sed -n '2,(\d+)p' ""\$0""");
        Assert.True(usage.Success, "the usage prints the comment at the top");
        var last = int.Parse(usage.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        Assert.StartsWith("set -euo pipefail", first[last]);
        Assert.All(first[1..last], line => Assert.StartsWith("#", line));
        foreach (var command in new[] { "list", "add <name> --viewer", "add <name> --admin", "password <name>", "remove <name>", "entra off", "status",
                     "allow", "lock", "lock azure", "lock machine", "lock verify" })
            Assert.Contains("xrc-page " + command, string.Join('\n', first[..last]));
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
