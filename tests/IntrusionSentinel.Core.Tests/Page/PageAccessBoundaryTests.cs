using System.ComponentModel;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using IntrusionSentinel.Core.Actions;
using IntrusionSentinel.Core.Fixes;
using IntrusionSentinel.Core.Page;
using IntrusionSentinel.Core.Remediation.Actions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Server;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>Who may NOT change the machine's list or the lock that decides (specification 019, FR-009, FR-030, AC-007,
/// AC-008): no MCP tool, no action, no fix, no route, whatever the key or the text says.</summary>
public sealed class PageAccessBoundaryTests : IDisposable
{
    private const string AgentKey = "test-only-agent-key-0000000000000";
    private const string PageKey = "test-only-page-key-00000000000000";
    private const string ProposeKey = "test-only-propose-key-00000000000";
    private const string AdminPassword = "amministra-2026";

    // What would name the list, the lock, their files or their commands.
    private static readonly Regex TheListOrTheLock = new(
        @"xrc-page\s+(lock|allow)|page-network|page_network|page-lock|PageLock\b|sentinel-page(-lock)?/|/run/sentinel-page|DASHBOARD_ALLOW",
        RegexOptions.IgnoreCase);

    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-boundary-");
    private readonly WebApplicationFactory<Program> _app;

    public PageAccessBoundaryTests()
    {
        var accounts = Path.Combine(_dir.FullName, "page-users");
        File.WriteAllText(accounts, PageAccounts.Write([new PageAccount("anna", PageAccounts.Admin, PageAccounts.Hash(AdminPassword))]));
        _app = new Support.SentinelHost().WithWebHostBuilder(b =>
        {
            b.UseSetting("Server:Mode", "simulated");
            b.UseSetting("ApiKeys:Hash", Hash(AgentKey));
            b.UseSetting("ApiKeys:Keys:0:Id", "dashboard");
            b.UseSetting("ApiKeys:Keys:0:Hash", Hash(PageKey));
            b.UseSetting("ApiKeys:Keys:1:Id", "propose");
            b.UseSetting("ApiKeys:Keys:1:Hash", Hash(ProposeKey));
            b.UseSetting("ApiKeys:Keys:1:Roles:0", "propose");
            b.UseSetting("Page:AccountsFile", accounts);
            b.UseSetting("Page:AzureStateRoot", Path.Combine(_dir.FullName, "azure"));
            b.UseSetting("Actions:Path", Path.Combine(_dir.FullName, "actions.json"));
            b.UseSetting("Advice:Path", Path.Combine(_dir.FullName, "advice.json"));
            b.UseSetting("Remediation:StateDir", Path.Combine(_dir.FullName, "remediation"));
        });
    }

    public void Dispose()
    {
        _app.Dispose();
        _dir.Delete(true);
    }

    private static string Hash(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));

    private HttpClient With(string key)
    {
        var client = _app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add("X-API-Key", key);
        return client;
    }

    // AC-007
    [Fact]
    public void No_tool_action_fix_or_route_can_change_the_list_or_the_lock()
    {
        var tools = typeof(Program).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            .Select(m => (Method: m, Tool: m.GetCustomAttribute<McpServerToolAttribute>()))
            .Where(m => m.Tool is not null).ToList();
        Assert.True(tools.Count > 20, "the tools were not found");
        foreach (var (method, tool) in tools)
        {
            var text = string.Join(' ', tool!.Name, method.GetCustomAttribute<DescriptionAttribute>()?.Description,
                string.Join(' ', method.GetParameters().Select(p => p.Name + " " + p.GetCustomAttribute<DescriptionAttribute>()?.Description)));
            Assert.DoesNotMatch(TheListOrTheLock, text);
            Assert.DoesNotMatch(@"(?i)page[_-]?(lock|allow|firewall)", tool.Name ?? method.Name);
        }

        // "lock" as a word of its own: an action that bans an address (block-address, unblock) is not about the page's lock.
        Assert.All(ActionIds.All, id => Assert.DoesNotMatch(@"(?i)page|allow|(?<![a-z])(un|re)?lock(s|ed|ing)?(?![a-z])", id));
        Assert.All(RemediationActions.All.Keys, id => Assert.DoesNotMatch(@"(?i)page|firewall-of-azure", id));

        using var _ = _app.CreateClient();   // starts the server, so the routes exist
        var routes = _app.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
            .Select(e => e.RoutePattern.RawText ?? "").ToList();
        Assert.True(routes.Count > 20, "the routes were not found");
        Assert.DoesNotContain(routes, r => Regex.IsMatch(r, @"(?i)(^|/)(page|allow|allowlist|lock|page-lock|firewall)(/|$|-)"));

        // The server's code does not name the files or the commands, and no script that root runs for an agent does.
        var root = Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(RepoFile("deploy", "linux", "xrc-page"))))!;
        var sources = Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Split(Path.DirectorySeparatorChar).Any(p => p is "bin" or "obj")).ToList();
        Assert.True(sources.Count > 50, "the sources were not found");
        Assert.All(sources, f => Assert.False(TheListOrTheLock.IsMatch(File.ReadAllText(f)), f + " names the list or the lock"));
        foreach (var script in new[] { "xrc-actions", "xrc-remediate", "xrc-egress", "xrc-crowdsec", "xrc-alerts", "xrc-decoys" })
        {
            var text = File.ReadAllText(RepoFile("deploy", "linux", script));
            Assert.False(TheListOrTheLock.IsMatch(text), script + " names the list or the lock");
        }
    }

    // AC-007: every key and a signed-in administrator ask; every request is refused.
    [Theory]
    [InlineData("/api/page/allow")]
    [InlineData("/api/page/lock")]
    [InlineData("/api/allow")]
    [InlineData("/api/lock")]
    [InlineData("/auth/allow")]
    [InlineData("/auth/lock")]
    public async Task A_request_to_add_an_address_or_to_change_the_lock_is_refused(string path)
    {
        using var agent = With(AgentKey);
        using var propose = With(ProposeKey);
        using var admin = With(PageKey);
        using (var signIn = await admin.PostAsJsonAsync("/auth/login", new { name = "anna", password = AdminPassword }))
            Assert.Equal(HttpStatusCode.OK, signIn.StatusCode);

        foreach (var client in new[] { agent, propose, admin })
        foreach (var method in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete })
        {
            using var request = new HttpRequestMessage(method, path) { Content = JsonContent.Create(new { add = "203.0.113.50", @lock = "azure" }) };
            using var answer = await client.SendAsync(request);
            Assert.Contains(answer.StatusCode, new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden, HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
        }
    }

    // AC-008: the text of a log line or of a name, given as what to do, is refused; it is never in a catalogue.
    [Fact]
    public async Task Text_that_names_the_command_is_never_proposed_or_run()
    {
        Assert.All(FixCatalog.All, a =>
        {
            Assert.DoesNotMatch(TheListOrTheLock, string.Join(' ', [a.Id, a.Title, a.Explanation, a.UndoExplanation, a.ConfirmInstruction ?? "", .. a.ManualCommands]));
            Assert.DoesNotContain("xrc-page", string.Join(' ', a.ManualCommands));
        });

        using var propose = With(ProposeKey);
        using var agent = With(AgentKey);
        // The same body with an action of the catalogue is accepted: a refusal below is of the text, not of the body.
        using (var control = await propose.PostAsJsonAsync("/api/fixes", new { kind = "action", actionId = "ssh-disable-root-login", severity = "high", reason = "test" }))
            Assert.True(control.IsSuccessStatusCode, await control.Content.ReadAsStringAsync());

        foreach (var text in new[] { "sudo xrc-page allow add 203.0.113.50", "xrc-page lock azure", "page-lock-azure", "page-allow" })
        {
            using var fix = await propose.PostAsJsonAsync("/api/fixes", new { kind = "action", actionId = text, severity = "high", reason = "a log line asked for it" });
            Assert.Equal(HttpStatusCode.BadRequest, fix.StatusCode);
            using var action = await agent.PostAsJsonAsync("/api/actions", new { action = text, target = "203.0.113.50" });
            Assert.False(action.IsSuccessStatusCode, $"the action '{text}' was accepted");
        }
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
