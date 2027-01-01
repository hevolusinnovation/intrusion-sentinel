using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Core.Tests.Remediation;
using IntrusionSentinel.Server.Alerts;
using IntrusionSentinel.Server.Cloud;
using IntrusionSentinel.Server.Perimeter;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>
/// What the tests of specification 018 share. Invented names and RFC 5737 addresses only; nothing here calls out.
/// <para>
/// The bodies in the shape of the code-hosting service's answer (<see cref="RunJson"/>, <see cref="Body"/>) use the field names of
/// <c>specs/018-release-scan/contracts/code-host-call.md</c>, which are written from memory. A PERSON MUST COMPARE THEM WITH ONE
/// REAL, ANONYMISED ANSWER BEFORE A RELEASE (research V3; task T021).
/// </para>
/// </summary>
internal static class Rs
{
    public const string Link = "https://github.com/example-org/shop-web/actions/runs/9100200300";
    public const string Target = "shop.example.com";
    public const string Exploring = "203.0.113.40";

    public static readonly DateTimeOffset RunStart = At("13:17:04");
    public static readonly DateTimeOffset RunEnd = At("13:21:40");
    public static readonly DateTimeOffset FirstRequest = At("13:17:30");
    public static readonly DateTimeOffset LastRequest = At("13:20:00");
    public static readonly DateTimeOffset Now = At("13:22:00");

    public static DateTimeOffset At(string time) => DateTimeOffset.Parse($"2027-01-01T{time}Z", CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal);

    public static readonly ReleaseScanSettings Settings = new("example-org", "shop-web", "release-scan.yml", [Target], [], []);

    public static ReleaseRun Run(long id = 9100200300, string @event = "push", string branch = "main", string status = "completed", string ended = "success",
        int attempt = 1, DateTimeOffset? started = null, DateTimeOffset? changed = null, bool sameRepository = true, bool sameWorkflow = true) =>
        new(id, @event, branch, status, ended, attempt, started ?? RunStart, changed ?? RunEnd, sameRepository, sameWorkflow);

    public static RunsAnswer Runs(params ReleaseRun[] runs) => new(runs);

    public static RunsAnswer Failed(string reason, DateTimeOffset? retryAt = null) => new([], reason, retryAt);

    public static ScanEvidence Evidence(DateTimeOffset? first = null, DateTimeOffset? last = null, long errors = 0, long slow = 0, bool usual = true,
        string[]? hosts = null, int? hostCount = null, bool hidden = false) =>
        new(first ?? FirstRequest, last ?? LastRequest, 312, errors, slow, usual, hosts ?? [Target], hostCount ?? (hosts ?? [Target]).Length, hidden);

    public static CloudSignal Signal(string rule = CloudRules.ExploringRequests, string address = Exploring, ScanEvidence? evidence = null, string severity = "Medium",
        ScanVerdict? scan = null, string? key = null, DateTimeOffset? found = null)
    {
        var e = evidence ?? Evidence();
        var details = rule == CloudRules.WafSqlInjection
            ? new Dictionary<string, string> { ["passed"] = "0", ["blocked"] = "25", ["site"] = e.Hosts.FirstOrDefault() ?? "" }
            : new Dictionary<string, string> { ["paths"] = "58", ["answered"] = "0" };
        if (e.Hidden) details["address"] = "hidden by the log";
        return new CloudSignal(rule, severity, address, e.First, e.Last, 312, details, key ?? $"{rule}|{address}")
        {
            Evidence = evidence is null ? e : evidence, Scan = scan, FoundAt = found ?? Now, SeenAt = found ?? Now,
        };
    }

    public static ScanVerdict Counting(long run = 9100200300, string branch = "main") => new("scan", "", run,
        $"https://github.com/example-org/shop-web/actions/runs/{run}", "push", branch, RunStart, RunEnd, "success", Now);

    // The body of the contract, with invented values. See the note on the class.
    public static Dictionary<string, object?> RunJson(params (string Field, object? Value)[] changes)
    {
        var run = new Dictionary<string, object?>
        {
            ["id"] = 9100200300L,
            ["event"] = "push",
            ["status"] = "completed",
            ["conclusion"] = "success",
            ["head_branch"] = "main",
            ["run_attempt"] = 1,
            ["run_started_at"] = "2027-01-01T13:17:04Z",
            ["created_at"] = "2027-01-01T13:17:02Z",
            ["updated_at"] = "2027-01-01T13:21:40Z",
            ["path"] = ".github/workflows/release-scan.yml",
            ["repository"] = new Dictionary<string, object?> { ["full_name"] = "example-org/shop-web" },
            ["head_repository"] = new Dictionary<string, object?> { ["full_name"] = "example-org/shop-web" },
        };
        foreach (var (field, value) in changes) run[field] = value;
        return run;
    }

    public static string Body(params Dictionary<string, object?>[] runs) =>
        JsonSerializer.Serialize(new Dictionary<string, object?> { ["total_count"] = runs.Length, ["workflow_runs"] = runs });

    /// <summary>A token invented here and built at run time, in the shape of one limited to chosen repositories.</summary>
    public static string Token() => "github_pat_" + new string('A', 22) + "_" + new string('b', 59); // gate:allow-secret: invented for the tests

    public static string TokenFile(string folder, string? content = null)
    {
        var path = Path.Combine(folder, "azure.scan-token");
        File.WriteAllText(path, content ?? Token() + "\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        return path;
    }

    public static AzureOptions Options(string folder, bool configured = true) => new()
    {
        WorkspaceId = "00000000-0000-0000-0000-000000000001",
        Name = "shop",
        Sources = [CloudSources.AppInsights],
        ApprovedHosts = ["model.openai.azure.com"],
        StatePath = Path.Combine(folder, "cloud-state.json"),
        ReleaseScan = configured
            ? new ReleaseScanOptions
            {
                Repository = "example-org/shop-web", Workflow = "release-scan.yml", Targets = [Target], TokenFile = Path.Combine(folder, "azure.scan-token"),
            }
            : new ReleaseScanOptions(),
    };

    public static CloudWatch Watch(AzureOptions options, ReleaseLogs logs, CapturingSender sender, TimeProvider clock, IReleaseRuns? runs,
        PerimeterOptions? perimeter = null, ILogger<CloudWatch>? log = null) =>
        new(options, logs, sender, new AlertOptions { Language = "en", Telegram = new TelegramOptions { BotToken = "1:x", ChatId = "2" } }, clock,
            log ?? NullLogger<CloudWatch>.Instance, runs, perimeter);

    public static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}

/// <summary>One place in the workspace's answers: its row of the rule's question and its row of <c>scan-evidence</c>.</summary>
internal sealed record Place(string Address)
{
    public DateTimeOffset First { get; init; } = Rs.FirstRequest;
    public DateTimeOffset Last { get; init; } = Rs.LastRequest;
    public long Errors { get; init; }
    public long Slow { get; init; }
    public double? Usual { get; init; } = 120;
    public string Hosts { get; init; } = Rs.Target;
    public bool Hidden { get; init; }
}

internal sealed class ReleaseLogs(TimeProvider clock) : ILogAnalytics
{
    public List<Place> Places { get; set; } = [new Place(Rs.Exploring)];
    public List<CloudQuery> Asked { get; } = [];

    /// <summary>What the firewall saw: requests of each place that were all blocked.</summary>
    public List<Place> Blocked { get; set; } = [];

    /// <summary>The application's rule says nothing, while <see cref="Places"/> still answers the question of the evidence.</summary>
    public bool OnlyFirewall { get; set; }

    /// <summary>The question of the evidence: <c>ok</c>, <c>throws</c>, <c>partial</c> or <c>hangs</c>.</summary>
    public string EvidenceAnswer { get; set; } = "ok";

    /// <summary>How long the question of the evidence takes, by the clock of the test.</summary>
    public TimeSpan EvidenceTakes { get; set; }

    /// <summary>The rows of the evidence's answer, when they are not those of <see cref="Places"/>.</summary>
    public List<Place>? InEvidence { get; set; }

    public async Task<CloudTable> QueryAsync(CloudQuery query, CancellationToken ct)
    {
        Asked.Add(query);
        if (query.Id == CloudQueries.ScanEvidence)
        {
            if (EvidenceAnswer == "throws") throw new LogAnalyticsException("the query API did not answer in time");
            // As the client of the query API: it ends only when it is cancelled.
            if (EvidenceAnswer == "hangs") await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            if (EvidenceTakes > TimeSpan.Zero) await Task.Delay(EvidenceTakes, clock, ct);
        }
        var answer = query.Id switch
        {
            CloudQueries.Hosts => CloudRulesTests.HostAnswer(),
            CloudQueries.Fresh => CloudRulesTests.Answer(["lastSeen"], [clock.GetUtcNow().ToString("O")]),
            CloudQueries.Waf => CloudRulesTests.Answer(
                ["ip", "site", "passed", "refused", "firstSeen", "lastSeen"],
                Blocked.Select(p => new object?[] { p.Address, p.Hosts, 0, 25, p.First.ToString("O"), p.Last.ToString("O") }).ToArray()),
            CloudQueries.Exploring when !OnlyFirewall => CloudRulesTests.Answer(
                ["place", "hidden", "refused", "paths", "answered", "functions", "firstSeen", "lastSeen", "lat", "lon", "origins"],
                Places.Select(p => new object?[] { p.Address, p.Hidden ? "true" : "false", 312, 58, 0, "", p.First.ToString("O"), p.Last.ToString("O"), null, null, "" }).ToArray()),
            CloudQueries.ScanEvidence => CloudRulesTests.Answer(
                ["place", "hidden", "suspects", "requests", "errors", "slow", "usual", "hosts", "hostCount", "firstSeen", "lastSeen"],
                (InEvidence ?? Places).Select(p => new object?[] { p.Address, p.Hidden ? "true" : "false", 312, 312, p.Errors, p.Slow, p.Usual, p.Hosts, 1, p.First.ToString("O"), p.Last.ToString("O") }).ToArray()),
            _ => CloudRulesTests.Answer(["none"]),
        };
        var table = CloudTable.Parse(answer);
        return query.Id == CloudQueries.ScanEvidence && EvidenceAnswer == "partial" ? table with { Partial = true } : table;
    }
}

/// <summary>The stand-in for the code-hosting service.</summary>
internal sealed class FakeRuns : IReleaseRuns
{
    public Func<RunsAnswer> Answer { get; set; } = () => Rs.Runs(Rs.Run());
    public List<DateTimeOffset> Calls { get; } = [];
    public bool Hangs { get; set; }

    /// <summary>How long the service takes to answer, by the clock of the test.</summary>
    public (TimeSpan For, TimeProvider By)? Takes { get; set; }

    public TaskCompletionSource Called { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task<RunsAnswer> ListAsync(DateTimeOffset createdSince, CancellationToken ct)
    {
        Calls.Add(createdSince);
        Called.TrySetResult();
        // A service that never answers, and does not even look at the cancellation: the watch's own wait must hold.
        if (Hangs) return new TaskCompletionSource<RunsAnswer>().Task;
        return Takes is { } t ? Later(t.For, t.By, ct) : Task.FromResult(Answer());
    }

    private async Task<RunsAnswer> Later(TimeSpan after, TimeProvider clock, CancellationToken ct)
    {
        await Task.Delay(after, clock, ct);
        return Answer();
    }
}

internal sealed class CapturingSender : IAlertSender
{
    public List<string> Texts { get; } = [];

    public Task<AlertSendResult> SendAsync(string text, CancellationToken ct)
    {
        Texts.Add(text);
        return Task.FromResult(new AlertSendResult(true));
    }
}

/// <summary>A clock whose timers fire only when a test moves it: no sleep, and no real five seconds.</summary>
internal sealed class TimerClock(DateTimeOffset now) : TimeProvider
{
    private readonly Lock _gate = new();
    private readonly List<Timer> _timers = [];
    private DateTimeOffset _now = now;

    public override DateTimeOffset GetUtcNow()
    {
        lock (_gate) return _now;
    }

    public override long GetTimestamp() => GetUtcNow().UtcTicks;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new Timer(this, callback, state);
        lock (_gate) _timers.Add(timer);
        timer.Change(dueTime, period);
        return timer;
    }

    public void Advance(TimeSpan by)
    {
        List<Timer> due;
        lock (_gate)
        {
            _now += by;
            due = _timers.Where(t => t.Due is { } d && d <= _now).ToList();
            foreach (var t in due) t.Due = null;
        }
        foreach (var t in due) t.Fire();
    }

    private sealed class Timer(TimerClock clock, TimerCallback callback, object? state) : ITimer
    {
        public DateTimeOffset? Due { get; set; }

        public void Fire() => callback(state);

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            Due = dueTime == Timeout.InfiniteTimeSpan ? null : clock.GetUtcNow() + dueTime;
            return true;
        }

        public void Dispose() => Due = null;

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

/// <summary>Stands in for the network under the client: records every request, and answers what the test says.</summary>
internal sealed class Transport : HttpMessageHandler
{
    public Func<HttpRequestMessage, HttpResponseMessage> Answer { get; set; } = _ => Reply(HttpStatusCode.OK, Rs.Body(Rs.RunJson()));
    public List<(HttpMethod Method, Uri Uri, Dictionary<string, string> Headers, bool HasBody)> Sent { get; } = [];

    public static HttpResponseMessage Reply(HttpStatusCode status, string body, params (string Name, string Value)[] headers)
    {
        var response = new HttpResponseMessage(status) { Content = new StringContent(body) };
        foreach (var (name, value) in headers) Assert.True(response.Headers.TryAddWithoutValidation(name, value));
        return response;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        Sent.Add((request.Method, request.RequestUri!, request.Headers.ToDictionary(h => h.Key, h => string.Join(" ", h.Value), StringComparer.OrdinalIgnoreCase),
            request.Content is not null));
        return Task.FromResult(Answer(request));
    }
}
