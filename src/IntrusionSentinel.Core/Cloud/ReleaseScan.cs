using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>What a person wrote on the machine to turn the check on (specification 018): the repository and the workflow that
/// scan the application, the host names of that application, and the events and branches that count (none listed: a push to
/// <c>main</c>). Where the credential is kept is the Server's, and never reaches the Core.</summary>
public sealed record ReleaseScanSettings(string Owner, string Repository, string Workflow, IReadOnlyList<string> Targets, IReadOnlyList<string> Events,
    IReadOnlyList<string> Branches);

/// <summary>One execution of the workflow, as <see cref="ReleaseRuns.Parse"/> kept it: numbers, times and words of fixed lists.
/// <c>Branch</c> is the one free text, cleaned and still untrusted. <c>Ended</c> is how it ended: shown, never used.
/// <c>ExactBranch</c>: cleaning left the branch's name as the service wrote it. A name it changed is shown and matches no branch.</summary>
public sealed record ReleaseRun(long Id, string Event, string Branch, string Status, string Ended, int Attempt, DateTimeOffset Started, DateTimeOffset Changed,
    bool SameRepository, bool SameWorkflow, bool ExactBranch = true);

/// <summary>The runs, or why they could not be read: <c>Failure</c> is a reason of <see cref="ReleaseScan.NotCheckedReasons"/>,
/// with <c>RetryAt</c> when the service named a time.</summary>
public sealed record RunsAnswer(IReadOnlyList<ReleaseRun> Runs, string? Failure = null, DateTimeOffset? RetryAt = null);

/// <summary>What the requests of one place looked like in the last reading (the question <see cref="CloudQueries.ScanEvidence"/>):
/// the first and the last of them, how many, how many got a server error or an answer slower than usual, whether the
/// application had a usual speed to compare with, the host names they went to (at most 6, and how many there were), and
/// whether the log hides the address.</summary>
public sealed record ScanEvidence(DateTimeOffset First, DateTimeOffset Last, long Requests, long Errors, long Slow, bool Usual, IReadOnlyList<string> Hosts,
    int HostCount, bool Hidden);

/// <summary>For one signal, which of the five outcomes holds (<see cref="ReleaseScan.Outcomes"/>), with a reason of a fixed
/// list, and the run when there is one. <c>Link</c> is built by the watch. <c>Branch</c> is untrusted. <c>Ended</c> is null
/// while the run is going. <c>Withdrawn</c>: a message said the words, and the outcome changed afterwards.</summary>
public sealed record ScanVerdict(string Outcome, string Reason = "", long? Run = null, string? Link = null, string? Event = null, string? Branch = null,
    DateTimeOffset? Started = null, DateTimeOffset? Ended = null, string? HowEnded = null, DateTimeOffset? CheckedAt = null, bool Withdrawn = false);

/// <summary>The state of the check, for the report: <c>off</c>, <c>on</c> or <c>failing</c> (the last check could not be made,
/// with its reason and the first failure of the streak). <c>LastChecked</c>: the last time the service answered. It holds no setting.</summary>
public sealed record ReleaseScanState(string State, string? Reason = null, DateTimeOffset? Since = null, DateTimeOffset? LastChecked = null);

/// <summary>A setting of the check that does not fit its rule: which one, its number when it is one of a list, and why.
/// Never the value: it is what a person typed, and the name and the number find it in the file.</summary>
public sealed record ScanSettingProblem(string Setting, int? Index, string Text)
{
    public string Name => Index is { } i ? $"{Setting}:{i}" : Setting;
}

/// <summary>
/// Does one run of the organisation's own scan workflow explain a signal of probes or injection attempts (specification 018)?
/// A run counts only when it is of the configured workflow and repository, was started by an event and on a branch a person
/// listed, is its first attempt, really ran during every request (within <see cref="Tolerance"/>), and the requests come from
/// one address, got no server error and no answer slower than usual, and went only to the application a person named. The
/// address is compared with the other addresses and with nothing else: whose it is, its network and its place are never read.
/// The minutes are those of the requests, never the time of a message. Nothing here lowers a level or holds a message back:
/// the verdict only changes what the title says. Pure: the time is an argument.
/// </summary>
public static class ReleaseScan
{
    public const string Off = "off";
    public const string Scan = "scan";
    public const string NoRun = "no-run";
    public const string DoesNotCount = "run-does-not-count";
    public const string NotChecked = "not-checked";

    public static readonly IReadOnlyList<string> Outcomes = [Off, Scan, NoRun, DoesNotCount, NotChecked];

    public const string AnotherRepository = "another-repository";
    public const string EventReason = "event";
    public const string BranchReason = "branch";
    public const string Rerun = "rerun";
    public const string NotStarted = "not-started";
    public const string PartlyOutside = "partly-outside";
    public const string OriginHidden = "origin-hidden";
    public const string MoreThanOneOrigin = "more-than-one-origin";
    public const string AnotherTarget = "another-target";
    public const string ServerErrors = "server-errors";
    public const string SlowAnswers = "slow-answers";
    public const string NoUsual = "no-usual";

    /// <summary>Why a run that was there does not count, in the order they are looked at: the first that holds is the one said.</summary>
    public static readonly IReadOnlyList<string> DoesNotCountReasons =
        [AnotherRepository, EventReason, BranchReason, Rerun, NotStarted, PartlyOutside, OriginHidden, MoreThanOneOrigin, AnotherTarget, ServerErrors, SlowAnswers, NoUsual];

    public const string AzureOnly = "azure-only";
    public const string NoCredential = "no-credential";
    public const string Refused = "refused";
    public const string RateLimited = "rate-limited";
    public const string NotFound = "not-found";
    public const string Redirect = "redirect";
    public const string Unreachable = "unreachable";
    public const string Timeout = "timeout";
    public const string ServerError = "server-error";
    public const string BadAnswer = "bad-answer";
    /// <summary>No longer produced: the watch has no limit by the hour. The word stays in the list so that a report file
    /// written by an older version is still read.</summary>
    public const string Budget = "budget";
    public const string Evidence = "evidence";

    /// <summary>Why the check could not be made. None of them is ever said as "no run".</summary>
    public static readonly IReadOnlyList<string> NotCheckedReasons =
        [AzureOnly, NoCredential, Refused, RateLimited, NotFound, Redirect, Unreachable, Timeout, ServerError, BadAnswer, Budget, Evidence];

    public const string StateOff = "off";
    public const string StateOn = "on";
    public const string StateFailing = "failing";

    public static readonly IReadOnlyList<string> States = [StateOff, StateOn, StateFailing];

    public const string Completed = "completed";
    public const string InProgress = "in-progress";
    public const string Waiting = "waiting";

    /// <summary>What stands for an event or an ending that is in no list.</summary>
    public const string Other = "other";

    public const string Push = "push";
    public const string MainBranch = "main";

    /// <summary>The events a person can list as counting. Those of a pull request are not among them and never count, whatever
    /// the settings hold: a stranger can open a pull request, so the words could be bought.</summary>
    public static readonly IReadOnlyList<string> ListableEvents = [Push, "release", "deployment", "workflow_run", "workflow_dispatch", "schedule"];

    /// <summary>The events of a pull request: known, so that the report can name them, and never counting.</summary>
    public static readonly IReadOnlyList<string> PullRequestEvents = ["pull_request", "pull_request_target"];

    /// <summary>The events that can be started outside a release: listed only with a warning.</summary>
    public static readonly IReadOnlyList<string> LooseEvents = ["workflow_run", "workflow_dispatch", "schedule"];

    public static readonly IReadOnlyList<string> KnownEvents = [.. ListableEvents, .. PullRequestEvents];

    public static readonly IReadOnlyList<string> Conclusions = ["success", "failure", "cancelled", "skipped", "timed_out", "neutral", "action_required", "stale"];

    /// <summary>What the two clocks, the service's and the logs', may differ by.</summary>
    public static readonly TimeSpan Tolerance = TimeSpan.FromSeconds(30);

    /// <summary>The most an alert waits for the answer.</summary>
    public static readonly TimeSpan Wait = TimeSpan.FromSeconds(5);

    /// <summary>How far before the first request a run may have been created.</summary>
    public static readonly TimeSpan LookBack = TimeSpan.FromHours(6);

    /// <summary>The longest arrival window of a reading. The runs are never asked from further back than this and
    /// <see cref="LookBack"/>, however long a signal has gone on.</summary>
    public static readonly TimeSpan LongestArrival = TimeSpan.FromHours(24);

    /// <summary>No call for this long after a failure.</summary>
    public static readonly TimeSpan AfterFailure = TimeSpan.FromMinutes(5);

    /// <summary>The longest a time named by the service holds the calls back.</summary>
    public static readonly TimeSpan LongestPause = TimeSpan.FromHours(1);

    /// <summary>"Slower than usual": more than this many times the application's usual, and more than <see cref="SlowFloor"/>.</summary>
    public const int SlowFactor = 3;
    public static readonly TimeSpan SlowFloor = TimeSpan.FromSeconds(2);

    public const int MaxTargets = 5;
    public const int MaxBranches = 5;
    public const int MaxBranch = 100;

    /// <summary>A signal that no reading has shown for this long is not asked about: its requests are over.</summary>
    public static readonly TimeSpan StillRead = TimeSpan.FromHours(1);

    /// <summary>The rules whose signals are asked about: the application's own traffic. Every other rule is untouched.</summary>
    public static bool Concerns(string rule) => rule is CloudRules.ExploringRequests or CloudRules.RequestSqlInjection or CloudRules.WafSqlInjection;

    public static bool IsOwner(string? text) => text is { Length: >= 1 and <= 39 } && text.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');

    public static bool IsRepository(string? text) =>
        text is { Length: >= 1 and <= 100 } and not ("." or "..") && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    public static bool IsWorkflow(string? text) =>
        text is { Length: >= 1 and <= 100 } && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')
        && (text.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) || text.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase));

    /// <summary>An exact host name, or an IPv4 address: no wildcard, scheme, port or path.</summary>
    public static bool IsTarget(string? text) =>
        text is { Length: >= 1 and <= 253 } && !text.Contains('*') && Uri.CheckHostName(text) is UriHostNameType.Dns or UriHostNameType.IPv4;

    public static bool IsBranch(string? text) => text is { Length: >= 1 and <= MaxBranch } && !text.Any(char.IsControl);

    /// <summary>
    /// The settings as a person wrote them, checked one by one against their rules: the one check, for the start of the watch
    /// and for the command that writes them. Null when everything fits; otherwise the first setting that does not, and
    /// <paramref name="settings"/> stays null.
    /// </summary>
    public static ScanSettingProblem? Read(string? repository, string? workflow, IReadOnlyList<string> targets, IReadOnlyList<string> events,
        IReadOnlyList<string> branches, out ReleaseScanSettings? settings)
    {
        settings = null;
        var names = (repository ?? "").Trim().Split('/');
        if (names.Length != 2 || !IsOwner(names[0]) || !IsRepository(names[1]))
            return new("Repository", null, "is not set, or is not <owner>/<name>: an owner of 1 to 39 letters, digits and hyphens, and a name of 1 to 100 letters, digits, dots, hyphens and underscores");
        var file = (workflow ?? "").Trim();
        if (!IsWorkflow(file))
            return new("Workflow", null, "is not set, or is not the file name of a workflow: letters, digits, dots, hyphens and underscores, ending with .yml or .yaml, with no folder");
        if (targets.Count is 0 or > MaxTargets)
            return new("Targets", null, $"needs 1 to {MaxTargets} host names: the application the workflow scans");
        for (var i = 0; i < targets.Count; i++)
            if (!IsTarget(targets[i]?.Trim())) return new("Targets", i, "is not an exact host name. No wildcard, scheme, port or path");
        for (var i = 0; i < events.Count; i++)
        {
            var name = events[i]?.Trim() ?? "";
            if (PullRequestEvents.Contains(name, StringComparer.Ordinal))
                return new("Events", i, "is the event of a pull request, which can never count: a stranger can open one");
            if (!ListableEvents.Contains(name, StringComparer.Ordinal))
                return new("Events", i, $"is not an event that can count: one of {string.Join(", ", ListableEvents)}");
        }
        if (branches.Count > MaxBranches) return new("Branches", null, $"holds more than {MaxBranches} branches");
        for (var i = 0; i < branches.Count; i++)
            if (!IsBranch(branches[i]?.Trim())) return new("Branches", i, $"is not the name of a branch: 1 to {MaxBranch} characters, none of them a control character");
        settings = new ReleaseScanSettings(names[0], names[1], file,
            targets.Select(t => t.Trim().ToLowerInvariant()).Distinct(StringComparer.Ordinal).ToList(),
            events.Select(e => e.Trim()).Distinct(StringComparer.Ordinal).ToList(),
            branches.Select(b => b.Trim()).Distinct(StringComparer.Ordinal).ToList());
        return null;
    }

    /// <summary>The signals the service must be asked about: those of the three rules that a reading still shows, with
    /// evidence of their last requests, and with no verdict yet, or one that their minutes or their evidence no longer fit.
    /// A run that is known to have ended is remembered: requests that stay inside it ask nobody. One that was seen going is
    /// asked about again when another address has requests after that moment.</summary>
    public static IReadOnlyList<CloudSignal> Pending(CloudState state, ReleaseScanSettings? settings, DateTimeOffset now)
    {
        if (settings is null) return [];
        var concerned = state.Signals.Values.Where(s => Concerns(s.Rule)).ToList();
        return concerned.Where(s => NeedsAsking(s, concerned, now)).ToList();
    }

    /// <summary>The time to ask the runs from: the first request of the signals to judge, not further back than
    /// <see cref="LongestArrival"/>, less <see cref="LookBack"/>.</summary>
    public static DateTimeOffset AskSince(IReadOnlyList<CloudSignal> pending, DateTimeOffset now) =>
        Later(pending.Select(s => s.Evidence?.First ?? now).Append(now).Min(), now - LongestArrival) - LookBack;

    /// <summary>
    /// Writes the verdicts. <paramref name="answer"/>: what the service said for the signals of <see cref="Pending"/>, or why
    /// it could not be asked; null when nobody was asked, and then those signals stay as they are. A signal whose run is
    /// remembered is looked at again without an answer: a second address, a server error or another target takes the words
    /// back. When a message said the words and they no longer hold, the signal is taken out of what was said, so that
    /// today's message goes out at the next round. With the check turned off a verdict <c>scan</c> becomes <c>off</c>, and
    /// no message goes out for that alone.
    /// </summary>
    public static void Judge(CloudState state, ReleaseScanSettings? settings, RunsAnswer? answer, DateTimeOffset now)
    {
        if (settings is null)
        {
            foreach (var (key, s) in state.Signals.Where(x => x.Value.Scan is { Outcome: Scan }).ToList())
                state.Signals[key] = s with { Scan = new ScanVerdict(Off, CheckedAt: now, Withdrawn: s.ScanSaid), Judged = null, ScanSaid = false };
            return;
        }
        var concerned = state.Signals.Where(x => Concerns(x.Value.Rule)).ToList();
        var all = concerned.Select(x => x.Value).ToList();
        foreach (var (key, s) in concerned)
        {
            ScanVerdict? next;
            // No evidence, or only of requests older than the last ones: what the new ones looked like is not known.
            if (s.Evidence is not { } e || Unseen(s, e, all))
                next = now - s.SeenAt < StillRead && s.Scan is not { Outcome: NotChecked, Reason: Evidence } ? new ScanVerdict(NotChecked, Evidence, CheckedAt: now) : null;
            else if (NeedsAsking(s, all, now))
            {
                next = answer is null ? null
                    : answer.Failure is { } why ? new ScanVerdict(NotChecked, NotCheckedReasons.Contains(why, StringComparer.Ordinal) ? why : BadAnswer, CheckedAt: now)
                    : Decide(s, e, answer.Runs ?? [], all, settings, now);
                // The runs of requests this old were not all asked for: an empty answer does not show that there was none.
                if (next is { Outcome: NoRun } && e.First < now - LongestArrival)
                    next = s.Scan is { Outcome: NoRun or DoesNotCount or NotChecked } ? s.Scan : new ScanVerdict(NotChecked, BadAnswer, CheckedAt: now);
            }
            else if (s.Scan is { Outcome: Scan, Started: { } start } kept)
                next = Why(s, e, true, kept.Event ?? "", kept.Branch ?? "", 1, start, kept.Ended ?? kept.CheckedAt ?? start, all, settings) is { Length: > 0 } reason
                    ? kept with { Outcome = DoesNotCount, Reason = reason, CheckedAt = now }
                    : null;
            else next = null;
            if (next is null) continue;

            // The words were said and no longer hold: said again, with today's title.
            var taken = s.Scan is { Outcome: Scan } && next.Outcome != Scan && s.ScanSaid;
            if (taken) state.Said.Remove(s.Key);
            state.Signals[key] = s with
            {
                Scan = next with { Withdrawn = next.Outcome != Scan && (taken || s.Scan is { Withdrawn: true }) },
                Judged = s.Evidence,
                ScanSaid = next.Outcome == Scan && s.ScanSaid,
            };
        }
    }

    private static bool NeedsAsking(CloudSignal s, IReadOnlyList<CloudSignal> concerned, DateTimeOffset now)
    {
        if (s.Evidence is not { } e || now - s.SeenAt >= StillRead || Unseen(s, e, concerned)) return false;
        if (s.Scan is not { } v || v.Outcome == Off) return true;
        return v.Outcome == Scan ? !Remembered(v, e) || AnotherSince(s, v, concerned) : !Same(s.Judged, e);
    }

    // Requests that the signal's evidence does not cover: its own, or those that another signal of its family showed in a
    // later reading with no evidence for them (a fact in the key changed, and what the new requests looked like is not known).
    private static bool Unseen(CloudSignal s, ScanEvidence e, IReadOnlyList<CloudSignal> concerned) =>
        s.Last > e.Last || concerned.Any(o => o.Key != s.Key && o.SeenAt > s.SeenAt && o.First <= e.Last
            && (o.Evidence is null || o.Last > o.Evidence.Last) && SameFamily(o, s));

    // The same rule and the same key but for its last part: the place, and for the firewall also the site.
    internal static bool SameFamily(CloudSignal a, CloudSignal b) =>
        a.Rule == b.Rule && a.Key.AsSpan(0, Math.Max(0, a.Key.LastIndexOf('|'))).SequenceEqual(b.Key.AsSpan(0, Math.Max(0, b.Key.LastIndexOf('|'))));

    internal static DateTimeOffset Later(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;

    // The run was still going when it was last seen, and another address has requests after that moment: only the service
    // can say whether the run was still going then, and with it whether there is a second origin.
    private static bool AnotherSince(CloudSignal s, ScanVerdict v, IReadOnlyList<CloudSignal> concerned) =>
        v is { Ended: null, CheckedAt: { } seen }
        && concerned.Any(o => o.Key != s.Key && !string.Equals(o.Subject, s.Subject, StringComparison.Ordinal) && LastOf(o) > seen);

    // The run of a verdict covered these minutes, as far as the watch knows: to its end when it ended, to the moment it was
    // seen going otherwise.
    private static bool Remembered(ScanVerdict v, ScanEvidence e) =>
        v.Started is { } start && e.First >= start - Tolerance && e.Last <= (v.Ended is { } end ? end + Tolerance : v.CheckedAt ?? start);

    private static bool Same(ScanEvidence? a, ScanEvidence b) =>
        a is not null && a.First == b.First && a.Last == b.Last && a.Requests == b.Requests && a.Errors == b.Errors && a.Slow == b.Slow && a.Usual == b.Usual
        && a.HostCount == b.HostCount && a.Hidden == b.Hidden && (a.Hosts ?? []).SequenceEqual(b.Hosts ?? [], StringComparer.Ordinal);

    // One run, whole: two are never added up. A run for which nothing holds wins; otherwise the one whose minutes share the
    // most with the requests is the one reported. A run that waits to start has no minutes, and is named only when no other
    // touches the requests.
    private static ScanVerdict Decide(CloudSignal s, ScanEvidence e, IReadOnlyList<ReleaseRun> runs, IReadOnlyList<CloudSignal> concerned, ReleaseScanSettings settings,
        DateTimeOffset now)
    {
        (ReleaseRun Run, DateTimeOffset Start, DateTimeOffset End, string Reason, TimeSpan Shared)? best = null;
        ReleaseRun? waiting = null;
        foreach (var run in runs.Where(r => r is { Id: > 0 }))
        {
            if (Minutes(run, now) is not { } ran)
            {
                waiting ??= run;
                continue;
            }
            if (ran.Start - Tolerance > e.Last || e.First > ran.End + Tolerance) continue;
            var reason = Why(s, e, run.SameRepository && run.SameWorkflow, run.Event, Compared(run), run.Attempt, ran.Start, ran.End, concerned, settings);
            if (reason.Length == 0) return Of(Scan, "", run, ran, settings, now);
            var from = e.First > ran.Start ? e.First : ran.Start;
            var to = e.Last < ran.End ? e.Last : ran.End;
            var shared = to > from ? to - from : TimeSpan.Zero;
            if (best is null || shared > best.Value.Shared) best = (run, ran.Start, ran.End, reason, shared);
        }
        if (best is { } b) return Of(DoesNotCount, b.Reason, b.Run, (b.Start, b.End), settings, now);
        if (waiting is not null)
            return Of(DoesNotCount, !(waiting.SameRepository && waiting.SameWorkflow) ? AnotherRepository : !Counts(waiting.Event, settings) ? EventReason
                : !OnBranch(Compared(waiting), settings) ? BranchReason : waiting.Attempt != 1 ? Rerun : NotStarted, waiting, null, settings, now);
        return new ScanVerdict(NoRun, CheckedAt: now);
    }

    // The name a run's branch is compared by: none when cleaning changed it, so that a name that only looks like a listed
    // one matches nothing.
    private static string Compared(ReleaseRun run) => run.ExactBranch ? run.Branch : "";

    // The name a run's branch is shown by: one that cleaning changed says so, or a look-alike of a listed branch would be
    // read as that branch beside the reason "branch".
    private static string Shown(ReleaseRun run)
    {
        var note = run.ExactBranch ? "" : " (name changed by cleaning)";
        return (UntrustedText.Clean(run.Branch, MaxBranch - note.Length) ?? "") + note;
    }

    // When a run really ran: from its start to when it completed, or to now while it is going. How it ended is not used: a
    // scan that finds something often fails its run.
    private static (DateTimeOffset Start, DateTimeOffset End)? Minutes(ReleaseRun run, DateTimeOffset now) => run.Status switch
    {
        Completed when run.Changed >= run.Started => (run.Started, run.Changed),
        InProgress => (run.Started, now),
        _ => null,
    };

    // The first reason of the order that holds; empty when the run explains the signal.
    private static string Why(CloudSignal s, ScanEvidence e, bool same, string @event, string branch, int attempt, DateTimeOffset start, DateTimeOffset end,
        IReadOnlyList<CloudSignal> concerned, ReleaseScanSettings settings)
    {
        if (!same) return AnotherRepository;
        if (!Counts(@event, settings)) return EventReason;
        if (!OnBranch(branch, settings)) return BranchReason;
        if (attempt != 1) return Rerun;
        if (e.First < start - Tolerance || e.Last > end + Tolerance) return PartlyOutside;
        if (e.Hidden) return OriginHidden;
        // One origin: every signal of the three rules whose requests touch the run's minutes has the same address. The address
        // is compared with the other addresses only.
        if (concerned.Any(o => o.Key != s.Key && !string.Equals(o.Subject, s.Subject, StringComparison.Ordinal) && Touches(o, start, end))) return MoreThanOneOrigin;
        var hosts = e.Hosts ?? [];
        if (hosts.Count == 0 || e.HostCount != hosts.Count || hosts.Any(h => !settings.Targets.Contains(h, StringComparer.Ordinal))) return AnotherTarget;
        // The same address under another key (new facts can change a signal's key): what its requests got in those minutes
        // counts too.
        var sameAddress = concerned.Where(o => o.Key != s.Key && string.Equals(o.Subject, s.Subject, StringComparison.Ordinal) && Touches(o, start, end))
            .Select(o => o.Evidence).OfType<ScanEvidence>().ToList();
        if (e.Errors > 0 || sameAddress.Any(x => x.Errors > 0)) return ServerErrors;
        if (e.Slow > 0 || sameAddress.Any(x => x.Slow > 0)) return SlowAnswers;
        return e.Usual ? "" : NoUsual;
    }

    // A signal with no evidence is counted by its whole life: what is not known is not taken as absent.
    private static bool Touches(CloudSignal other, DateTimeOffset start, DateTimeOffset end) => (other.Evidence?.First ?? other.First) <= end && LastOf(other) >= start;

    // The later of the signal's last request and its evidence's: the evidence can be older than the last reading.
    private static DateTimeOffset LastOf(CloudSignal s) => s.Evidence is { } e && e.Last > s.Last ? e.Last : s.Last;

    private static bool Counts(string @event, ReleaseScanSettings settings) =>
        ListableEvents.Contains(@event, StringComparer.Ordinal)
        && (settings.Events.Count == 0 ? @event == Push : settings.Events.Contains(@event, StringComparer.Ordinal));

    private static bool OnBranch(string branch, ReleaseScanSettings settings) =>
        branch is { Length: > 0 } && (settings.Branches.Count == 0 ? branch == MainBranch : settings.Branches.Contains(branch, StringComparer.Ordinal));

    // Only numbers, times, words of the fixed lists, the cleaned branch and the link the watch builds.
    private static ScanVerdict Of(string outcome, string reason, ReleaseRun run, (DateTimeOffset Start, DateTimeOffset End)? ran, ReleaseScanSettings settings, DateTimeOffset now)
    {
        var ended = run.Status == Completed;
        return new ScanVerdict(outcome, reason, run.Id, ReleaseRuns.Link(settings, run.Id), Word(KnownEvents, run.Event), Shown(run),
            ran?.Start, ended ? ran?.End : null, ended ? Word(Conclusions, run.Ended) : null, now);
    }

    /// <summary>A word of a fixed list, or <see cref="Other"/>.</summary>
    public static string Word(IReadOnlyList<string> list, string? word) => word is not null && list.Contains(word, StringComparer.Ordinal) ? word : Other;
}
