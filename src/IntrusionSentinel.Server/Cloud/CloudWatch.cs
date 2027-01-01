using System.Text.Json;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Core.Perimeter;
using IntrusionSentinel.Server.Alerts;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>
/// Every <see cref="AzureOptions.Interval"/>: asks each source its questions, one after the other, keeps what the rules recognise and
/// sends what a person must know. A source that fails is marked and never stops the others. After a stop it looks back to the last good
/// reading, at most a day. It reads Azure and writes two files in its own
/// state folder: its state, and the places of the attempts for the page's map (<see cref="CloudPlaces.FileName"/>).
/// <para>
/// When a person turned the release-scan check on (specification 018), before the messages are planned it asks the
/// code-hosting service, once for all the signals that need it, whether the organisation's own scan workflow was running,
/// and waits <see cref="ReleaseScan.Wait"/> at most by its own clock, in one round, for that answer and for the evidence
/// from the application's logs together: a message is never held for longer, and never left out. With nothing configured
/// nobody is called and no question changes.
/// </para>
/// </summary>
public sealed class CloudWatch(AzureOptions options, ILogAnalytics logs, IAlertSender sender, AlertOptions alerts, TimeProvider clock, ILogger<CloudWatch> log,
    IReleaseRuns? releases = null, Perimeter.PerimeterOptions? perimeter = null) : BackgroundService
{
    /// <summary>The least arrival window: each record is read many times, so one missed round loses nothing.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(60);
    public static readonly TimeSpan MaxWindow = TimeSpan.FromHours(24);

    /// <summary>The questions that read many days, or change slowly.</summary>
    public static readonly TimeSpan SlowEvery = TimeSpan.FromMinutes(5);

    /// <summary>With less of the round's wait left than this, the code-hosting service is not asked: it would be blamed,
    /// and paused, for the time the evidence took.</summary>
    private static readonly TimeSpan LeastWait = TimeSpan.FromSeconds(1);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly Lock _gate = new();
    private readonly string _path = ResolvePath(options.StatePath);
    private readonly CloudPolicy _policy = options.Policy;
    private CloudState? _state;
    private volatile bool _sendFailing;
    private bool _saveFailing;

    // The release-scan check. What this round's reading of the application's logs said of each place, also for the firewall's
    // signals of the same round, whether it was read, whether it holds every place, whether a signal of the round was not
    // among the places of a full answer, and what is left of the round's wait: touched only by the round itself. Since when
    // the evidence cannot be read is under _gate: the report shows it.
    private IReadOnlyDictionary<string, ScanEvidence> _evidence = new Dictionary<string, ScanEvidence>(StringComparer.Ordinal);
    private bool _evidenceRead;
    private bool _evidenceComplete;
    private bool _evidenceMissed;
    private TimeSpan _wait;
    private DateTimeOffset? _evidenceFailingSince;

    // The watch's own memory of its calls, which a restart forgets: until when nobody is called after a failure, and the
    // state the report shows. All under _gate.
    private DateTimeOffset _noCallBefore;
    private string? _scanFailure;
    private DateTimeOffset? _scanFailingSince;
    private DateTimeOffset? _scanChecked;

    public CloudReport Report(int hours)
    {
        lock (_gate) return CloudReport.Build(State, options.ActiveSources, clock.GetUtcNow(), options.Limits, options.Name, alerts.Enabled && !_sendFailing, options.RulesOff, hours,
            options.Policy.KnownSqlOrigins, options.SourcesOff, ScanState());
    }

    // The Azure-only mode refuses the code-hosting service unless a person allowed that one host: turning the check on does
    // not allow the call.
    private bool ScanRefused => !OutsidePolicy.Allowed(perimeter?.AzureOnly ?? false, OutsideServices.ReleaseRuns, perimeter?.AllowReleaseScan ?? false);

    // Null: nobody turned the check on, and the report says nothing of it. Called under _gate.
    private ReleaseScanState? ScanState() =>
        _policy.ReleaseScan is null ? null
        : ScanRefused ? new ReleaseScanState(ReleaseScan.StateFailing, ReleaseScan.AzureOnly, _scanFailingSince, _scanChecked)
        // The application's logs are not read, or their last reading gave no evidence: the code host cannot make up for it.
        : _evidenceFailingSince is not null || !options.ActiveSources.Contains(CloudSources.AppInsights)
            ? new ReleaseScanState(ReleaseScan.StateFailing, ReleaseScan.Evidence, _evidenceFailingSince, _scanChecked)
        : _scanFailure is { } why ? new ReleaseScanState(ReleaseScan.StateFailing, why, _scanFailingSince, _scanChecked)
        : new ReleaseScanState(ReleaseScan.StateOn, null, null, _scanChecked);

    private CloudState State => _state ??= Load();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        log.LogInformation("Azure: reading {Sources} every {Seconds} s; alerts {Alerts}", string.Join(", ", options.ActiveSources), (int)options.Interval.TotalSeconds,
            alerts.Describe());
        if (_policy.ReleaseScan is not null)
            log.LogInformation("Azure: the release-scan check is on{Refused}", ScanRefused ? ", and the Azure-only mode refuses the code-hosting service: it is not made" : "");
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await RunOnceAsync(stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            // Never the service: a bug costs this round only.
            catch (Exception ex) { log.LogError("Azure: a round failed ({Error})", ex.GetType().Name); }
            try { await Task.Delay(options.Interval, clock, stoppingToken); }
            catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>One round. Returns how many messages left.</summary>
    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        _evidence = new Dictionary<string, ScanEvidence>(StringComparer.Ordinal);
        (_evidenceRead, _evidenceComplete, _evidenceMissed, _wait) = (false, false, false, ReleaseScan.Wait);
        foreach (var source in options.ActiveSources) await ReadAsync(source, ct);
        EvidenceWasRead();
        try
        {
            // A fault of the check costs the check only: the messages go out as always.
            try { await JudgeAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError("Azure: the release-scan check failed ({Error}); the alerts are said as always", ex.GetType().Name); }
            return await SendAsync(ct);
        }
        finally { Save(); }
    }

    // Before the messages are planned: the signals that need it get their verdict. One call a round at most, for all of them,
    // with no limit by the hour; none for ReleaseScan.AfterFailure after a failure, or until the time the service named.
    // Whatever keeps the watch from asking is "not checked", with its reason, and never "no run".
    private async Task JudgeAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        // Turned off: the words an earlier run of the watch gave are not said again.
        if (_policy.ReleaseScan is not { } settings)
        {
            lock (_gate) ReleaseScan.Judge(State, null, null, now);
            return;
        }
        RunsAnswer? answer = null;
        DateTimeOffset since;
        bool ask;
        lock (_gate)
        {
            var pending = ReleaseScan.Pending(State, settings, now);
            since = ReleaseScan.AskSince(pending, now);
            if (ScanRefused) answer = Failing(ReleaseScan.AzureOnly, now);
            else if (pending.Count == 0) { }
            else if (releases is null) answer = Failing(ReleaseScan.Unreachable, now);
            else if (now < _noCallBefore) answer = new RunsAnswer([], _scanFailure ?? ReleaseScan.Unreachable);
            // The evidence used the wait: nobody is asked in this round, and the service is not the one that failed, so no pause.
            else if (_wait < LeastWait) answer = Failing(ReleaseScan.Evidence, now);
            ask = answer is null && pending.Count > 0;
        }
        if (ask)
        {
            answer = await AskAsync(releases!, since, ct);
            now = clock.GetUtcNow();
            lock (_gate)
            {
                if (answer.Failure is { } why)
                {
                    Failing(why, now);
                    var pause = now + ReleaseScan.AfterFailure;
                    var longest = now + ReleaseScan.LongestPause;
                    _noCallBefore = answer.RetryAt is { } named && named > pause ? named < longest ? named : longest : pause;
                    log.LogWarning("Azure: the release-scan check could not be made ({Reason}); the alerts are said as always", _scanFailure);
                }
                else
                {
                    if (_scanFailure is not null) log.LogInformation("Azure: the release-scan check can be made again");
                    (_scanFailure, _scanFailingSince, _scanChecked) = (null, null, now);
                }
            }
        }
        lock (_gate) ReleaseScan.Judge(State, settings, answer, now);
    }

    // Remembers why the check is failing, since when, and gives the answer that says so. Called under _gate.
    private RunsAnswer Failing(string reason, DateTimeOffset now)
    {
        _scanFailure = ReleaseScan.Word(ReleaseScan.NotCheckedReasons, reason) is var word && word != ReleaseScan.Other ? word : ReleaseScan.BadAnswer;
        _scanFailingSince ??= now;
        return new RunsAnswer([], _scanFailure);
    }

    // The answer, or "timeout" when what is left of the round's wait is over.
    private async Task<RunsAnswer> AskAsync(IReleaseRuns runs, DateTimeOffset since, CancellationToken ct)
    {
        try
        {
            var (inTime, said) = await WithinWaitAsync(stop => runs.ListAsync(since, stop), ct);
            return !inTime ? new RunsAnswer([], ReleaseScan.Timeout) : said ?? new RunsAnswer([], ReleaseScan.BadAnswer);
        }
        // The client promises a reason and not an exception; one that breaks the promise is still only a failed check.
        catch (Exception) when (!ct.IsCancellationRequested) { return new RunsAnswer([], ReleaseScan.Unreachable); }
    }

    // The call's answer, or not in time: by the watch's own clock, also when the client never answers and does not look at
    // the cancellation. What is left of ReleaseScan.Wait is shared by the calls of one round. The timer is set before the
    // call: the wait begins before anything is sent.
    private async Task<(bool InTime, T? Said)> WithinWaitAsync<T>(Func<CancellationToken, Task<T>> ask, CancellationToken ct) where T : class
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var began = clock.GetUtcNow();
        var limit = Task.Delay(_wait, clock, stop.Token);
        try
        {
            var call = ask(stop.Token);
            var first = await Task.WhenAny(call, limit);
            ct.ThrowIfCancellationRequested();
            if (first == call) return (true, await call);
            // Left behind: whatever it ends with is looked at, so that nothing is left unobserved.
            _ = call.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            return (false, null);
        }
        finally
        {
            var left = _wait - (clock.GetUtcNow() - began);
            _wait = left > TimeSpan.Zero ? left : TimeSpan.Zero;
            await stop.CancelAsync();
        }
    }

    // The evidence for the release-scan check. It is not a rule's question: one that fails, is cut or does not answer in time
    // leaves places without evidence, which is said as "not checked", and marks nothing of the source as unreadable or
    // incomplete. An answer Azure left incomplete is not believed at all: an error could be missing from it.
    private async Task ReadEvidenceAsync(CloudQuery query, CancellationToken ct)
    {
        string? failure;
        try
        {
            var (inTime, answer) = await WithinWaitAsync(stop => logs.QueryAsync(query, stop), ct);
            failure = !inTime ? "no answer within the wait" : answer!.Partial ? "the answer is incomplete" : null;
            if (failure is null)
            {
                _evidence = CloudRules.Evidence(answer!);
                // As many rows as the question can give: a place can be missing from them.
                (_evidenceRead, _evidenceComplete) = (true, answer!.Rows.Count < CloudQueries.MaxRows);
            }
        }
        catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException) { failure = ex.Message; }
        if (failure is null) return;
        bool first;
        lock (_gate)
        {
            first = _evidenceFailingSince is null;
            _evidenceFailingSince ??= clock.GetUtcNow();
        }
        if (first) log.LogWarning("Azure: the evidence for the release-scan check cannot be read ({Error}): the check is not made", failure);
    }

    // After all the sources: an answer that was read ends the failure, unless it was full and a signal of this round was not
    // in it. Decided once the round's signals are known, so that the start of a failure that goes on is kept.
    private void EvidenceWasRead()
    {
        if (!_evidenceRead) return;
        bool first;
        lock (_gate)
        {
            first = _evidenceMissed && _evidenceFailingSince is null;
            _evidenceFailingSince = _evidenceMissed ? _evidenceFailingSince ?? clock.GetUtcNow() : null;
        }
        if (first) log.LogWarning("Azure: the evidence for the release-scan check does not hold every place: the check is not made for the others");
    }

    private async Task ReadAsync(string source, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        DateTimeOffset? last, fresh;
        bool failing;
        lock (_gate)
        {
            var s = State.Source(source);
            (last, fresh, failing) = (s.LastRead, s.FreshRead, s.FailingSince is not null);
        }
        if (source == CloudSources.SqlAudit && !failing && now - last < SlowEvery) return;

        var signals = new List<CloudSignal>();
        var (partial, cut) = (false, false);
        var scan = _policy.ReleaseScan is not null;
        var evidenceAsked = false;
        try
        {
            foreach (var query in CloudQueries.For(source, _policy, WindowMinutes(last, now), now))
            {
                // What the requests of each place looked like, for the release-scan check: the last question of the source, so
                // that its answer is never older than the signals.
                if (query.Id == CloudQueries.ScanEvidence)
                {
                    await ReadEvidenceAsync(query, ct);
                    evidenceAsked = true;
                    continue;
                }
                var table = await logs.QueryAsync(query, ct);
                // Which database servers are in their first days: remembered before this reading's logins are judged.
                if (query.Id == CloudQueries.SqlServers)
                {
                    lock (_gate) State.Remember(CloudRules.Servers(table), now);
                    continue;
                }
                partial |= table.Partial;
                cut |= table.Partial || table.Rows.Count >= CloudQueries.MaxRows;
                signals.AddRange(CloudRules.Read(query.Id, table, _policy, now));
            }
            if (scan)
            {
                signals = [.. CloudRules.WithEvidence(signals, _evidence, _evidenceComplete)];
                _evidenceMissed |= !_evidenceComplete && signals.Any(s => ReleaseScan.Concerns(s.Rule) && s.Evidence is null);
            }
            var askFresh = fresh is null || now - fresh >= SlowEvery;
            var arrived = askFresh ? (await logs.QueryAsync(CloudQueries.Freshness(source), ct)).Rows.FirstOrDefault()?.Time("lastSeen") : null;
            lock (_gate)
            {
                var s = State.Source(source);
                // Stopped for longer than the longest look back: what arrived before it is never read.
                var gap = last is { } l && now - l > MaxWindow;
                if (State.Add(signals, now) || cut || gap) s.CutAt = now;
                (s.FailingSince, s.Error) = (null, null);
                // Azure left something out: the next reading looks back over the same time.
                if (!partial) s.LastRead = now;
                if (askFresh) { s.FreshRead = now; s.LastData = arrived ?? s.LastData; }
            }
            if (failing) log.LogInformation("Azure: {Source} can be read again", source);
        }
        // Any error: one bad row must neither stop the other sources nor leave this one looking healthy.
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            var why = ex is LogAnalyticsException or CloudAnswerException ? ex.Message : $"unexpected error ({ex.GetType().Name})";
            lock (_gate)
            {
                var s = State.Source(source);
                // What was already recognised in this round is kept. LastRead stays: the next good reading looks back to it.
                if (State.Add(signals, now)) s.CutAt = now;
                // The source failed before the evidence was asked: the check has none from this reading.
                if (scan && source == CloudSources.AppInsights && !evidenceAsked) _evidenceFailingSince ??= now;
                s.FailingSince ??= now;
                s.Error = why;
            }
            if (!failing) log.LogWarning("Azure: {Source} cannot be read: {Error}", source, why);
        }
    }

    /// <summary>From the last good reading, with ten minutes to spare; a day at the first start.</summary>
    public static int WindowMinutes(DateTimeOffset? last, DateTimeOffset now)
    {
        var back = last is { } l ? now - l + TimeSpan.FromMinutes(10) : MaxWindow;
        return (int)Math.Ceiling((back < Window ? Window : back > MaxWindow ? MaxWindow : back).TotalMinutes);
    }

    private async Task<int> SendAsync(CancellationToken ct)
    {
        if (!alerts.Enabled) return 0;
        var now = clock.GetUtcNow();
        IReadOnlyList<CloudMessage> messages;
        lock (_gate) messages = CloudAlerts.Plan(State, options.ActiveSources, now, options.Limits, options.Name, alerts.Lang);
        var sent = 0;
        foreach (var m in messages)
        {
            var result = await sender.SendAsync(m.Text, ct);
            if (!result.Ok)
            {
                // Not marked as said: it is tried again at the next round.
                if (!_sendFailing) log.LogWarning("Azure: no channel took a message ({Error}); tried again", alerts.Scrub(result.Error ?? "no reason"));
                _sendFailing = true;
                break;
            }
            _sendFailing = false;
            lock (_gate) CloudAlerts.Sent(State, m, now);
            sent++;
        }
        return sent;
    }

    private CloudState Load()
    {
        try { return File.Exists(_path) ? JsonSerializer.Deserialize<CloudState>(File.ReadAllText(_path), Json) ?? new CloudState() : new CloudState(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            log.LogWarning("Azure: the state file cannot be read ({Error}): starting from nothing", ex.GetType().Name);
            return new CloudState();
        }
    }

    private void Save()
    {
        string text, places, report;
        lock (_gate)
        {
            text = JsonSerializer.Serialize(State, Json);
            places = JsonSerializer.Serialize(CloudPlaces.Build(State, options.ActiveSources, clock.GetUtcNow(), options.Limits, options.Name, options.AppRegions), Json);
            // For the machine's own server, which answers an AI agent for every watch (specification 015): this watch's whole
            // report, as its own tool gives it. No key is in it, and the reader needs none.
            report = JsonSerializer.Serialize(CloudWatches.ForFile(CloudWatches.Azure,
                CloudReport.Build(State, options.ActiveSources, clock.GetUtcNow(), options.Limits, options.Name, alerts.Enabled && !_sendFailing, options.RulesOff,
                    CloudReport.MaxHours, options.Policy.KnownSqlOrigins, options.SourcesOff, ScanState()),
                clock.GetUtcNow(), (int)options.Interval.TotalSeconds), Json);
        }
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            File.WriteAllText(_path + ".tmp", text);
            File.Move(_path + ".tmp", _path, overwrite: true);
            // For the page's map, read by the service of the page: the places of the attempts and nothing else.
            var forPage = Path.Combine(Path.GetDirectoryName(_path)!, CloudPlaces.FileName);
            File.WriteAllText(forPage + ".tmp", places);
            File.Move(forPage + ".tmp", forPage, overwrite: true);
            var forServer = Path.Combine(Path.GetDirectoryName(_path)!, CloudWatches.FileName);
            File.WriteAllText(forServer + ".tmp", report);
            File.Move(forServer + ".tmp", forServer, overwrite: true);
            _saveFailing = false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (!_saveFailing) log.LogWarning("Azure: the state cannot be saved ({Error}): a restart may repeat alerts", ex.GetType().Name);
            _saveFailing = true;
        }
    }

    private static string ResolvePath(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured)) return Path.GetFullPath(configured);
        var state = Environment.GetEnvironmentVariable("STATE_DIRECTORY");
        return Path.Combine(string.IsNullOrWhiteSpace(state) ? Path.Combine(Path.GetTempPath(), "intrusion-sentinel") : state.Split(':')[0], "cloud-state.json");
    }
}
