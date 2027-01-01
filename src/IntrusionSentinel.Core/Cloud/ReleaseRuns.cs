using System.Globalization;
using System.Text.Json;
using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>
/// The code-hosting service, as far as the Core goes: the address of the one question, the text of its answer, and the link
/// to a run (specification 018). The hosts are fixed here and no setting changes them. The answer is untrusted like a log:
/// of a run only numbers, times and words of fixed lists are kept, plus the branch's name, cleaned. Its title, who started
/// it, its commit and every address in it are not read: what is not read cannot be hostile and cannot leak. A run that
/// cannot be read whole spoils the whole answer: dropping it would let one odd run hide. Pure.
/// </summary>
public static class ReleaseRuns
{
    /// <summary>The one host outside Azure the watch calls, and only with the check on.</summary>
    public const string ApiHost = "api.github.com";

    /// <summary>The host of the link to a run, which a person opens.</summary>
    public const string PageHost = "github.com";

    /// <summary>The runs asked for in one answer. A full page is not believed complete: the right run could be behind it.</summary>
    public const int PageSize = 50;

    private const int MaxDepth = 16;
    private const string WorkflowFolder = ".github/workflows/";

    /// <summary>The runs of the configured workflow created since a time. Built only from the fixed host, the three names of
    /// the settings, each checked against its pattern and escaped, and a time the watch computed.</summary>
    public static Uri Address(ReleaseScanSettings settings, DateTimeOffset createdSince)
    {
        if (!ReleaseScan.IsOwner(settings.Owner) || !ReleaseScan.IsRepository(settings.Repository) || !ReleaseScan.IsWorkflow(settings.Workflow))
            throw new ArgumentException("a name of the release-scan settings does not fit its pattern", nameof(settings));
        var since = createdSince.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        return new Uri($"https://{ApiHost}/repos/{Uri.EscapeDataString(settings.Owner)}/{Uri.EscapeDataString(settings.Repository)}/actions/workflows/"
            + $"{Uri.EscapeDataString(settings.Workflow)}/runs?per_page={PageSize.ToString(CultureInfo.InvariantCulture)}&created={Uri.EscapeDataString(">=" + since)}");
    }

    /// <summary>The page of a run: the fixed host, the repository of the settings, the run's number in digits. No part of it
    /// comes from the service's answer.</summary>
    public static string Link(ReleaseScanSettings settings, long run) =>
        $"https://{PageHost}/{settings.Owner}/{settings.Repository}/actions/runs/{run.ToString(CultureInfo.InvariantCulture)}";

    /// <summary>Whether a text is exactly the link the toolkit builds for this run, with names that fit their patterns.</summary>
    public static bool IsLink(string? link, long? run)
    {
        const string start = $"https://{PageHost}/";
        if (link is null || run is not > 0 || !link.StartsWith(start, StringComparison.Ordinal)) return false;
        var parts = link[start.Length..].Split('/');
        return parts.Length == 5 && ReleaseScan.IsOwner(parts[0]) && ReleaseScan.IsRepository(parts[1]) && parts[2] == "actions" && parts[3] == "runs"
            && parts[4] == run.Value.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>The answer's text to runs, or <c>bad-answer</c>: never an exception, whatever the text.</summary>
    public static RunsAnswer Parse(string text, ReleaseScanSettings settings, DateTimeOffset now)
    {
        try
        {
            using var doc = JsonDocument.Parse(text ?? "", new JsonDocumentOptions { MaxDepth = MaxDepth });
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("workflow_runs", out var list) || list.ValueKind != JsonValueKind.Array)
                return Bad;
            // As many as were asked for: there may be more, and the run that counts could be among them.
            if (list.GetArrayLength() >= PageSize) return Bad;
            var runs = new List<ReleaseRun>();
            foreach (var item in list.EnumerateArray())
            {
                if (Run(item, settings, now) is not { } run) return Bad;
                runs.Add(run);
            }
            return new RunsAnswer(runs);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            return Bad;
        }
    }

    private static RunsAnswer Bad => new([], ReleaseScan.BadAnswer);

    // Every field is there and of its type, or there is no run. A run that is still going has no conclusion yet.
    private static ReleaseRun? Run(JsonElement item, ReleaseScanSettings settings, DateTimeOffset now)
    {
        if (item.ValueKind != JsonValueKind.Object) return null;
        if (!item.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.Number || !id.TryGetInt64(out var number) || number <= 0) return null;
        if (!item.TryGetProperty("run_attempt", out var tries) || tries.ValueKind != JsonValueKind.Number || !tries.TryGetInt32(out var attempt) || attempt <= 0) return null;
        if (Text(item, "event") is not { } @event || Text(item, "status") is not { } status || Text(item, "path") is not { } path) return null;
        if (!item.TryGetProperty("conclusion", out var conclusion) || conclusion.ValueKind is not (JsonValueKind.String or JsonValueKind.Null)) return null;
        if (!item.TryGetProperty("head_branch", out var branch) || branch.ValueKind is not (JsonValueKind.String or JsonValueKind.Null)) return null;
        if (Time(item, "run_started_at", now) is not { } started || Time(item, "updated_at", now) is not { } changed) return null;
        if (FullName(item, "repository") is not { } repository || FullName(item, "head_repository") is not { } head) return null;

        var kept = status switch { "in_progress" => ReleaseScan.InProgress, "completed" => ReleaseScan.Completed, _ => ReleaseScan.Waiting };
        var ended = conclusion.ValueKind == JsonValueKind.String ? ReleaseScan.Word(ReleaseScan.Conclusions, conclusion.GetString())
            : kept == ReleaseScan.Completed ? ReleaseScan.Other : "";
        // The three names are compared with the settings without case, and only "the same or not" is kept.
        var configured = $"{settings.Owner}/{settings.Repository}";
        // The branch is kept cleaned, for display. Whether cleaning changed it is kept too: it then matches no branch.
        var named = branch.ValueKind == JsonValueKind.String ? branch.GetString() ?? "" : "";
        var shown = UntrustedText.Clean(named, ReleaseScan.MaxBranch) ?? "";
        return new ReleaseRun(number, ReleaseScan.Word(ReleaseScan.KnownEvents, @event),
            shown,
            kept, ended, attempt, started, changed,
            string.Equals(repository, configured, StringComparison.OrdinalIgnoreCase) && string.Equals(head, configured, StringComparison.OrdinalIgnoreCase),
            string.Equals(path, WorkflowFolder + settings.Workflow, StringComparison.OrdinalIgnoreCase),
            string.Equals(shown, named, StringComparison.Ordinal));
    }

    private static string? Text(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string? FullName(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Object ? Text(value, "full_name") : null;

    // A time of the service, in UTC. One from the future, beyond what the two clocks may differ by, is not believed.
    private static DateTimeOffset? Time(JsonElement item, string name, DateTimeOffset now) =>
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.TryGetDateTimeOffset(out var at) && at <= now + ReleaseScan.Tolerance
            ? at.ToUniversalTime() : null;
}
