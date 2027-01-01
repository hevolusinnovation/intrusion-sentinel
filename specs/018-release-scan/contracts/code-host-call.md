# Contract: the call to the code-hosting service, and the question to the workspace

**Written from memory. Nobody contacted the service.** Every line marked (V…) is "to be verified by a person against
the service's documentation"; the list is in [research.md](../research.md).

## The interface in the Server

```csharp
public interface IReleaseRuns
{
    /// The runs of the configured workflow created since a time, or why they could not be read. It never throws
    /// for a fault of the service, of the credential or of the answer.
    Task<RunsAnswer> ListAsync(DateTimeOffset createdSince, CancellationToken ct);
}
```

`ReleaseRunsClient` is the only implementation. It is registered only when the check is configured.

## The request of the watch

```text
GET https://api.github.com/repos/example-org/shop-web/actions/workflows/release-scan.yml/runs?per_page=50&created=%3E%3D2027-01-01T07%3A17%3A00Z   (V1, V2)
Authorization: Bearer <the token>                                                                                                              (V8)
Accept: application/vnd.github+json                                                                                                            (V8)
X-GitHub-Api-Version: 2022-11-28                                                                                                               (V8)
User-Agent: intrusion-sentinel                                                                                                                 (V8)
```

- The address is built in Core (`ReleaseRuns.Address`) from the fixed host, the three names of the settings, each
  checked against its pattern and escaped, and a time the watch computed. Nothing from a log or from an earlier answer
  is in it.
- `createdSince` = the first request of the signals to judge, less 6 hours.
- No body. No cookie. No other header.

## The two requests of `azure scan check`

```text
GET https://api.github.com/repos/example-org/shop-web/actions/workflows/release-scan.yml/runs?per_page=1     (V1)
GET https://api.github.com/repos/example-org/shop-web                                                       (V11)
```

The second is read only for `permissions.push`, `permissions.admin`, `permissions.maintain` (V11), and the response
header `x-oauth-scopes` of either (V11). The watch never makes it.

## The client

| Rule | How |
|---|---|
| One fixed host | `ReleaseRunsHandler` refuses, before anything is sent, every request that is not `https`, on the default port, with no credentials in the address, to exactly `api.github.com`. In every mode |
| No redirect | `AllowAutoRedirect = false`. A 3xx is `redirect`, whatever host it names |
| A short time | 3 seconds to connect; 5 seconds for the whole call (`ReleaseScan.Wait`), also enforced by the watch with its own clock |
| A size limit | `MaxResponseContentBufferSize` = 2 MB (V13). A longer answer is `bad-answer`, and is not read |
| Certificates | the platform's checks, never turned off |
| The credential | read from its file at each call; sent in the one header, to the one host; never kept in a field that is logged or serialised |
| Errors | a reason of the fixed list. Never the exception's message, the address, a header or the body |
| Its own client | not the factory's, whose logging handlers write requests |

## What an answer means

| Answer | Outcome |
|---|---|
| 200 and a body that reads as below | the runs |
| 200 and anything else | `bad-answer` |
| 200 with as many runs as `per_page` | `bad-answer` (there may be more) |
| 301, 302, 303, 307, 308 | `redirect` (V9) |
| 401 | `refused` (V9) |
| 403 or 429 with `x-ratelimit-remaining: 0` or `retry-after` | `rate-limited`; no call before the time named, read as a whole number of seconds and believed only between 5 minutes and 1 hour (V9) |
| 403 otherwise | `refused` |
| 404 | `not-found` (V9) |
| 5xx | `server-error` |
| no connection, no name, a certificate that fails | `unreachable` |
| no answer in 5 seconds | `timeout` |

## The body, as the plan assumes it (V3)

```json
{
  "total_count": 1,
  "workflow_runs": [
    {
      "id": 9100200300,
      "event": "push",
      "status": "completed",
      "conclusion": "success",
      "head_branch": "main",
      "run_attempt": 1,
      "run_started_at": "2027-01-01T13:17:04Z",
      "created_at": "2027-01-01T13:17:02Z",
      "updated_at": "2027-01-01T13:21:40Z",
      "path": ".github/workflows/release-scan.yml",
      "repository": { "full_name": "example-org/shop-web" },
      "head_repository": { "full_name": "example-org/shop-web" }
    }
  ]
}
```

A real run has many more fields. They are not read: among them the title, who started it, the commit and every
address.

`ReleaseRuns.Parse(text)` in Core, pure:

- the root is an object and `workflow_runs` an array; depth at most 16;
- for each run, every field above is there and of its type, or the whole answer is `bad-answer`;
- `id` and `run_attempt` are positive whole numbers; the times parse as UTC and are not more than 30 seconds after now;
- `event`, `status`, `conclusion` are looked up in fixed lists; an unknown one becomes `other` (`waiting` for a status);
- `head_branch` may be null; otherwise it is cleaned and cut to 100 characters;
- the three names are compared with the settings without case (V12), and only "the same or not" is kept.

## What the plan assumes about time (V4, V5, V6)

- A run has no end time of its own. For a `completed` run, `updated_at` is the end.
- `run_started_at` is the start.
- A run that is run again keeps `id` and `event`; `run_attempt` becomes 2 or more; its times become the new attempt's.

## The question to the workspace: `scan-evidence`

Asked with the questions of `app-insights`, only when the check is configured. As every question of `CloudQueries`:
rows chosen by `ingestion_time()`, no value from a log in the text, no column called `first` or `last`.

```kusto
let usual = toscalar(AppRequests
    | where TimeGenerated between (ago(25h) .. ago(1h))
    | summarize percentile(DurationMs, 95));
AppRequests
| where ingestion_time() > ago({window}m)
| extend raw = tostring(Url)
| extend decoded = url_decode(raw)
| extend address = replace_regex(replace_string(tolower(iff(isempty(decoded), raw, decoded)), "+", " "), @"{SqlComment}", " ")
| extend suspect = ResultCode in ("401", "403") or isnotempty(extract(@"{InjectionForms}", 1, address))
| extend host = tolower(tostring(parse_url(raw).Host))
{Place}
| summarize suspects = sumif(ItemCount, suspect), requests = sum(ItemCount), errors = sumif(ItemCount, ResultCode startswith "5"),
    slow = sumif(ItemCount, DurationMs > usual * 3 and DurationMs > 2000), hosts = strcat_array(make_set(host, 6), ", "),
    hostCount = dcount(host), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated)
    by place, hidden
| where suspects > 0
| extend usual = usual
| top {MaxRows} by suspects desc
```

A sketch: its final text is written with its tests (`KqlAnalysisTests`, `KqlEngineTests`). What is fixed here is what
it returns: `place`, `hidden`, `suspects`, `requests`, `errors`, `slow`, `usual`, `hosts`, `hostCount`, `firstSeen`,
`lastSeen`. A host that is empty counts as a host: it is `another-target`.

## Outgoing calls of the watch of Azure, after this feature

| To | When |
|---|---|
| `api.loganalytics.azure.com`, the sign-in | as today |
| the alert channels | as today |
| `api.github.com` | only with the check configured; in the Azure-only mode only with `Perimeter__AllowReleaseScan=true`; one `GET` a round at most |
