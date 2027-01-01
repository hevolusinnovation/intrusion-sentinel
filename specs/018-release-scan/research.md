# Research: the release scan

**Date**: 2027-01-01 | **Plan**: [plan.md](plan.md)

From reading the code of this repository, and from memory for the code-hosting service. **No host was contacted and no
test was run.** Every point marked **to be verified by a person** is collected at the end, V1 to V20.

## R1. What an "alert" is in the code

- **Found**: `CloudAlerts.Plan` builds one message for each lane (a rule and a severity), with at most 10 lines, each
  a signal. A signal of `exploring-requests` or `request-sql-injection` is keyed by *place*
  (`CloudRules.Exploring`, `CloudRules.Injection`); one of `waf-sql-injection` by address and site. A message can
  therefore hold signals from ten places.
- **Decision**: the verdict is computed for each signal, and the signals whose run counts are sent in a lane of their
  own. "One origin" is decided over all the concerned signals that touch the run's minutes.
- **Alternatives rejected**: one verdict for a message (a mixed message would put the words above an attack's line);
  a mark at the end of a line and today's title (FR-006 asks for the title; SC-001 for "from the title alone").

## R2. The minutes of the requests

- **Found**: `CloudSignal.First` and `Last` are the requests' own times, and `CloudState.Add` keeps the smallest
  `First` and the largest `Last` for as long as the key lives, up to 30 days. After a stop, the question of
  `exploring-requests` returns the first and last of the busiest hour only (`arg_max(refused, …)` by hour).
- **Decision**: the minutes are those of the last reading: for the application's rules, the first and last request of
  the place in the answer of `scan-evidence`; for the firewall's rule, the row's own `firstSeen` and `lastSeen`. They
  are kept on the signal apart from `First` and `Last`.
- **Alternatives rejected**: `First`..`Last` (a scanner with a fixed address would fit a run once and never again);
  the time the signal was found or the message sent (FR-002 forbids it).

## R3. Where the evidence comes from

- **Found**: the question of `request-sql-injection` counts server errors, and "slow" only for the forms that make a
  database wait, over 5 seconds. The question of `exploring-requests` has neither. Neither says which host the
  requests went to. `AGWFirewallLogs` gives the site (`Hostname`) and no status or duration. `CloudQueries` puts in a
  question only values of the configuration, as JSON literals: an address or a time read from a log can never be part
  of a question.
- **Decision**: one new fixed question on `AppRequests`, `scan-evidence`, in the list of `app-insights` only when the
  check is configured. By place, for the places with at least one refused request (401, 403) or one with a form of
  injection, in the arrival window: `requests`, `errors` (5xx), `slow`, `usual` (the scalar, so that Core sees when
  there is none), `hosts` (at most 6, joined), `hostCount`, `firstSeen`, `lastSeen`, `hidden`. At most
  `CloudQueries.MaxRows` rows, the places with the most such requests first. It gives no signal
  (`CloudRules.Read` returns nothing for it, as for `sql-servers`).
- **Rationale**: the three rules' questions, their signals and their levels stay byte for byte what they are, which
  is what "what is not configured changes nothing" and FR-008 ask; the detection reviewer has one new question to read.
- **Alternatives rejected**: new columns in the three questions (two shapes of each question, or a change for every
  installation); a question made for one signal, with its address and times in the text (breaks the rule above); no
  evidence at all, trusting the run alone (FR-003 asks for the three conditions).
- **A place whose evidence is missing** (the answer was cut, the source is incomplete, the source is off) is
  `not-checked: evidence`. For the firewall's rule alone the origin and the target are in the signal; errors and
  slowness are read from the evidence of the same address when it is there, and a request the firewall blocked never
  reached the application.

## R4. "Slower than usual"

- **Decision**: usual = the 95th percentile of `DurationMs` of all the application's requests between 25 hours and 1
  hour before now, computed in the question. A request is slow when it lasted more than 3 times that and more than
  2 seconds. One slow request is enough. No usual (a new application, an empty day) is `no-usual`.
- **Rationale**: a percentile of the application's own day needs no setting; the floor keeps a fast application from
  calling 30 milliseconds slow; the hour left out keeps the scan from being its own baseline.
- **Alternatives rejected**: a setting (a thing to tune is a thing to loosen); the fixed 5 seconds of the injection
  rule (that is "the database was made to wait", another question).

## R5. Which service, and how it is asked

- **Decision**: GitHub Actions, through its REST interface at the fixed host `api.github.com`; the link's host is
  `github.com`. One `GET` lists the runs of one workflow of one repository created since a time. The host is a
  constant of Core (`ReleaseRuns.ApiHost`); no setting changes it.
- **Rationale**: it is the service of the owner's case; the specification says "the first one supported".
- **Alternatives rejected**: a host in the settings, for a self-hosted server of the same product (a setting that
  says where a credential is sent is the first thing an attacker with the settings file would change; a later
  specification); a webhook from the service to the machine (a new listening port, and text that arrives instead of
  being asked for); a file the workflow writes somewhere (whoever can start the workflow writes it).
- **The request**: see [contracts/code-host-call.md](contracts/code-host-call.md). It asks for the runs created in
  the 6 hours before the first request (`ReleaseScan.LookBack`): a run that began earlier and is still going is not
  seen, and so never counts. One page of 50; a full page is not believed complete.
- **Alternatives rejected**: no filter and the newest runs (a bigger answer for the same facts); following pages (more
  calls for a case that should not exist: 50 runs of a release workflow in 6 hours); the list of a run's jobs, for
  exact start and end times (a second call for each candidate; kept as the fallback if V4 fails).

## R6. Which fields of a run are read

- **Decision**: the number (`id`), the event, the branch, the status, how it ended, the attempt, when it started,
  when it was last changed, the two repositories' full names, the workflow's path. Nothing else: not the title, not
  who started it, not the commit, not any address.
- **Rationale**: what is not read cannot be hostile and cannot leak. FR-013 lists the title and the author as
  untrusted "everywhere they appear": they appear nowhere.
- **The event** is compared with a fixed list and kept only as a word of that list, or `other`. **The branch** is the
  one free text kept: cut to 100 characters by `UntrustedText.Clean`, compared with `StringComparison.Ordinal`, shown
  through `CloudAlerts.Safe` in a message and listed under `untrusted` in the report.
- **A run that cannot be read whole** (a field missing, of another type, a time that does not parse or is more than
  the tolerance in the future, a number that is not positive) makes the whole answer `bad-answer`. Dropping such a run
  and going on would let one odd run hide: strict is simpler and safe.

## R7. When a run really ran

- **Found (from memory)**: a run has no field for its end. It has when it was created, when it started
  (`run_started_at`) and when it was last changed (`updated_at`). Run again, it keeps its number and its event, its
  attempt goes up and its times become those of the new attempt.
- **Decision**: start = `run_started_at`; end = `updated_at` when the status is `completed`, now when it is
  `in_progress`; any other status has no minutes. Only attempt 1 counts.
- **To be verified**: V4, V5, V6. If `updated_at` can move after the end, the run looks longer than it was, and the
  plan falls back to the jobs of the run.

## R8. Where the credential is kept

- **Found**: the Telegram token and the Teams address are in `alerts.env` (root, the service's group, 0640), loaded
  into the environment of every unit by `EnvironmentFile=`; `AlertOptions.ScrubChildEnvironment` takes them out of a
  child's environment. The watch's own settings (`azure.env`) are loaded the same way and `AzureOptions` says "none of
  them is a secret". The machine's own server cannot open `azure.env`, `azure.pem` or `azure.d`
  (`intrusion-sentinel.service`, `InaccessiblePaths`). Both services run as the same user, so only that line keeps
  them apart. `AzureEnvFile.Write` cannot give a new file its group ("the caller gives it its group").
- **Decision**: a file of its own, `/etc/intrusion-sentinel/azure.scan-token` (a named watch:
  `azure.d/<name>.scan-token`), root, the service's group, 0640, written by `xrc-scan` with `install`. The watch's
  settings hold its path (`Azure__ReleaseScan__TokenFile`), written by the command. Not loaded by `EnvironmentFile=`:
  the watch reads it at each call. The unit of the machine's own server and the unit of the named watches gain the
  file in `InaccessiblePaths`.
- **Rationale**: never in an environment, so not in `/proc/<pid>/environ` and not in a child (`az`, when the
  credential of the workspace is `azure-cli`); a rotation needs no restart; the pattern of `azure.pem`.
- **Alternatives rejected**: a line of `azure.env` (in the environment; and read by every `azure …` command into
  `AzureOptions`); `alerts.env` (shared with the machine's own server); systemd's `LoadCredential=` with a file of
  root only (the strongest, but `xrc-check` asks as the service's user, who could not read it: for a person to choose
  later); the server changing the file's group itself (no such call in .NET without calling the C library).
- **A limit**: the named watches of one machine can read each other's files in `azure.d`, as today. They belong to
  one organisation.

## R9. Who configures, and how

- **Decision**: `sudo xrc-scan set|status|check|off [--instance <name>]`, a root script in the style of
  `xrc-alerts teams`. It asks the repository, the workflow, the targets, and the credential hidden; it calls
  `azure scan set` (the server validates and writes the settings, as `azure hosts` does), writes the credential's
  file, runs `azure scan check` as the service's user and restarts that watch.
- **Alternatives rejected**: only `azure scan …` (cannot give the file its group); the guided setup
  (`deploy/azure/setup.sh` sends its commands through Azure's run-command, which keeps the script: a credential must
  not pass there); a page or a tool (FR-014).
- **The events a person can list**: `push`, `release`, `deployment`, `workflow_run`, `workflow_dispatch`,
  `schedule`. The last three print a warning and make `xrc-check` say `SCAN-LOOSE`. `pull_request` and
  `pull_request_target` are refused.

## R10. The Azure-only mode

- **Found**: `OutsidePolicy.Allowed(azureOnly, service)` refuses every service of `OutsideServices.All`;
  `PerimeterHandler` refuses every host that is not Microsoft's; the clients with one fixed Microsoft address are not
  built on it. `xrc-perimeter on` writes `perimeter.env` whole, three lines, and the words of `REFUSED` are repeated
  in the script and read by tests.
- **Decision**: `OutsideServices.ReleaseRuns = "release-runs"` joins `All`. `PerimeterOptions.AllowReleaseScan`
  (`Perimeter__AllowReleaseScan=true`) is the setting of its own (FR-018). `OutsidePolicy.Allowed` and `Refused` take
  it. The client has its own handler, `ReleaseRunsHandler`, which lets through only `OutsidePolicy.IsCodeHost(uri)`
  (https, the default port, no credentials in the address, the host exactly `api.github.com`), in every mode, and
  nothing at all when the mode is on and the line is not there. `xrc-perimeter allow|deny release-scan` writes the
  line; `on` keeps it; `off` removes the file as today; `status` says it.
- **A past mistake applies**: the list of what is refused changes, so every script and stub that repeats or reads it
  is searched (`xrc-perimeter`, `AzureCommand.PerimeterLine`, `PerimeterScriptTests`, the contract of 004).

## R11. What the check of the machine can see of a credential

- **Decision**: `azure scan check` makes two `GET`s: the newest run of the workflow (can the runs be read?), and the
  repository itself (what may this credential do there?). It warns (`SCAN-WIDE`) when the token has the form of the
  older kind, when the service sends back a header of scopes for it, or when the repository's answer says it may be
  written with it. It cannot see everything: a token limited to Actions of five repositories looks the same as one
  limited to one. The guide says what to make; the check says what it can see.
- **To be verified**: V11.

## R12. How the tests stand in for the service and the clock

- **Found**: `CloudWatchTests` gives the watch a `FakeLogs : ILogAnalytics`, a `FakeSender : IAlertSender` and
  `ManualClock`; `LogAnalyticsClient` is tested with `FakeHttp : HttpMessageHandler`, which keeps the address and the
  `Authorization` header it was sent; `AzureOnlyModeTests.Sent` counts what would go out. The review context: "No test
  calls out".
- **Decision**: the same three stand-ins. `FakeRuns : IReleaseRuns` counts its calls and can answer, fail by kind or
  never answer. The client's tests give `ReleaseRunsClient` a handler that records every request.

## To be verified by a person against the service's documentation

None of these was checked. Each is written in the contract as the plan assumes it.

| # | Assumed | If it is wrong |
|---|---|---|
| V1 | `GET /repos/{owner}/{repo}/actions/workflows/{workflow}/runs` exists, and `{workflow}` may be the workflow's file name (`release-scan.yml`) | Ask by the workflow's number, which `xrc-scan set` would look up once |
| V2 | The parameter `created` filters by creation time with the form `>=2027-01-01T07:17:00Z`; `per_page` may be 50; the newest come first | Ask without the filter and drop what is older, in Core |
| V3 | The answer is an object with `total_count` and `workflow_runs`, and a run has `id`, `event`, `status`, `conclusion`, `head_branch`, `run_attempt`, `run_started_at`, `created_at`, `updated_at`, `path`, `repository.full_name`, `head_repository.full_name`. `status` is one of `queued`, `in_progress`, `completed`, `waiting`, `requested`, `pending`; `conclusion` one of `success`, `failure`, `cancelled`, `skipped`, `timed_out`, `neutral`, `action_required`, `stale`, or null | The parser and its fixtures change |
| V4 | A run has no end time; for a completed run `updated_at` is when it completed, and nothing later moves it (an artifact that expires, logs that are deleted) | Ask the run's jobs and use their `started_at` and `completed_at` |
| V5 | `run_started_at` is when the run (its first attempt) began, and the time it waited for a machine is inside it or short | The same |
| V6 | A run that is run again keeps `id` and `event`, and `run_attempt` becomes 2 or more | Find another sign of a re-run, or use the jobs |
| V7 | For `push`, `head_branch` is the branch's name without `refs/heads/`. For `release` it is a tag's name or the default branch; for `workflow_dispatch` the branch chosen | The guide says what to list for those events |
| V8 | The headers: `Authorization: Bearer <token>`, `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`, and a `User-Agent`, without which the service refuses | The header values change |
| V9 | 401 for a credential it does not know; 403 or 429 for the limit, with `x-ratelimit-remaining: 0`, `x-ratelimit-reset` (seconds since 1970) or `retry-after` (seconds); 403 otherwise for "not allowed"; 404 for a repository or workflow that is not there *or* that the credential may not see; 301 for a repository that was renamed or moved | The table of reasons changes |
| V10 | The limit for a credential is thousands of requests an hour, far above the 60 of one call a round at the default interval | The watch needs a limit of its own again |
| V11 | A token limited to chosen repositories ("fine-grained") begins with `github_pat_`; the older kind with `ghp_`; both are letters, digits and underscores, under 256 characters. Reading runs needs the repository permission "Actions: read" (and "Metadata: read"). The header `x-oauth-scopes` comes back only for the older kind. `GET /repos/{owner}/{repo}` answers with `permissions` (`push`, `admin`, `maintain`) for the caller | `SCAN-WIDE` sees less; the guide's words change |
| V12 | An owner's name is 1 to 39 letters, digits and hyphens; a repository's 1 to 100 letters, digits, `.`, `_`, `-`; a workflow's file ends with `.yml` or `.yaml`; names are compared without case | The patterns change |
| V13 | One run in the list is about 10 KB, so 50 are well under 2 MB | `per_page` or the limit changes |
| V14 | The page of a run is `https://github.com/{owner}/{repo}/actions/runs/{id}` | The link's form changes |
| V15 | A push made by merging a pull request into the main branch gives a run with the event `push` on that branch | The default would never count, and the guide says which event to list |

## To be verified by a person on their own workspace and channels

| # | What |
|---|---|
| V16 | Which address `AppRequests.ClientIP` holds behind the gateway, and whether it is the one `AGWFirewallLogs.ClientIp` holds; which host `AppRequests.Url` holds (the public name or the application's own) |
| V17 | Whether the link in a message can be pressed in Teams (a card of plain text) and in Telegram |
| V18 | The new question on a real workspace: the parser reads it here, the engine runs it in CI on invented rows |
| V19 | Whether a real release scan of the owner's application gets a server error or a slow answer |
| V20 | That `InaccessiblePaths` with the new file holds on the systemd of the supported distributions |
