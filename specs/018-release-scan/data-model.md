# Data model: the release scan

All of these are in `IntrusionSentinel.Core/Cloud/ReleaseScan.cs` unless said. Pure records and constants. A state
file or a report file written by the version before is read unchanged: every new field is optional.

## `ReleaseScanSettings` (written by a person; null = the check is off)

| Field | Meaning | Rule |
|---|---|---|
| `Owner`, `Repository` | the repository of the application | 1 to 39 letters, digits, `-`; 1 to 100 letters, digits, `.`, `_`, `-`. Not `.` or `..`. Compared without case |
| `Workflow` | the workflow's file name | 1 to 100 letters, digits, `.`, `_`, `-`, ending with `.yml` or `.yaml` |
| `Targets` | the application the workflow scans | 1 to 5 exact host names, lower case, as `Azure:ApprovedHosts`: no wildcard, scheme, port or path |
| `Events` | the events that count | of `push`, `release`, `deployment`, `workflow_run`, `workflow_dispatch`, `schedule`. Empty = `push` |
| `Branches` | the branches that count | 1 to 5 names, 1 to 100 characters, no control character. Empty = `main` |

In `CloudPolicy.ReleaseScan`. The path of the credential's file is the Server's (`AzureOptions.ReleaseScan.TokenFile`)
and never reaches Core. A setting that does not fit its rule stops the start, by the setting's name and number, and
the value is not repeated.

## `ReleaseRun` (read from the answer; never stored whole)

| Field | From | Kept as |
|---|---|---|
| `Id` | `id` | a positive 64-bit number |
| `Event` | `event` | a word of the fixed list of known events, or `other` |
| `Branch` | `head_branch` | `UntrustedText.Clean(…, 100)`; empty when null. **Untrusted** |
| `Status` | `status` | `in-progress`, `completed`, or `waiting` for every other |
| `Ended` | `conclusion` | a word of the fixed list, or `other`; shown, never used |
| `Attempt` | `run_attempt` | a number, 1 or more |
| `Started` | `run_started_at` | a time |
| `Changed` | `updated_at` | a time |
| `SameRepository` | `repository.full_name`, `head_repository.full_name` | true when both are the configured one |
| `SameWorkflow` | `path` | true when it is `.github/workflows/<Workflow>` |
| `ExactBranch` | `head_branch` | true when cleaning left the name as it was. A name it changed is shown with "(name changed by cleaning)" and matches no branch |

The minutes of a run: `Started` to `Changed` when `completed`; `Started` to now when `in-progress`; none otherwise.

## `RunsAnswer` (what `IReleaseRuns` returns; it never throws for a fault of the service)

`Runs` (a list), or `Failure`: one of the reasons of `not-checked` below, with `RetryAt` when the service named a time.

## `ScanEvidence` (from the question `scan-evidence`, kept on the signal)

| Field | Meaning |
|---|---|
| `First`, `Last` | the first and last request of the place; while the readings overlap, the earliest first and the latest last: a later reading can end earlier |
| `Requests`, `Errors`, `Slow` | all its requests; those answered 5xx; those slower than usual. Never lowered by a later, overlapping reading |
| `Usual` | whether the application had a usual to compare with. While the readings overlap: no usual stays no usual; a usual stays one unless the new reading has none and brought later or more requests |
| `Hosts`, `HostCount` | the host names the requests went to, at most 6, and how many there were. While the readings overlap: the union of the names, and the highest number |
| `Hidden` | the log hides the address; while the readings overlap, in any of them |

Two readings of a signal overlap while the new one's first request is not later than the last one the signal or its
evidence showed: a gap in the evidence is not a new burst. A burst that begins after the old one ended takes nothing
from it.

The signals of one family (the same rule and the same key without its last part: the same place, and for the firewall
the same site) share these facts. A reading that brings evidence is merged with the family's overlapping evidence, by
the same rules, and those still read (`StillRead`) take the result. A key whose own reading has no evidence takes none.

For a signal of `waf-sql-injection`: `First` and `Last` from its own row, `Hosts` its site, and the rest from the
evidence of the same address when there is one.

## `ScanVerdict` (one for each concerned signal, kept on the signal and shown in the report)

| Field | Meaning |
|---|---|
| `Outcome` | `off`, `scan`, `no-run`, `run-does-not-count`, `not-checked` |
| `Reason` | a word of the lists below; empty for `scan`, `no-run`, `off` |
| `Run`, `Link` | the run's number, and the link the watch built. Only with `scan` and `run-does-not-count` |
| `Event`, `Branch`, `Started`, `Ended`, `HowEnded` | the run's, as above. `Branch` is **untrusted** |
| `CheckedAt` | when the watch decided |
| `Withdrawn` | true when a message said the words and the outcome later changed |

**Reasons of `run-does-not-count`**, in the order they are looked at. The first that holds is the one said.

| Reason | Words in the report |
|---|---|
| `another-repository` | the run is of another repository or workflow |
| `event` | the run was not started by an event that counts |
| `branch` | the run was on a branch that does not count |
| `rerun` | the run was started again by hand |
| `not-started` | the run had not begun to run |
| `partly-outside` | requests fell outside the run |
| `origin-hidden` | the log hides the address: one origin cannot be shown |
| `more-than-one-origin` | more than one origin |
| `another-target` | another target |
| `server-errors` | server errors among the requests |
| `slow-answers` | answers slower than usual |
| `no-usual` | the application has no usual speed to compare with yet |

When several runs are in the answer, a run for which nothing holds wins; otherwise the run whose minutes share the
most with the requests is the one reported. With no run whose minutes touch the requests: `no-run`. The exception: a
signal whose first request is older than `LongestArrival`, the bound of the question, never turns into `no-run`, because
not all its runs were asked for. An earlier `no-run`, `run-does-not-count` or `not-checked` is kept; otherwise it is
`not-checked/bad-answer`.

**Reasons of `not-checked`**:

| Reason | Words in the report |
|---|---|
| `azure-only` | the Azure-only mode refuses the code-hosting service |
| `no-credential` | the credential's file is missing or is not one the watch accepts |
| `refused` | the service refuses the credential |
| `rate-limited` | the service limits the number of questions |
| `not-found` | the service knows no such repository or workflow for this credential: renamed, moved, or not allowed |
| `redirect` | the service points elsewhere: not followed |
| `unreachable` | the service cannot be reached |
| `timeout` | the service did not answer in time |
| `server-error` | the service answered with an error of its own |
| `bad-answer` | the answer cannot be read, is too long, or holds more runs than one answer can; or the requests began too long ago for the runs asked to show that there was none |
| `budget` | too many questions in an hour. No longer produced; kept so that a report file of an older version is read |
| `evidence` | the application's logs for these requests are missing or were cut, or they took so long that under 1 second of the wait was left to ask the service |

## The state of a signal's verdict

```text
(no verdict) ──first round with the signal──> off | scan | no-run | run-does-not-count | not-checked
scan ──minutes or evidence changed, and it no longer holds──> run-does-not-count | no-run   (Withdrawn = true; said again)
scan ──nothing changed──> scan                                        (no call: the answer is remembered)
scan ──minutes changed, inside the run's remembered end──> scan       (no call)
scan ──minutes changed, the run was still going, and the check now fails──> not-checked   (Withdrawn = true; said again)
scan ──the run was still going, another address has requests after CheckedAt──> asked again
scan ──requests later than the evidence, or no evidence──> not-checked/evidence            (Withdrawn = true; said again)
scan ──a person turns the check off──> off   (Withdrawn = true when the words were said; no message by itself)
not-checked ──minutes or evidence changed──> any                      (asked again, one call a round)
no-run | run-does-not-count ──minutes or evidence changed──> any
```

Evidence is of a signal only while its `Last` is not older than the signal's, and while no signal of its family, read
later, has requests in or after it with no evidence for them: otherwise the verdict is `not-checked/evidence`. Errors and slow answers of the same address's other signals in the run's minutes count too.
A firewall's signal with no row of its own has evidence only when the application's logs were read whole.

Turned off, `Withdrawn` records that a message had said the words; no second message goes out for that alone.

A message is never held for a verdict: `not-checked` is a verdict, and it is there within the wait.

## Changes to what exists

| Type | Change |
|---|---|
| `CloudSignal` | two init properties, `Evidence` and `Scan`, both optional. `CloudState.Add` carries them over when a signal is read again, as it does `FoundAt` |
| `CloudPolicy` | `ReleaseScan` (optional) |
| `CloudQueries` | the constant `ScanEvidence = "scan-evidence"`; in `For(app-insights, …)` only when `policy.ReleaseScan` is not null |
| `CloudSignalView` | `Scan` (optional): the verdict without `Evidence` |
| `CloudReport` | `ReleaseScan` (optional): `State` (`off`, `on`, `failing`), `Reason`, `Since`, `LastChecked` |
| `CloudGap` | a kind `scan`, with the reason |
| `OutsideServices` | `ReleaseRuns` |
| `PerimeterOptions` (Server) | `AllowReleaseScan` |
| `AzureOptions` (Server) | `ReleaseScan`: the settings above, and `TokenFile` |

## Constants (in the code, not settings)

| Name | Value | Why |
|---|---|---|
| `ReleaseScan.Tolerance` | 30 seconds | the two clocks |
| `ReleaseScan.Wait` | 5 seconds | the most an alert waits in a round, for the evidence and the code host together (FR-007) |
| `ReleaseScan.LookBack` | 6 hours | how far before the first request a run may have been created |
| `ReleaseScan.LongestArrival` | 24 hours | the runs are never asked from further back than this and `LookBack` (30 hours) |
| `ReleaseScan.AfterFailure` | 5 minutes | no call after a failure |
| `ReleaseScan.SlowFactor`, `SlowFloor` | 3, 2 seconds | "slower than usual" |
| `ReleaseRuns.ApiHost`, `PageHost` | `api.github.com`, `github.com` | the only hosts |
| `ReleaseRuns.PageSize` | 50 | a full page is not believed complete |
| `ReleaseRunsClient.MaxBytes` | 2 MB | the longest answer read |
