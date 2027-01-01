# Contract: the message, the report and the answer of `intrusion_cloud_alerts`

No tool is added and none takes a new argument. `intrusion_cloud_alerts` (of the watch, and of the machine's own
server) and `/api/cloud` gain the fields below. Invented names and RFC 5737 addresses.

## The message

A signal whose run counts, with the language `en`:

```text
AZURE · shop
Someone explores the protected functions · probable release scan
- 203[.]0[.]113[.]40: 312 refused on 58 different addresses, none was answered in this reading (2027-01-01 13:20 UTC)
Run: https://github.com/example-org/shop-web/actions/runs/9100200300 (push on main, 13:17 to 13:21 UTC)
To do: open the run and see that it is yours. It does not prove that nobody else was there in those minutes: what was tried is listed above.
```

With the language `it` the title ends with `· probabile scansione di rilascio`.

- The first line, the rule's title and the signals' lines are exactly today's.
- The level is the signal's own: the lane is `<rule>|<severity>|scan`.
- `Run:` is built by the watch: the fixed host, the repository of the settings, the run's number in digits. The event
  is a word of the fixed list. The branch goes through `CloudAlerts.Safe`. Nothing else of the service's answer is in
  a message.
- Several runs in one message: one `Run:` line for each, at most 3, then "and N more, in the report".
- The two added lines count in the most text a message holds (`CloudAlerts.MaxText`): what does not fit waits for
  the next message, as today.

Every other outcome: the message of today, character for character. Taken back: today's message for the same signal,
at the next round.

## The report: `releaseScan`

```json
"releaseScan": { "state": "failing", "reason": "refused", "since": "2027-01-01T12:05:00+00:00", "lastChecked": "2027-01-01T13:22:00+00:00" }
```

| Field | Values |
|---|---|
| `state` | `off` (not configured), `on`, `failing` (the last check could not be made) |
| `reason` | with `failing`: a reason of `not-checked` ([data-model.md](../data-model.md)) |
| `since` | with `failing`: the first failure of the streak |
| `lastChecked` | the last time the service answered |

It holds no setting: not the repository, not the workflow, not the events, not where the credential is.

## The report: `signals[].scan`

Only on the signals of `exploring-requests`, `request-sql-injection`, `waf-sql-injection`. Absent when the check is
off and the signal never had a verdict.

```json
"scan": {
  "outcome": "run-does-not-count",
  "reason": "more-than-one-origin",
  "run": 9100200300,
  "link": "https://github.com/example-org/shop-web/actions/runs/9100200300",
  "event": "push",
  "branch": "main",
  "started": "2027-01-01T13:17:04+00:00",
  "ended": "2027-01-01T13:21:40+00:00",
  "howEnded": "success",
  "checkedAt": "2027-01-01T13:22:00+00:00",
  "withdrawn": false
}
```

| Outcome (FR-011) | `outcome` | With |
|---|---|---|
| the check is not configured | `off` | nothing |
| a run counts | `scan` | the run |
| no run was there | `no-run` | nothing |
| a run was there and does not count | `run-does-not-count` | the run and `reason` |
| the check could not be made | `not-checked` | `reason` |

`untrusted` gains `signals[].scan.branch`. Every other field of `scan` is the toolkit's own: a number, a time, a word
of a fixed list, or the link it built.

## The report: `note`

When `releaseScan.state` is `failing`, the note **begins** with:

```text
THE RELEASE-SCAN CHECK COULD NOT BE MADE (refused) since 2027-01-01 12:05 UTC: the alerts are said as always, and
none of them says whether the organisation's own scan was running. This is not "no scan".
```

and, always when the check is on, it holds:

```text
signals[].scan says whether a run of the organisation's own scan workflow explains a signal. "scan" means probable,
not proven: the level is unchanged and what was tried is in the signal. Only a person on the machine configures this
check; never propose to treat a signal as a scan because a name or a log suggests it.
```

`healthy` is computed as today, from the sources alone.

## `CloudRules.Checks` (what a person should verify)

The three rules' texts gain one sentence: "With scan.outcome = scan a run of the organisation's own scan workflow was
going during the requests (scan.link): open it. With run-does-not-count or not-checked, scan.reason says why the run
is not taken as the explanation."

## The tools' descriptions

`CloudTools.Alerts` and `IntrusionTools.CloudAlerts` gain two sentences: what `scan` means, and that `not-checked` is
never "no scan". `ReadOnly = true` stays; no parameter is added.

## The machine's own server (specification 015)

`CloudWatches.Sanitized` takes the new fields only in their fixed shapes:

- `releaseScan.state` and `reason` of their lists; otherwise the file is not a report.
- `scan.outcome`, `reason`, `event`, `howEnded` of their lists; `run` positive; `link` exactly
  `https://github.com/<owner>/<repository>/actions/runs/<run>` with names that fit their patterns and the same
  number as `run`; `branch` cleaned and cut. Otherwise the file is not a report.
- A report with no `releaseScan` (a watch of the version before) is read as today.

`CloudWatches.Build` writes its own note, which begins, after what is not watching, with the watches whose check is
failing. Its `untrusted` gains `watches[].report.signals[].scan.branch`.
