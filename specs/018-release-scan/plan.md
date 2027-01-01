# Implementation Plan: The watch of Azure recognises the organisation's own release scan

**Branch**: `018-release-scan` | **Date**: 2027-01-01 | **Spec**: [spec.md](./spec.md)

**Status**: Approved by the owner on 2027-01-01, with the seven points of "Approved by a person" below. The
specification records them under Clarifications, "Approved with the plan, 2027-01-01".

Sibling documents: [research.md](./research.md), [data-model.md](./data-model.md),
[contracts/settings-and-commands.md](./contracts/settings-and-commands.md),
[contracts/report-and-message.md](./contracts/report-and-message.md),
[contracts/code-host-call.md](./contracts/code-host-call.md), [quickstart.md](./quickstart.md).

The names and addresses in these documents are invented: the repository `example-org/shop-web`, the workflow
`release-scan.yml`, the application `shop.example.com`, the addresses of RFC 5737.

## Summary

When a person configured it, the watch of Azure asks the code-hosting service, once for each round that has something
to say about probes or injection attempts, which runs of one workflow were going. A pure function in Core decides, for
each signal, whether one run explains it: the run was started by an event and on a branch that count, it is the first
attempt, it really ran during every minute of the requests, the requests come from one address, got no server error
and no answer slower than usual, and went only to the application a person named. Then the message is sent as today,
at the same level and at the same moment, in a message of its own whose title ends with "probable release scan" and
which carries a link to the run, built by the watch. In every other case the message is today's, and the report says
which of five outcomes holds and why. The credential is a file only root and the watch read. No MCP tool is added.

## Technical Context

**Language/Version**: C# on .NET 10; KQL for one new question; bash for one new root script and for `xrc-check` and
`xrc-perimeter` | **Dependencies**: none new (`HttpClient` and `System.Text.Json`, which the Server already uses) |
**Storage**: the watch's settings file gains `Azure__ReleaseScan__*` lines; a new file holds the credential
(`azure.scan-token`, or `azure.d/<name>.scan-token`); `perimeter.env` gains one line; the state file gains two optional
fields on a signal, and a state written by the version before loads unchanged | **Testing**: xUnit; the decision with
no network and no clock of its own; the call behind `IReleaseRuns`, with a stand-in `HttpMessageHandler` as
`CloudWatchTests.FakeHttp`; the clock is `ManualClock`; the new question read by `Kusto.Language` here and run by the
emulator in CI; the scripts with stubs | **Target**: the Linux service `intrusion-sentinel-azure` and its instances |
**Constraints**: the alert is never later than today plus 5 seconds; with nothing configured no question changes and
nobody is called; nothing an agent can call configures the check or reads the credential

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No MCP tool is added; `intrusion_cloud_alerts` only gains fields. The check is configured by `sudo xrc-scan`, a command a person runs as root on the machine, and allowed in the Azure-only mode by `sudo xrc-perimeter allow release-scan`. The watch still only reads: one `GET` to one fixed host |
| II. Logs are untrusted | Pass. The answer of the code-hosting service is untrusted like a log. Of a run only numbers, times and words of fixed lists are kept, plus the branch's name, which is cleaned, compared exactly and made safe in a message. The title, the author and every address in the answer are not read. The link is built from the settings and the run's number. Nothing from a log or from the answer becomes part of a question or of a request |
| III. A test for every detection | Pass. No rule changes its outcome or its level. The new question to the workspace (the evidence) has its cases in `KqlAnalysisTests` and `KqlEngineTests`; the decision has one case for each condition of FR-003 (SC-002). **One open point, the owner's:** `ReleaseRuns.Parse` reads text from outside, and its fixtures are written from memory with invented values, because no agent may contact the service or hold a real answer. The principle asks for real, anonymised text: until a person has compared the fixtures with one real answer, anonymised, and corrected them (V3; task T021 of [tasks.md](./tasks.md)), this row is not proven, and the feature is not released |
| IV. Defensive and lab-only | Pass. Nothing is scanned or sent to an application. The lab is not changed. No test calls out: the client is a stand-in in every test |
| V. The core stays pure | Pass. `ReleaseScan` (the decision, the words, the reading of the answer's text) is in Core and takes the time as an argument. The file, the clock, the call and the wait are in Server, behind `IReleaseRuns` |
| VI. Documentation follows behaviour | Pass. `docs/azure/connect.md`, `docs/reference.md`, `CHANGELOG.md` in the same pull request |

Post-design check: the same. No violation to justify.

**Approved by a person** (the owner, on 2027-01-01; the specification left these open, or the plan is stricter than
it was first written, and FR-003, FR-004, FR-006, FR-012, FR-014, FR-015, FR-018, FR-020 and SC-005 now say the same):

1. The watch of Azure calls a host outside Azure, `api.github.com`, and only when the check is configured.
2. A run started by a pull request can **not** be listed as counting at all: `xrc-scan` refuses it, the start of the
   watch refuses it, and the decision never counts it. A stranger can open a pull request, so the words could be
   bought. A run started by hand, by a timer or by another workflow can be listed, with a warning.
3. A run that was run again (second attempt or later) never counts: running it again is starting it by hand, and the
   service keeps the first event's name on it.
4. A title that said "probable release scan" is **taken back** with a second message, today's, when the facts change
   afterwards (the requests go on after the run ended, a second address appears, a server error appears).
5. A check that cannot be made does not turn `healthy` to false: every source is still read and every alert still goes
   out. It is named first in the note and has its own field. Decision 14.
6. The Italian title is "probabile scansione di rilascio"; the specification gives the English words only.
7. A new root script, `xrc-scan`, and a new setting of the Azure-only mode.

## Nothing gets quieter

This feature changes what a title says, never whether, when or how loud. "Quieter is a change of detection" asks for
the test that shows what is still said at once:

- `CloudWatchTests.A_release_scan_is_said_at_once_at_its_level_with_the_words_and_the_link`: the round that reads the
  signal sends one message; its lane has the signal's own severity; every line the message had before is there.
- `ReleaseScanTests.A_counting_run_never_changes_when_a_signal_is_due`: for the same states, `CloudAlerts.Plan` gives
  the same keys with the check off, with a run that counts and with a check that failed.
- `CloudWatchTests.A_service_that_never_answers_delays_the_message_by_the_fixed_wait_and_no_more`.

A signal whose run counts is put in a lane of its own. That can make two messages where today there was one; it can
never make fewer or later ones, because the two lanes are paced apart and each is paced as today.

## Decisions

1. **Which alerts.** The signals of `exploring-requests`, `request-sql-injection` and `waf-sql-injection`
   (`CloudRules`). Every other rule is untouched and never asks.
2. **The verdict belongs to a signal, not to a message.** Today a message is a lane, a rule and a severity, with up
   to ten signals that can come from ten places (`CloudAlerts.Plan`). Each concerned signal gets one of five outcomes
   (FR-011): `off`, `scan`, `no-run`, `run-does-not-count`, `not-checked`, with a reason from a fixed list
   ([data-model.md](./data-model.md)). The signals with `scan` form a message of their own (lane
   `<rule>|<severity>|scan`); the others stay in today's message. So the words are never above a line they do not
   hold for.
3. **The minutes of the requests** are those of the last reading of the signal: its first and last request in the
   arrival window, which is an hour at least. Not the time of the message (FR-002), and not the signal's whole life:
   the state keeps a signal for 30 days under one key, so a scanner with a fixed address would never fit a run again
   after its first release.
4. **One run, whole.** A run covers the requests when `start - 30 s <= first` and `last <= end + 30 s`. The start is
   when the run began to run; the end is when it completed, or now while it is going. Two runs are never added up. A
   run that waits to start has no minutes. The 30 seconds are the clock tolerance, a constant
   (`ReleaseScan.Tolerance`). How a run ended (success, failure, cancelled) is shown and not used: a scan that finds
   something often fails its run. Only the minutes in which it ran count.
5. **A run that counts** is: of the configured workflow and repository, also as the answer itself names them; started
   by an event of the list (default: `push`) on a branch of the list (default: `main`), both compared exactly; the
   first attempt; not from another repository (a fork). The event of a pull request (`pull_request`,
   `pull_request_target`) never counts, whatever the settings hold: the command refuses it, the start of the watch
   refuses it, and the decision does not count it.
6. **The evidence about the requests** comes from one new question to the workspace, `scan-evidence`, asked with the
   other questions of `app-insights` and only when the check is configured. For each place that made a refused
   request or one with a form of injection it gives: all its requests, those answered with a server error, those
   slower than usual, the host names they went to, and the first and last of them. "Usual" is the application's own
   95th percentile of the 24 hours before the last hour; "slower" is more than 3 times that and more than 2 seconds
   (`ReleaseScan.SlowFactor`, `ReleaseScan.SlowFloor`). With no usual to compare with, the run does not count. A
   separate question, and not new columns in the three rules' questions, so that an installation without the check
   sends exactly the text it sends today.
7. **One origin** means: every concerned signal whose minutes touch the run's minutes has the same address. The
   three rules are looked at together: an attacker on the firewall's log and the scanner on the application's log are
   two origins, and neither gets the words. A place that is a country and a city, because the log hides the address,
   is never one origin (`origin-hidden`). The address is compared only with the other addresses: whose it is, its
   network, its provider and its place are never looked at (FR-005).
8. **The target** is a short list of exact host names a person gave (`Azure__ReleaseScan__Targets__N`, at most 5), as
   the firewall's log and the application's log write them. Every host the requests went to must be one of them; a
   request with no host, or more hosts than the question lists, is `another-target`.
9. **When the watch asks.** In `CloudWatch.SendAsync`, before `CloudAlerts.Plan`: Core says which signals need a
   verdict (`ReleaseScan.Pending`); if there are any, the Server asks `IReleaseRuns` once for all of them, with a wait
   of 5 seconds at most (`ReleaseScan.Wait`), enforced by the watch and not only by the client; Core writes the
   verdicts (`ReleaseScan.Judge`); then the messages are planned as today. One call a round at most, with no other
   limit by the hour; after a failure no call for 5 minutes, and the signals of those minutes get `not-checked` with the same
   reason. An answer is remembered: a signal is judged again only when its minutes or its evidence changed, or its run
   was still going.
10. **Every failure is `not-checked`, never `no-run`** (FR-012): the Azure-only mode, no credential, the credential
    refused, the limit reached, not found, a redirect, not reachable, no answer in time, a server error of the
    service, an answer that cannot be read or is too long, evidence that is missing or cut. "Not found" is
    `not-checked` too: the service answers the same for a workflow that was renamed and for a credential that may not
    see it.
11. **The title and the link.** `"<today's title> · probable release scan"` (`… · probabile scansione di rilascio`).
    The lines are today's. Two lines follow: the link `https://github.com/<owner>/<repository>/actions/runs/<number>`
    with the event, the branch and the run's minutes, and what to do ("open the run and see that it is yours; it does
    not prove that nobody else was there: what was tried is listed above"). The link is the only text of a message
    that is meant to be a link; every part of it is the settings', checked against a pattern when written, or digits.
12. **A verdict that no longer holds is said.** When a signal that was said with the words gets another outcome, its
    key is taken out of what was said, so today's message goes out at the next round, and the report marks
    `withdrawn`.
13. **The credential** is one line in a file of its own beside the watch's settings, owned by root, group of the
    service, mode 0640, read at each call and never put in the environment, so no child process inherits it and a
    change needs no restart. The machine's own server (where the tools that act are) cannot open it: its unit hides
    the file, as it hides `azure.env` and `azure.pem` today. A file that is a link, is not a regular file, is readable
    by everyone or holds anything but one token is "no credential". It is sent to `api.github.com` and nowhere else,
    and no error text ever repeats a header, an address or an exception's message: only a reason of the fixed list.
14. **The report.** `CloudReport` gains `releaseScan` (the state of the check, a reason, since when) and each signal
    view gains `scan` (the outcome, the reason, the run's number and link, its event, branch and minutes, when it was
    checked, `withdrawn`). When the check is failing, the note begins with it, before everything else. `healthy` stays
    what it is, "every source is read": the check is not a source, and a code-hosting service that is down for a day
    must not make an agent say that Azure is not watched. The machine's own server (specification 015) believes the
    new fields only in their fixed shapes, and writes the note again itself.
15. **The Azure-only mode.** `OutsideServices` gains `release-runs`, refused like every other. A person allows it
    with `sudo xrc-perimeter allow release-scan` (`Perimeter__AllowReleaseScan=true`), which is not what turns the
    check on. Two guards, as for the rest of the mode: the watch does not call and says
    `not-checked: azure-only`; and the client's own handler refuses every address that is not exactly
    `https://api.github.com`, in every mode, so the fixed host holds even if a caller is wrong.
16. **A person configures with `sudo xrc-scan`** (`set`, `status`, `check`, `off`), in the style of `xrc-alerts teams`:
    it asks the credential hidden, writes its file with the right owner, and calls the server's own commands
    `azure scan set|list|off|check`, which validate and write the settings as `azure hosts` does. The guided setup
    (`deploy/azure/setup.sh`) is not given the credential: it runs its commands through Azure, which keeps them. It
    gains one closing sentence that names `xrc-scan`.
17. **`xrc-check`** runs `azure scan check` for each watch, as the service's user, and turns its lines
    (`SCAN-OFF`, `SCAN-OK`, `SCAN-WIDE`, `SCAN-LOOSE`, `SCAN-REFUSED`, `SCAN-FAILED`) into its own. `azure request`
    gains one kind of gap: the runs cannot be read, and what to ask of whoever administers the repository.
18. **What the check can see of a credential that may do more**: a token of the older kind, which is not limited to
    one repository (by its form, and by the header of scopes the service sends back for it); and a token with which
    the repository can be written. It says so (`SCAN-WIDE`) and goes on.

## Abuse cases

Each one becomes a test. `RS` is `tests/IntrusionSentinel.Core.Tests/Cloud/ReleaseScanTests.cs` (the decision, pure);
`RP` is `ReleaseRunsParseTests.cs`; `RC` is `ReleaseRunsClientTests.cs` (stand-in handler); `CW` is
`CloudWatchTests.cs`; `SC` is `ReleaseScanCommandTests.cs`; `SS` is `ReleaseScanSecretTests.cs`; `RX` is
`ReleaseScanScriptTests.cs` (the root scripts, with stubs). All in `tests/IntrusionSentinel.Core.Tests/Cloud/`.

Each case belongs to one delivery, so that no test waits, failing, for the next one: A1 to A31 to Stories 1 and 2,
A32 to A35 to Story 3.

| # | Abuse | What must happen | Test |
|---|---|---|---|
| A1 | Someone starts the workflow by hand during their attack | `run-does-not-count: event`; today's title | `RS.A_run_started_by_hand_does_not_count` |
| A2 | A pull request, also from a fork, starts the workflow | The same; and `pull_request` cannot be listed at all: settings that hold it stop the start, and the decision does not count it even then | `RS.A_run_from_a_pull_request_does_not_count`, `RS.A_pull_request_never_counts_whatever_the_settings_hold`, `RS.A_run_from_another_repository_does_not_count`, `CW.A_release_scan_setting_that_does_not_fit_stops_the_start_by_its_name` (the rows `pull_request` and `pull_request_target`) |
| A3 | A run by a timer or by another workflow | Does not count unless listed | `RS.Only_a_listed_event_counts` (one row for each event of the list) |
| A4 | An old release run is run again | `run-does-not-count: rerun` | `RS.A_second_attempt_never_counts` |
| A5 | A push to another branch | `run-does-not-count: branch`; a branch whose name only begins or ends like `main` is another branch | `RS.A_run_on_another_branch_does_not_count`, `RS.A_branch_is_compared_exactly` |
| A6 | The requests begin before the run, or go on after it | `run-does-not-count: partly-outside` | `RS.Requests_before_the_start_do_not_count`, `RS.Requests_after_the_end_do_not_count` |
| A7 | Two runs cover the requests only together | `partly-outside` | `RS.Two_runs_are_never_added_up` |
| A8 | A run cancelled or failed before the requests ended; a run that never started | Only its real minutes; a waiting run has none | `RS.A_cancelled_run_counts_only_while_it_ran`, `RS.A_failed_run_counts_for_its_minutes`, `RS.A_run_that_waits_has_no_minutes` |
| A9 | The run starts after the requests, before the message is sent | Does not count (FR-002) | `RS.The_time_of_the_message_is_never_compared` |
| A10 | The service cannot be reached, answers late, answers 5xx | `not-checked`, never `no-run`; the message at once, today's | `RC.Unreachable_is_a_reason_and_not_an_exception`, `RC.A_server_error_is_not_checked`, `CW.A_service_that_never_answers_delays_the_message_by_the_fixed_wait_and_no_more`, `RS.A_failed_check_is_never_no_run` |
| A11 | The service limits the rate | `not-checked: rate-limited`; no call until the time it names, 5 minutes at least | `RC.A_limit_is_read_from_the_status_and_the_headers`, `CW.After_a_failure_nobody_is_called_for_five_minutes`, `CW.At_most_one_call_a_round_and_no_limit_by_the_hour` |
| A12 | The credential is refused, missing, a link, readable by everyone | `not-checked: refused` or `no-credential`; nothing is sent without one | `RC.A_refused_credential_is_said`, `RC.A_token_file_that_is_a_link_or_open_to_all_is_no_credential` |
| A13 | A branch's name holds text for an AI, characters of a link or control characters | Cleaned; `[…]` in the message; never a link; never compared as anything but itself | `RP.A_hostile_branch_name_is_cleaned`, `RS.A_branch_written_for_an_AI_is_left_out_of_the_message`, `CW.A_hostile_name_never_makes_a_link_or_a_new_line` (with `StringComparison.Ordinal`) |
| A14 | The answer carries its own address of the run, a title, an author | Not read: the link is the watch's | `RP.No_address_title_or_author_is_read`, `RS.The_link_is_built_from_the_settings_and_the_number` |
| A15 | A huge answer; a deep one; not JSON; a run with a field missing, of the wrong type, with a time in the future, with a number that is not positive | `not-checked: bad-answer`; no exception; memory bounded | `RC.An_answer_over_the_limit_is_not_read`, `RP.Malformed_answers_are_a_reason` (a table of texts), `RP.A_run_that_cannot_be_read_whole_spoils_the_answer` |
| A16 | More runs than one answer holds, so the right one could be hidden behind them | `not-checked: bad-answer` (too many runs), never `no-run` | `RP.A_full_page_is_not_believed_complete` |
| A17 | A redirect, to another host or to the same | Not followed; `not-checked: redirect`; the credential goes nowhere else | `RC.A_redirect_is_not_followed_and_the_token_is_sent_once`, `RC.The_handler_refuses_every_other_host_in_every_mode` |
| A18 | The credential in a log, a message, a report, an MCP answer, the state file, a child's environment | In none | `SS.The_credential_is_in_nothing_the_watch_writes` (one invented token, marked `gate:allow-secret`; a round with each failure; then a search of the log, the sent texts, the three files of the state folder, the answers of `intrusion_cloud_alerts` of both servers, `/api/cloud`, and the environment), `RC.An_error_never_repeats_a_header_or_an_exception_text`. The commands' outputs are A33 |
| A19 | The Azure-only mode is on | No call; `not-checked: azure-only`; with the person's line, one call to the one host; turning the check on does not allow it | `CW.In_the_azure_only_mode_nobody_is_called_and_the_report_says_why`, `OutsidePolicyTests.The_code_host_is_allowed_only_by_its_own_setting`, `AzureOnlyModeTests` (the count of what would go out), `PerimeterScriptTests.On_keeps_what_a_person_allowed` |
| A20 | An MCP caller, with any key, tries to turn the check on, to name the repository or to read the settings | No tool takes such an argument; none is new; none writes; no answer holds the credential or the settings file | `CW.No_tool_is_added_and_the_tool_is_read_only` (the tools of both servers are counted and compared with the list of today), `SS` above |
| A21 | The two clocks differ | 30 seconds are forgiven, 31 are not; a run from the future is not believed | `RS.The_tolerance_is_thirty_seconds_and_no_more`, `RP.A_time_in_the_future_spoils_the_answer` |
| A22 | A second address attacks while the scan runs | `run-does-not-count: more-than-one-origin` for both, across the three rules | `RS.Two_addresses_in_the_run_s_minutes_are_two_origins`, `RS.The_firewall_s_and_the_application_s_signals_are_counted_together` |
| A23 | The log hides the address | `origin-hidden` | `RS.A_place_that_is_a_city_is_never_one_origin` |
| A24 | Server errors, or answers slower than usual, among the requests; no usual to compare with | `server-errors`, `slow-answers`, `no-usual` | `RS.A_server_error_keeps_todays_title`, `RS.A_slow_answer_keeps_todays_title`, `RS.Without_a_usual_nothing_counts` |
| A25 | The requests go to another application, or to the named one and another | `another-target`; a host that only ends like the named one is another | `RS.Another_target_keeps_todays_title`, `RS.A_target_is_compared_exactly` |
| A26 | The attack goes on after the run ended, with the words already said | The words are taken back: today's message at the next round | `CW.A_verdict_that_no_longer_holds_is_said_again_with_todays_title` (one row for each fact of FR-020: requests after the end, a second address, a server error, a check that fails while the run was still going; the report marks `withdrawn`) |
| A27 | The address, the network or the place looks like the provider's | Never read | `RS.The_address_is_never_evidence` (the same facts with three addresses give the same verdict) |
| A28 | Many signals at once, to use up the calls | One call a round serves them all | `CW.Many_signals_are_one_call` |
| A29 | A report file forged in a watch's folder says `scan` | The machine's own server takes the new fields only in their fixed shapes; a link that is not the toolkit's form makes the file not a report | `CloudWatchesTests.A_verdict_is_believed_only_in_its_fixed_shape` |
| A30 | A value written by hand in the settings file, made to look like a command, a path or another host; only some of the three first lines | The names are checked against their patterns at the start (`AzureOptions.Validate`); a value that does not fit stops the start by its setting's name and number, and the value is not repeated | `CW.A_release_scan_setting_that_does_not_fit_stops_the_start_by_its_name` (a table of values, one for each rule of [data-model.md](./data-model.md), `ReleaseScanSettings`) |
| A31 | Nothing is configured | No call, no new question, every message and the report's old fields as today | `CW.With_nothing_configured_nobody_is_called_and_no_question_changes` (the stand-in counts 0 calls; the texts of the questions are compared with today's) |
| A32 | A name, an event, a branch or a path given to `azure scan set`, or typed into `xrc-scan`, made to look like an option, a command, another file, or the event of a pull request | Refused with the reason; nothing is written, neither the settings nor the credential's file; `--token-file` is one of the two paths the script uses | `SC.A_name_that_is_not_one_is_refused_and_nothing_is_written`, `SC.A_pull_request_event_is_refused_and_nothing_is_written`, `SC.A_token_file_that_is_not_one_of_the_two_is_refused`, `RX.Set_writes_nothing_when_an_answer_is_refused` |
| A33 | The credential in the output of a command, in an argument, in a temporary file, or in a file others can read | In none: read with no echo, never an argument, its file root, the service's group, 0640 | `SS.The_credential_is_in_no_output_of_a_command` (the same invented token; `azure scan set`, `list`, `off`, `check` with each failure, `azure check`, `azure request`), `RX.The_credential_is_never_an_argument_or_an_output_and_its_file_is_closed` |
| A34 | Another service of the machine is made to open the credential: the machine's own server, where the tools that act are, or a named watch | Their units hide the file; no unit loads it into an environment; an upgrade keeps its owner and mode | `AzureUnitTests.No_other_service_can_open_the_scan_credential_and_no_unit_loads_it`, `RX.An_upgrade_keeps_the_credential_s_owner_and_mode` |
| A35 | The service's answer to the machine's check carries text for a person or an AI; a repository's name in the settings that is not one | The lines of `azure scan check` are a fixed word and a reason of the fixed list; `xrc-check` reads only the first word; the request writes the repository's name only when it fits its pattern, `?` otherwise | `SC.The_check_s_lines_hold_no_text_the_service_sent`, `RX.The_machine_s_check_reads_only_the_fixed_words`, `CloudGapsTests.The_request_names_the_repository_only_when_it_fits_its_pattern` |

## How the work is done

`test-writer` writes the tests of a story before its code, and the story's code is written by someone else.
`quality-gate` runs at the end of each user story, with the path of this specification, not only at the end.

- **Story 1 and Story 2 together**, as the specification asks ("neither ships without the other"): the Core
  (`ReleaseScan`, the answer's reading, the evidence question, the message, the report), then the Server (the client,
  the watch, the settings as the watch reads them and their check at the start). The Azure-only mode is whole in this
  delivery too, `xrc-perimeter` included: `release-runs` joins the list of what is refused, and every script and stub
  that repeats or reads that list changes with it (research R10, a past mistake). Reviewers: `detection-reviewer` (a
  question, an alert), `safety-reviewer` (untrusted text, a key, a root script), `security-reviewer` (a secret, an
  outgoing call).
- **Story 3**: the commands that write the settings, `xrc-scan`, `xrc-check`, the request, the units, the installer
  and the package. Reviewers: `detection-reviewer` (the commands of a watch), `safety-reviewer` (root scripts),
  `security-reviewer`.
- **Then** the documents, in the same pull request (principle VI).

Until Story 3 is delivered no command turns the check on and nothing hides the credential's file from the other
services, so Stories 1 and 2 are not released without Story 3. A person who wrote the settings by hand would still
find them checked at the start (A30).

## Project Structure

```text
src/IntrusionSentinel.Core/Cloud/
  ReleaseScan.cs        new: the settings, a run, the evidence, the verdict; Pending, Judge; the reasons; the words and the link
  ReleaseRuns.cs        new: the answer's text to runs (Parse), the request's address (pure), the fixed hosts
  CloudQueries.cs       the question scan-evidence, only when configured
  CloudRules.cs         scan-evidence gives no signal (as sql-servers); the rows become evidence
  CloudState.cs         a signal keeps its evidence and its verdict when it is read again
  CloudAlerts.cs        the lane of its own, the title, the two lines; nothing else
  CloudReport.cs        releaseScan; signals[].scan; the note
  CloudWatches.cs       the new fields in their fixed shapes; the note for all the watches
  CloudGaps.cs          the gap "the runs cannot be read"
  CloudPolicy.cs        ReleaseScan (null = off)
src/IntrusionSentinel.Core/Perimeter/OutsidePolicy.cs   release-runs; the one host a person can allow
src/IntrusionSentinel.Server/Cloud/
  ReleaseRunsClient.cs  new: IReleaseRuns, the client, its handler, the token file
  CloudWatch.cs         asks before planning; the wait; the pause
  AzureOptions.cs       ReleaseScan settings; Validate
  AzureEnvFile.cs       the lines of the settings
  AzureSetupCommand.cs  azure scan set|list|off
  AzureCommand.cs       azure scan check; the gap in azure request
  CloudRegistration.cs  the client, only when configured
src/IntrusionSentinel.Server/Perimeter/PerimeterOptions.cs  AllowReleaseScan
src/IntrusionSentinel.Server/Tools/CloudTools.cs, IntrusionTools.cs   the descriptions of the read-only tool
deploy/linux/xrc-scan   new
deploy/linux/xrc-check, xrc-perimeter, install.sh, intrusion-sentinel.service, intrusion-sentinel-azure@.service
deploy/package.sh       ships xrc-scan
deploy/azure/setup.sh   one sentence
tests/IntrusionSentinel.Core.Tests/Cloud/   ReleaseScanTests, ReleaseRunsParseTests, ReleaseRunsClientTests,
  ReleaseScanCommandTests, ReleaseScanSecretTests, ReleaseScanScriptTests (new); CloudWatchTests, CloudWatchesTests,
  CloudGapsTests, KqlAnalysisTests, KqlEngineTests, AzureUnitTests, AzureSetupScriptTests
tests/IntrusionSentinel.Core.Tests/Perimeter/   OutsidePolicyTests, AzureOnlyModeTests, PerimeterScriptTests
docs/azure/connect.md, docs/reference.md, CHANGELOG.md
```

**Structure decision**: the existing two projects and the existing folders. No new project and no new dependency.

## What is not proven here

- **The interface of the code-hosting service.** It is written from memory in
  [contracts/code-host-call.md](./contracts/code-host-call.md). Nobody contacted the service. Every detail is marked
  "to be verified by a person against the service's documentation", and listed in [research.md](./research.md), V1 to
  V15. The fixtures of the tests use those field names with invented values; before a release a person compares them
  with one real answer, anonymised.
- **That the application's log and the firewall's log show the scanner under one address.** Behind a gateway the
  application may record the gateway's address: then the two logs give two origins, the words are never written, and
  the report says `more-than-one-origin`. Safe, and possibly useless there. To be looked at on a real workspace (V16).
- **That a real scan gets no server error and no slow answer.** The owner's two alerts fitted; nobody measured others.
- **That a link in a message can be pressed** in Teams and in Telegram as the messages are sent today (V17).
- **A lone attacker inside the run's minutes, with no scan traffic seen, gets the words.** This is the
  specification's own limit: the words say "probable", the level stays, and what was tried is listed.
- **Whoever can push to the main branch can start a run that counts.** They can also change the release.
