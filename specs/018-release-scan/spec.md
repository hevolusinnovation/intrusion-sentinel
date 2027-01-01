# Feature Specification: The watch of Azure recognises the organisation's own release scan

**Feature Branch**: `018-release-scan`

**Created**: 2027-01-01

**Status**: Approved by the owner on 2027-01-01, with the answers in Clarifications

**Input**: User description: "The alert was a false alarm: it was our own security scanner, started by the pipeline after the release to production. It will come back at every release, and the risk is that we get used to it and ignore the real one. Have Sentinel check whether the scan workflow was running at the time of the requests, and in that case write 'probable release scan' in the title with the link to the run. Do not switch the alert off: an attacker could use exactly those minutes."

It builds on [clearer Azure alerts](../014-clearer-azure-alerts/spec.md) and on
[a quieter watch of Azure](../016-quieter-azure-watch/spec.md). It changes what an alert says and adds a source that
the watch reads outside Azure, so a person approves this specification before anything is built.

The names and addresses below are invented.

## Why

An organisation that takes its application seriously scans it after every release: a workflow of the application's
repository starts a web scanner with thousands of checks against production. To the watch this is an attack, and it
is right: hundreds of probes and injection attempts from one address in a few minutes, from a different address and
city each time, because the machines that run the workflow are rented by the hour and change.

On one day the owner received two such alerts, both High. To know that they were the organisation's own scan, the
application's team compared by hand the minutes of the requests with the minutes in which the workflow ran. That
comparison is what the watch can do by itself.

Three things must stay true, or the feature does harm:

- **The alert is never switched off.** An attacker who knows that releases are scanned waits for a release. A message
  still goes out, at once, every time.
- **The city and the address prove nothing.** Anyone can rent a machine from the same provider in the same region.
- **The reassuring words cannot be bought.** Whoever can start the workflow must not thereby be able to write
  "probable release scan" on their own attack.

## Clarifications

### Session 2027-01-01

- Q: When a run counts, does the message keep its level or go one level down? → A: It keeps its level; only the title
  changes.
- Q: In the Azure-only mode, is the check refused or allowed? → A: Refused, unless a person allows it explicitly for
  that host, on the machine.

### Approved with the plan, 2027-01-01

The owner approved [the plan](./plan.md) with these decisions. Where a requirement's wording had to follow, it was
changed below, and the bullet names it.

- With the check on, the machine calls one host outside Azure: the API host of the code-hosting service. It is fixed
  in the code and no setting changes it (FR-015).
- A person turns the check on with a new root script, `xrc-scan`, and allows the call in the Azure-only mode with a
  new setting of the perimeter (FR-014, FR-018).
- Stricter than first written: a run started by a pull request can never be listed as counting, and a run that was
  run again never counts (FR-003, FR-004, SC-005).
- When the facts change after the message said the words (a second origin, server errors, requests that go on after
  the run ended), a second message goes out with today's title (FR-020).
- A check that cannot be made is named first in the report, and does not by itself make the watch "not healthy"
  (FR-012).
- The Italian title is "probabile scansione di rilascio" (FR-006).
- The two limits the plan states are accepted: see Assumptions.

Approved with the tasks, 2027-01-01:

- The fixtures of the code-hosting service's answer are written from memory during development. A release is blocked
  until a person has compared them with one real answer, made anonymous (task T021). This is the owner's task.
- When the code-hosting service cannot be reached, the machine's check ends with an error while the report stays
  healthy: the first says that a configured thing does not work, the second that every source is read.
- "Not paced" (FR-009) means no pacing beyond today's: the second message of FR-020 may wait as long as any message of
  its kind waits today.

Approved after the review of the first delivery, 2027-01-01:

- While two readings of the same signal overlap, the evidence keeps the earliest first request, every target seen and
  a place hidden by the log: a fact that kept the run from counting is not forgotten when it leaves the reading's
  window. A new burst, which begins after the old one ended, starts afresh. Accepted cost: two scans from one fixed
  address within the hour stay "partly outside".
- An application with no usual speed is treated like the other facts above: a later, overlapping reading does not give
  one to requests that had none.
- The accepted cost above also holds across the keys of one signal's family, since a fact in the key can change.
- The watch asks the code-hosting service at most once a round, with no other limit by the hour: at the default
  interval that is 60 questions an hour. A scan longer than twenty minutes keeps its words.

Approved after the follow-up review, 2027-01-01:

- Accepted as it is: a scan whose run was last seen going is asked about again when another address appears later. If
  the code-hosting service cannot be asked at that moment, the words are taken back and a second message goes out,
  also when the run had in fact ended. It errs on the loud side and needs an outage at that moment; the guide says it.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The alert says that the organisation's own scan was running (Priority: P1)

The person on call receives the alert about probes and injection attempts against the application. The watch has
asked the code-hosting service whether the scan workflow of the application's repository was running in the minutes
of the requests. It was, started by a release on the main branch, and everything else fits: one origin, no server
errors, the target is the application that the workflow scans. The title of the message says "probable release
scan", and the message carries the link to that run. The person opens the link and sees the run.

**Why this priority**: it is the request. Without it every release costs a person's attention and teaches them to
ignore the alert.

**Independent Test**: with a run of the named workflow recorded for 13:17-13:21 and the requests of the alert between
13:17 and 13:20 from one address, the message has the words in its title and the link; nothing else in it is missing.

**Acceptance Scenarios**:

1. **Given** a run of the named workflow that covers all the minutes of the requests, started by the event and on
   the branch that count, **When** the alert is sent, **Then** its title says "probable release scan" and the message
   has the link to the run, with everything the message had before.
2. **Given** the same alert, **When** a person or an agent reads the report or asks `intrusion_cloud_alerts`,
   **Then** the alert says that the check was made, what it found and which run it was.
3. **Given** the same requests and no run in those minutes, **When** the alert is sent, **Then** it is the message of
   today, and the report says that the check was made and found no run.
4. **Given** requests that began at 13:17 and an alert sent at 13:40, when a run started at 13:38, **When** the alert
   is sent, **Then** the run does not count: the comparison is with the minutes of the requests.

---

### User Story 2 - What does not fit keeps the alert as it is (Priority: P1)

The scan is running, and at the same time something else happens, or something about the requests does not fit a
scan. The person receives the alert of today, with no reassuring word, and the report says why the run was not taken
as the explanation.

**Why this priority**: it is what keeps the feature from hiding an attack. It has the same weight as the first story:
neither ships without the other.

**Independent Test**: for each reason below, one alert whose requests fall inside a valid run still goes out with
today's title, and the report names the reason.

**Acceptance Scenarios**:

1. **Given** a valid run and requests from two origins in those minutes, **When** the alert is sent, **Then** the
   title is today's, and the report says "more than one origin".
2. **Given** a valid run and server errors, or answers slower than usual, among the requests, **When** the alert is
   sent, **Then** the title is today's, and the report says which of the two.
3. **Given** a valid run and requests against a resource that is not the one the workflow scans, **When** the alert
   is sent, **Then** the title is today's, and the report says "another target".
4. **Given** a run that covers only part of the minutes of the requests, **When** the alert is sent, **Then** the
   title is today's, and the report says that requests fell outside the run.
5. **Given** a run started by hand, from a pull request, or on a branch that does not count, **When** the alert is
   sent, **Then** the title is today's, and the report says that a run was there and why it does not count.
6. **Given** a run that was cancelled before the requests ended, **When** the alert is sent, **Then** only the
   minutes in which it really ran count.

---

### User Story 3 - A person turns the check on, on the machine, and sees whether it works (Priority: P2)

The person who administers the machine says which repository and which workflow scan the application, which
application it is, and gives the watch a credential that can only read the runs of that repository. They do it on the
machine, with a command, as for the approved hosts. The check of the machine then says whether the watch can read the
runs, without showing the credential.

**Why this priority**: without it nothing can be turned on. It comes second because it is the means, not the result.

**Independent Test**: on a machine with nothing configured, no call leaves it and the alerts are today's. After the
command, the check says "the runs of the workflow can be read" or says exactly what is missing.

**Acceptance Scenarios**:

1. **Given** nothing configured, **When** the watch runs, **Then** it calls nobody outside Azure and every message is
   the message of today.
2. **Given** the settings written by a person, **When** they run the machine's check, **Then** it says whether the
   runs can be read, and never prints the credential.
3. **Given** a credential that the service refuses, or a service that does not answer, **When** an alert is sent,
   **Then** it is the message of today, at once, and the report says that the check could not be made and why. It
   never says "no scan".
4. **Given** an agent with any key, **When** it uses every MCP tool, **Then** none of them turns the check on, names
   the repository or the workflow, or reads the credential.

### Edge Cases

- Two releases close together: two runs cover the minutes of the requests between them. The requests must fall
  inside **one** run.
- The clock of the code-hosting service and the clock of the logs differ by some seconds. A small, fixed tolerance is
  allowed, written in the code, not a setting.
- The run is still going when the alert is sent. It counts from its start to now.
- The workflow was renamed, or the repository moved. The check finds nothing and says so: the report says that no
  run of that name exists at all, which is different from "no run in those minutes".
- The service answers with a name of a branch, of a run or of a person that holds text for an AI or characters of a
  link. It is untrusted text: cleaned, never a word of a command, made safe in a message, and the link in the message
  is built by the watch from the run's number, never taken from the answer.
- The service limits the number of questions. The watch asks at most once a round and remembers the answer;
  when refused for the limit it says "the check could not be made".
- The learning period of 016 and the daily summary: a scan is never folded into a summary. It is a message of its
  own.
- A scan that finds a real weakness looks the same from outside. The words say "probable", and the message still
  lists what was tried.

## Requirements *(mandatory)*

### Functional Requirements

**What the watch checks**

- **FR-001**: For an alert about probes or injection attempts against the application, the watch MUST ask whether a
  run of the configured workflow was going during the minutes of the requests that the alert is about.
- **FR-002**: The comparison MUST use the first and the last request of the alert, never the time at which the alert
  is sent.
- **FR-003**: A run counts only if ALL of these hold:
  - it is a run of the configured workflow in the configured repository;
  - it was started by an event and on a branch that a person listed as counting;
  - it is the first attempt of that run: a run that was run again never counts;
  - the minutes in which it really ran cover every request of the alert, within the fixed tolerance;
  - the requests come from one origin;
  - none of the requests got a server error, and the answers were not slower than the application's usual;
  - the target of the requests is the application that a person named as the one the workflow scans.
- **FR-004**: With nothing listed, the only event that counts is a push to the repository's main branch. A run
  started by hand, by a timer or by another workflow does NOT count unless a person lists it. A run started by a
  pull request can NEVER be listed as counting: a stranger can open a pull request. A run that was run again NEVER
  counts, whatever started its first attempt: running it again is starting it by hand.
- **FR-005**: The address, the network, the provider and the place of the requests MUST NOT be used as evidence, for
  or against.

**What the message says**

- **FR-006**: When a run counts, the title of the message MUST say "probable release scan" ("probabile scansione di
  rilascio" in a message in Italian), and the message MUST carry a link to that run. Everything the message said
  before stays.
- **FR-007**: The alert MUST be sent every time and at once. The check MUST NOT delay it beyond a short, fixed time:
  when the answer does not come in time the message goes out as today.
- **FR-008**: When a run counts, the message MUST keep its level. Only the title changes: nobody learns to ignore
  the alert because of its level.
- **FR-009**: An alert for which a run counts MUST NOT be folded into a summary, left out, paced or counted as
  already said.
- **FR-010**: The link MUST be built by the watch from the configured repository and the number of the run. No part
  of an address taken from the service's answer is put in a message.
- **FR-020**: When a message said "probable release scan" and the facts change afterwards so that the run no longer
  counts (a second origin, server errors or slow answers, requests that go on after the run ended, a check that can
  no longer be made while the run was still going), a second message MUST go out for the same alert with today's
  title, and the report MUST say that the words were taken back.

**What the report and the agents see**

- **FR-011**: The report and `intrusion_cloud_alerts` MUST say, for each such alert, one of: the check is not
  configured; the check was made and a run counts (which); the check was made and no run was there; the check was
  made, a run was there and does not count (with the reason); the check could not be made (with the reason).
- **FR-012**: "The check could not be made" MUST never be reported as "no scan", and MUST be named first in the
  report, before anything that reads as healthy. It does NOT by itself make the watch "not healthy": every source is
  still read and every alert still goes out, and the code-hosting service is not a source of the watch.
- **FR-013**: Names that come from the service (workflow, branch, who started the run, title of the run) are
  untrusted text everywhere they appear.

**Who decides**

- **FR-014**: Only a person on the machine turns the check on, names the repository, the workflow, the application
  and the events that count, and gives the credential, with a root script of its own (`xrc-scan`). No MCP tool, key,
  page or agent does any of these, and none reads the credential.
- **FR-015**: With nothing configured, the watch MUST behave exactly as today and MUST make no call outside Azure.
  With the check on, it calls one host outside Azure and no other: the API host of the code-hosting service, fixed in
  the code and not a setting.
- **FR-016**: The credential is a secret of the machine: kept as the other secrets are, readable only by the watch,
  never in a log, a message, a report, an MCP answer or the output of a command. The guide MUST say that it is to be
  limited to reading the runs of that one repository, and the machine's check MUST warn when it can see that the
  credential may do more.
- **FR-017**: The repository's and the workflow's names are settings of an installation. They MUST NOT appear in the
  code, the tests or the documentation of the project, which use invented names.
- **FR-018**: In the Azure-only mode, which refuses every host outside Microsoft, the check MUST be refused unless a
  person allowed it explicitly for that one host, on the machine, with a setting of the perimeter of its own. Turning
  the check on does not by itself allow the call. When it is refused, the report says "the check could not be made:
  the Azure-only mode refuses the code-hosting service".
- **FR-019**: The machine's check (`xrc-check`) and the request for the administrator MUST say whether the check is
  configured and whether the runs can be read, and what to ask of whom when they cannot.

### Key Entities

- **Release scan settings**: for one watch, the repository, the workflow, the application it scans, the events and
  branches that count, and where the credential is. Written by a person.
- **Run**: one execution of the workflow: its number, what started it, its branch, when it began and ended, how it
  ended.
- **Scan verdict**: for one alert, which of the five outcomes of FR-011 holds, the run if any, and the reason.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: For a release scan that fits (one origin, no errors, the right target, a run that counts), the person
  knows from the title alone that it is probably the organisation's own scan, and reaches the run in one click.
- **SC-002**: In the test set, 0 alerts get the words when any one condition of FR-003 fails: each condition has its
  own case.
- **SC-003**: Every alert that went out before this feature still goes out, within the same time plus at most the
  fixed wait of FR-007.
- **SC-004**: With nothing configured, the number of calls to hosts outside Azure is 0.
- **SC-005**: A run started by hand never produces the words with the settings as installed. A run started from a
  pull request, and a run that was run again, never produce the words with any settings.
- **SC-006**: The credential appears in 0 logs, messages, reports, MCP answers and command outputs, in a test that
  searches all of them.
- **SC-007**: When the service cannot be reached, 100% of the affected alerts say that the check could not be made.

## Assumptions

- The alerts concerned are the ones of the application's own traffic (probes, injection attempts, the web firewall's
  refusals). Database logins, unapproved hosts and Defender's alerts are out of scope.
- "One origin" means one address for all the requests of the alert.
- "Slower than usual" is compared with the application's own recent answers, with a fixed margin decided in the plan.
- One repository and one workflow for each watch. More than one is a later change.
- The scan workflow runs on machines whose address cannot be known in advance; that is why the address is no
  evidence.
- The fixed wait of FR-007 and the clock tolerance are a few seconds, set in the plan.
- The code-hosting service is the first one supported; another is a later specification.
- The scanner's own traffic could carry a mark chosen by the organisation (a header). That would be stronger evidence
  and is left to a later specification: it asks the application's team to change their workflow.
- **An accepted limit: a lone attacker inside the run's minutes.** When the organisation's scan is not seen at all
  (its traffic did not reach the logs) and one attacker alone makes requests that fall inside the minutes of a run
  that counts, from one address, with no server error, against the named application, that attacker gets the words.
  The alert still goes out, at once and at its level, it says "probable", and it lists what was tried.
- **An accepted limit: whoever can push to the main branch can start a run that counts.** They can also change the
  release itself. Protecting the main branch is the organisation's, not the watch's.
