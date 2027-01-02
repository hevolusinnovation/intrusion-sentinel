# Tasks: Who may open the page is set in one place, and a row of Azure opens a detail

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [research.md](./research.md), [data-model.md](./data-model.md),
[quickstart.md](./quickstart.md), contracts: [page-command.md](./contracts/page-command.md),
[check-lines.md](./contracts/check-lines.md), [refusal.md](./contracts/refusal.md),
[place-detail.md](./contracts/place-detail.md), [setup-firewall.md](./contracts/setup-firewall.md)

**The essential version**, as the owner chose it on 2027-01-01: no timer, no count from the log, no new route.
FR-020, FR-021, FR-022 and AC-013 are left for later and have no task.

**Tests**: in each phase `test-writer` writes the tests first and they are seen to fail. Whoever writes the code does
not write or change its tests. Each abuse case is in one test task, named there (FR-032).

**For every task**: no host outside this machine is contacted; nothing is run against Azure; `az`, `curl`, `nginx`
and `systemctl` are stand-ins in the tests; examples use RFC 5737 addresses and invented names; no real organisation
is named.

## Phase 1: Setup

- [X] T001 Reconcile with the fix (release 0.22.1, commit "fix: an update keeps who may open the monitoring page", on
  this branch): the place and the format where the list is kept. Read `deploy/linux/dashboard.sh`,
  `deploy/linux/install.sh`, `deploy/package.sh` and the fix's tests, and check each fact of
  [research.md](./research.md), "The fix of release 0.22.1". Done on 2027-01-01: what differed is in
  `specs/019-page-access/plan.md`, "Reconciled with the fix", with the existing tests that this feature changes on
  purpose; `research.md`, `data-model.md`, the contracts, `quickstart.md` and the tasks below were corrected. One
  point is for a person: the wording of AC-011 and FR-017 (point 7 there)

## Phase 2: Foundational

**Blocks every story: one library for the list, and a site that includes the list instead of holding it.**

- [X] T002 `test-writer` writes the failing tests of this phase, and changes on purpose the existing tests that the
  plan names for T002 in "Reconciled with the fix" (no other existing test is changed, and none is loosened). New
  `tests/IntrusionSentinel.Core.Tests/Page/PageNetworkScriptTests.cs`: sourcing `deploy/linux/page-network.sh`
  prints nothing, writes nothing, reads no file and runs no command (it defines functions, `PAGE_NETWORK` and
  `DASHBOARD_FIRST_ALLOW`); `page_network_render <entries>` writes `allow.conf` and `listed.conf` from the list it
  is given, with the machine itself first and once (FR-018), the kept file named in the first line, `allow all;`
  for a kept `all`, and `listed.conf` without the machine itself and without `all`; `page_network_restore` puts the
  two files of before back, byte for byte, and `page_network_commit` leaves nothing beside them; `package.sh`
  packs the library and `install.sh` sources it on the line before `dashboard.sh` and installs it. **AC-011**, as
  the fix decides it: with a kept file that holds a line that cannot be read, a setting written twice or a word that
  is not an address, the installer stops and the two nginx files are byte for byte the same; with no kept file and
  a site of this version the list is the initial one. In
  `tests/IntrusionSentinel.Core.Tests/Page/PageScriptTests.cs` and
  `tests/IntrusionSentinel.Core.Tests/DashboardScriptTests.cs`: the site has, in this order, the include of
  `/run/sentinel-page/cloud*.conf`, the include of `allow.conf`, `deny all;`, and no `allow` line of its own; when
  the stand-in `nginx -t` fails the site is removed as today and the two nginx files of before are put back; a run
  that succeeds leaves the two files and the kept file with the same list. In `DashboardScriptTests.cs` and
  `tests/IntrusionSentinel.Core.Tests/McpSiteScriptTests.cs`: the helpers that take `valid_ipv4` and `valid_ipv6`
  from the text of `install.sh` take them from the library
- [X] T003 Create `deploy/linux/page-network.sh`, functions and two fixed values only: move `valid_ipv4` and
  `valid_ipv6` from `deploy/linux/install.sh`, and `dashboard_network_read`, `dashboard_network_save`,
  `dashboard_network_valid`, `dashboard_network_bad_line`, `dashboard_words`, `PAGE_NETWORK` and
  `DASHBOARD_FIRST_ALLOW` from `deploy/linux/dashboard.sh`, each as it is; `dashboard_network_check` and
  `dashboard_network_say` stay in `dashboard.sh`. `deploy/linux/install.sh` sources it on the line before
  `dashboard.sh` (which calls the functions while it is sourced); `source_problem` in `install.sh` goes on using
  the two address functions; `deploy/package.sh` packs it; `deploy/linux/install.sh` installs it as
  `/usr/local/lib/intrusion-sentinel/page-network.sh`, mode 0644, beside the line that installs `xrc-page` (also
  with `--no-dashboard`), and records it with `managed_record`. Search every script and test that calls the moved
  functions (`grep -rn 'valid_ipv4\|valid_ipv6\|dashboard_network\|dashboard_words' deploy tests lab`). The tests
  are `test-writer`'s, changed in T002: this task changes none
- [X] T004 In `deploy/linux/page-network.sh` add `page_network_render <entries>`, `page_network_restore` and
  `page_network_commit`, with the rules of `data-model.md`, "The two nginx files" and "The kept list" (the machine
  itself once and first, a kept `all`): written to temporary files beside them, moved into place, the files of
  before kept aside until one of the other two is called. The functions do not read the kept file and do not run
  `nginx -t`: the caller does
- [X] T005 In `deploy/linux/dashboard.sh` write the site with the three lines of plan decision 4 in place of the
  `allow` lines; in `dashboard_setup` call `page_network_render "$DASHBOARD_ALLOW"` before `nginx -t`, call
  `page_network_restore` where nginx refuses (the site is removed as today) and `page_network_commit` where it
  accepts, before the kept file is saved as today. Keep as they are: the three lines that
  `The_reason_nginx_gives_is_read_before_the_site_is_removed` pins, the order "adoption saved, site written,
  `nginx -t`, kept file saved", and the fix's adoption of the `allow` lines of a site of before this version
  (`dashboard_site_allow` reads the site in use up to `deny all;`; a site of this version gives it nothing)
- [X] T006 Run the `quality-gate` skill with the path `specs/019-page-access`

**Checkpoint**: a plain run of the installer gives the same access as before, from the same kept file, and the
machine itself is always let in.

## Phase 3: User Story 1 - On Azure, the rule in the network security group is all a person writes (P1)

**Goal**: on a machine the guided setup set up, the cloud firewall decides, bound to that machine, with no step on it
and nothing periodic.

**Independent test**: quickstart, step 2.

- [X] T007 [US1] `test-writer` writes the failing tests of this story. New
  `tests/IntrusionSentinel.Core.Tests/Page/PageFirewallTests.cs`: each verdict of plan decision 7, two groups, a
  rule that cannot be parsed, the default rules, the virtual network (FR-006, FR-008). New
  `tests/IntrusionSentinel.Core.Tests/Page/PageLockScriptTests.cs`: `xrc-page lock`, `lock azure`, `lock machine`,
  `lock verify` and every refusal of [contracts/page-command.md](./contracts/page-command.md), the hand command
  with a password among them; the refusal of `allow` where the cloud firewall decides (FR-013); the installer keeps
  the mode and says so, and never turns it on (FR-003); ten runs of the installer in a row leave the marker, the
  record and the kept file the same (SC-002); `xrc-check` says the lock first, also with `--quiet`, and as a part
  that is off when the mode is not in force; the unit runs once, before nginx, and the package holds no timer for
  it; **AC-001**, **AC-002**, **AC-005** (the jail and the address for the count of wrong passwords are as before
  where the cloud firewall decides: FR-002), with the tests named in the plan. In
  `tests/IntrusionSentinel.Core.Tests/Cloud/AzureSetupScriptTests.cs`: each row and each text of
  [contracts/setup-firewall.md](./contracts/setup-firewall.md), a later run that gives the decision back, no
  question asked, no call of `az` that writes; **AC-004**, **AC-006**, **AC-009**. The existing test
  `The_script_never_tells_a_person_to_run_a_command_while_it_works` is not changed and must pass with the new step.
  In `tests/IntrusionSentinel.Core.Tests/Cloud/SentinelVmTemplateTests.cs`: the template has no rule and no
  parameter for port 8471. New `tests/IntrusionSentinel.Core.Tests/Page/PageAccessBoundaryTests.cs`: **AC-007**,
  **AC-008** (FR-009, FR-030): no MCP tool, action, fix of the catalogue or route of the server names the list or
  the lock. In `tests/IntrusionSentinel.Core.Tests/DashboardScriptTests.cs`, the three low findings that the review
  of the foundational phase left for this story, about the warning after a kept file that could not be saved: a
  kept word or a kept port that is not valid gives "stops", not "has the list kept in the file"; when the port of the
  next update differs from the port of this run the warning names it and `DASHBOARD_PORT`, also with no kept file;
  a kept file whose line that cannot be read is not the first gives that line number
- [X] T008 [P] [US1] Add `src/IntrusionSentinel.Core/Page/PageFirewall.cs`, pure: the rules of one or two network
  security groups and a port give `PageFirewallReading.verdict`, `.groups`, `.sources`, `.network` of
  `data-model.md`, and the sources that can be shown. Check the rules of [research.md](./research.md), "Reading the
  network security groups", against Microsoft's documentation if a person gives it; do not fetch it
- [X] T009 [US1] In `src/IntrusionSentinel.Server/Page/PageCommand.cs` add `page firewall --rules <file> --port <n>`
  with the output of [contracts/page-command.md](./contracts/page-command.md), "The program behind it"
- [X] T010 [US1] In `deploy/linux/xrc-page` add `lock`, `lock azure`, `lock machine` and `lock verify`, and the
  sub-command `allow` with only its refusal where the cloud firewall decides: the record `PageLock.lock`,
  `.machine`, `.set`, `.by`, the marker and its states, and `PageFirewallReading.at`, `.verdict`, `.groups`,
  `.sources`, `.network`, `.port` of `data-model.md`; the proof of plan decision 2 and the three tries of decision 3
  (FR-004, FR-005, FR-009); the hand command refused with the password sign-in; the texts of the contract. The
  script sources `/usr/local/lib/intrusion-sentinel/page-network.sh`. The path of the hardware record and the
  folder in `/run` are plain variables at the top of the script, never read from the environment: a test runs a copy
  of the script with those paths replaced in its text, as `DashboardScriptTests` does for `/etc/` (the script asks
  for root and ends with the choice of the sub-command, so it cannot be sourced). T007 also changes on purpose the
  existing test that pins the lines of the usage
- [X] T011 [US1] Add `deploy/linux/sentinel-page-lock.service`: one run at boot, before `nginx.service`, of
  `xrc-page lock verify`. No timer. `deploy/package.sh` packs it; in `deploy/linux/install.sh` install, record and
  enable it only when the page is installed, run `xrc-page lock verify` after the site is written, print one line
  that the mode is kept, never turn the mode on, and on a machine whose hardware record names Azure with no
  `PageLock` print the one line that the guided setup, from the workstation, makes the rule in Azure the one place
- [X] T041 [US1] In `deploy/linux/dashboard.sh`, `dashboard_network_unsaved`: before it chooses its sentence it
  checks the kept words with `dashboard_network_valid` and the kept port with the rule of
  `dashboard_network_check`, and says that the next update stops on that value; it names the port that the next
  update will use when it differs from this run's, and asks for `DASHBOARD_PORT` too. Write the texts in
  [contracts/page-command.md](./contracts/page-command.md)
- [X] T012 [US1] In `deploy/linux/xrc-page`, `entra off` where the cloud firewall decides: plan decision 13 and the
  text of the contract
- [X] T013 [US1] In `deploy/azure/setup.sh` add the step "Who may open the page" of
  [contracts/setup-firewall.md](./contracts/setup-firewall.md): the reads, the checks of every identifier before it
  is an argument, the rules sent encoded, the verdict read back against the fixed words, the table, the texts, and
  no line that names a command for a person to run (FR-001, FR-003, FR-006, FR-007, FR-008, FR-010, FR-011)
- [X] T014 [US1] In `deploy/linux/xrc-check` print, first in the part about the page and also with `--quiet`, the
  line `lock`, or `OFF` with its fix when the cloud firewall was chosen and is not in force, from
  `xrc-page lock --check` (FR-005, FR-019). Search every script that reads the output of `xrc-check`
  (`grep -rn 'xrc-check' deploy tests lab`), `deploy/azure/setup.sh` among them, and keep it working
- [X] T015 [US1] Run the `quality-gate` skill with the path `specs/019-page-access`
- [X] T042 [US1] Close the five low findings of the last review of this story, with their tests first
  (`deploy/azure/setup.sh`, `tests/IntrusionSentinel.Core.Tests/Cloud/AzureSetupScriptTests.cs`,
  `tests/IntrusionSentinel.Core.Tests/Page/PageLockScriptTests.cs`, `contracts/setup-firewall.md`): after the reason
  `password` the NOTE says `turn the Microsoft Entra ID sign-in on`, not `keep`; the reason `person` drops the NOTE
  only with the state `list`; the `person` test uses the verdict `everyone` and asserts on the whole output that no
  NOTE is there (the NOTE goes to standard error, which the step text does not hold), and the NOTE theory gains the
  rows `refused` over `cloud` and `person` over `pending`; the row `none`/`write` of the pending theory, which the
  machine cannot produce, is removed; the comment of the machine-side test of FR-006 says that it checks the
  machine's half only. Done with the next change to these files, and reviewed with it

**Checkpoint**: the tests of T007 pass. The MVP ends here.

## Phase 4: User Story 2 - On a standalone server, one command for the machine's list (P2)

**Goal**: `xrc-page allow add|remove|list` changes the kept list and applies it at once.

**Independent test**: quickstart, step 3.

- [X] T016 [US2] `test-writer` writes the failing tests of this story. New
  `tests/IntrusionSentinel.Core.Tests/Page/PageAllowScriptTests.cs`: add, remove and list with the outputs of
  [contracts/page-command.md](./contracts/page-command.md) (FR-012, FR-015, FR-018); the port of the kept file is
  the same after a change; `remove all`; the page not installed; the container's line; a kept file with a line that
  cannot be read or a setting written twice changes nothing and names the line; when the stand-in `nginx -t` or the
  write of the kept file fails, the kept file and the two nginx files are as before; **AC-010**, a theory with every
  form it names and `PageList.entry` of `data-model.md`: the kept file and the two nginx files are byte for byte the
  same after each. In `tests/IntrusionSentinel.Core.Tests/DashboardScriptTests.cs`: with no list given the
  installer reads the kept one and says "kept in" (the fix's line, already pinned by
  `The_first_update_carries_the_addresses_and_port_of_the_old_site_to_the_file`, which also pins FR-017 and is not
  changed); with a list given it says "replaced" (FR-016); `DASHBOARD_ALLOW=all` and a network that means everyone
  stop the installer with exit code 2 before anything changes, `DASHBOARD_ALLOW=default` and the entries of the
  initial list do not; a kept `all` that is not given again, and `allow all` adopted from a site of before, stay in
  force and are said (FR-014). **Changed on purpose here** (plan, "Reconciled with the fix"):
  `A_list_that_lets_every_address_or_nearly_in_is_warned_about` and the first row of
  `A_word_that_is_not_an_address_or_a_port_out_of_range_stops_the_install`, which pin that release 0.22.1 accepts
  `all` when given
- [X] T017 [US2] In `deploy/linux/xrc-page` complete `allow add`, `allow remove` and `allow list`: the kept file
  refused whole when `dashboard_network_bad_line` or `dashboard_network_valid` refuses it; `PageList.entry` of
  `data-model.md` for what a person gives; then `page_network_render`, `nginx -t`, `dashboard_network_save` with
  the new list and the port read from the file, a reload of nginx; a step that fails calls `page_network_restore`
  and leaves the kept file as it was (FR-014, FR-015). One lock (`flock`, as `xrc-egress` does), held from the
  render to the commit or the restore, is taken by the installer (`deploy/linux/dashboard.sh`) and by the command: two
  runs at once share the `.before` names, and could both put back and leave no `allow.conf`. With a test of it
- [X] T018 [US2] In `deploy/linux/dashboard.sh` and `deploy/linux/page-network.sh`: in `dashboard_network_check`,
  `PageList.entry` of `data-model.md` for a list given to the installer (`DASHBOARD_FROM` is `given`), with the text
  of the contract, and a kept `all` left in force; in `dashboard_network_say` the line "replaced" for a list given,
  the fix's line "kept in" unchanged for the rest, and the line of a kept `all` after the fix's warning; in
  `dashboard_network_save` the comment of the file names the command beside the installer. In
  `deploy/docker/files/usr/local/sbin/xrc-docker-start` leave the mark that the list comes from the container's
  settings when they give one, which `xrc-page allow` reads
- [X] T019 [US2] Run the `quality-gate` skill with the path `specs/019-page-access`
- [X] T043 [US2] Close the low findings of the review of this story, with their tests first (`deploy/linux/xrc-page`,
  `deploy/linux/page-network.sh`, `deploy/linux/dashboard.sh`, `contracts/page-command.md`): `apply_list` writes the
  pending mark before the render and clears it after a confirmed reload or a full restore, and a run of `allow` that
  changes nothing applies the kept list when `allow.conf` differs from it (correct the limit of `plan.md` about a run
  that ends before `nginx -t`); when nginx refuses the list the message gives its last `[emerg]` line, or the last
  line when there is none (contract and stand-in corrected); a lock file that cannot be opened has a sentence of its
  own, not "another run is changing the list"; `dashboard_network_reread` reads the three `DASHBOARD_LISTED_*` values
  again, so that an address removed with `xrc-page allow remove` during the install is not named in the "taken out"
  warning; `allow list` over a damaged kept file with no `allow.conf` ends with exit 1 and no raw error of `sed`.
  Done with the next change to these files, and reviewed with it
- [X] T044 [US2] Before the release, with its tests first and its own review: on a machine whose site is of release
  0.22.x (no include of `/run/sentinel-page/cloud*.conf`) `xrc-page lock azure` answers that the firewall of Azure
  decides, and `lock`, `lock --check`, `lock verify` and `lock state` say it is in force, while nginx applies the
  inline list (nothing opens: access is narrower than said). In `deploy/linux/xrc-page` one helper chooses the site in
  use and checks its includes, for `allow` and for the lock; `lock azure` refuses before its first write, with a
  `reason` word of its own that `contracts/page-command.md` and `deploy/azure/setup.sh` know, and the setup names the
  installer as the remedy; the status lines do not say "in force" on such a site; `page_port` reads the site in use
  (a file of its own in `sites-enabled` first). With the rows the refusal theory of `PageAllowScriptTests.cs` lacks:
  an include with a trailing comment (accepted), one with double spacing (refused), and no call of `flock` on a refusal

## Phase 5: User Story 3 - A row of the attempts on Azure opens a detail (P2)

**Goal**: a click or a key on a row opens a detail made of what the page already has.

**Independent test**: quickstart, step 4.

- [X] T020 [US3] `test-writer` writes the failing tests of this story. In
  `tests/IntrusionSentinel.Core.Tests/PageI18nTests.cs`: every key of the detail is in both languages; each rule of
  `CloudPlaces` has words in `azDo` and no other rule has (FR-027); the rows carry `tabindex` and `role`, the detail
  `role="dialog"`, and Escape closes it (FR-029); the detail is built only from `last.azure` and the page makes no
  new request for it (FR-026, FR-029); a missing fact writes no label (FR-024, FR-025, FR-028). In
  `tests/IntrusionSentinel.Core.Tests/Cloud/CloudPlacesTests.cs`: the public view gives a viewer's detail nothing
  more. **AC-015**, with the two tests named in the plan
- [X] T021 [US3] In `src/IntrusionSentinel.Server/wwwroot/index.html`: the rows of `drawAzure` open the detail, with
  the lines, the key of the place and the behaviour of [contracts/place-detail.md](./contracts/place-detail.md)
  (FR-024 to FR-026, FR-028, FR-029)
- [X] T022 [US3] In `src/IntrusionSentinel.Server/wwwroot/index.html`: the words of the detail and of `azDo` in
  Italian and English, as the contract has them (FR-027)
- [X] T023 [US3] Run the `quality-gate` skill with the path `specs/019-page-access`
- [X] T045 [US3] Close the low findings of the review of this story, with their tests first
  (`src/IntrusionSentinel.Server/wwwroot/index.html`): when the place of an open detail is not found, the note says
  that it is out of the period only if a watch of its name is there and answered, otherwise that the watch does not
  answer (a watch whose file is missing is listed under its folder's name; two watches can share a name); the redraw
  of the rows every 30 seconds gives the focus back to the row that had it, found by the key of its place; Tab does
  not leave the open detail, which says `aria-modal`. The test
  `Opening_a_row_does_not_draw_the_first_place_that_shares_its_key` also requires that the lookup checks the identity
  of the place it was given (without it two places with the same key and first time both open as the first). Limits that stay: the page's half of AC-015 is proven by
  patterns over its text, not by running it; the text selected in an open detail is lost at each refresh. Done with
  the next change to this file, and reviewed with it

## Phase 6: User Story 4 - The machine says which lock decides (P2)

**Goal**: after the lock, the check says what the setup read and when, how people sign in, and what the list holds.

**Independent test**: quickstart, step 5.

- [X] T024 [US4] `test-writer` writes the failing tests of this story. New
  `tests/IntrusionSentinel.Core.Tests/Page/PageCheckScriptTests.cs`: every line of
  [contracts/check-lines.md](./contracts/check-lines.md) from the record, the marker, the reading and the sign-in
  (FR-019): the advice with a password; the count of entries beyond the default; a kept `all` said first; the note
  on a machine of Azure where nobody chose; a mode turned on by hand says, also with `--quiet`, that the firewall
  was never read; an `OFF` line adds to the count and to the exit code. **AC-003**, **AC-014**, with the tests
  named in the plan
- [X] T025 [US4] In `deploy/linux/xrc-page` complete `lock --check`: the reading parsed with the rules of
  `data-model.md` (`PageFirewallReading.at`, `.verdict`, `.groups`, `.sources`, `.network`, `.port`) and every
  line of the contract
- [X] T026 [US4] In `deploy/linux/xrc-check` print every line `xrc-page lock --check` gives, `note` lines hidden by
  `--quiet`, and count each `OFF`
- [X] T027 [US4] Run the `quality-gate` skill with the path `specs/019-page-access`
- [X] T046 [US4] Close the low findings of the review of this story, with their tests first (`deploy/linux/xrc-page`,
  `contracts/check-lines.md`): a kept file whose port the next update refuses is said as a part that is off, by
  `list_check` and not by `kept_read` (`xrc-page allow` does not change); the note about Azure is not printed in a
  container, as the installer's is not, with a container row in its test; one function reads the file of the
  reading, for the check and for `entra off`, which gives the decision back unless the whole reading fits and its
  verdict is `closed`, `some` or `wide`. Done with the next change to this file, and reviewed with it
- [X] T047 [US4] Before the release, with its tests first and its own review (findings F1 to F5 of the follow-up review
  of this story, in `deploy/linux/xrc-page`, `deploy/azure/setup.sh`, `contracts/check-lines.md`,
  `contracts/page-command.md`): the check and the setup's state script call the site "of an older version" only when
  no uncommented include names `sentinel-dashboard/allow` (never a match of the folder alone: every site of release
  0.22.x includes `sentinel-dashboard/key.conf`), so a site of this version whose include of `allow.conf` was
  rewritten by hand still has its kept list rated and "LETS EVERYONE IN" said; there the warning names the installer
  with `DASHBOARD_ALLOW`, since `xrc-page allow` keeps its exact match and refuses; the `OldSite` fixture of
  `PageCheckScriptTests.cs` gains the include of `key.conf`. On a site of an older version, a kept word that lets
  everyone in is said as what the next install would apply. When `entra off` has removed a marker and nginx does not
  confirm the change, the sentence says that nginx has not confirmed it (`sudo nginx -t`, then `entra off` again),
  not that the marker could not be taken away; the exit stays 1. The fixture of `PageStateOnAMachine` in
  `AzureSetupScriptTests.cs` has the include and one entry beyond the default, and expects `extra 1`. The text below
  the state table of `contracts/page-command.md` says when the marker counts as absent as the code now does

## Phase 7: User Story 5 - A refused address is told which lock is closed (P3)

**Goal**: the list's refusal is a fixed text with the address of the connection and the command.

**Independent test**: quickstart, step 6.

- [X] T028 [US5] `test-writer` writes the failing tests of this story, in
  `tests/IntrusionSentinel.Core.Tests/Page/PageScriptTests.cs`: the text of
  [contracts/refusal.md](./contracts/refusal.md) in the site, in both languages; the plain 403 where the cloud
  firewall decides and for an address that is in the list; the service's own 403 is not replaced (FR-023);
  **AC-012**: `$remote_addr` is the only variable of the refusal
- [X] T029 [US5] In `deploy/linux/dashboard.sh` add the `geo` table, `error_page 403` and the location of
  [contracts/refusal.md](./contracts/refusal.md); in `deploy/linux/xrc-page`, `lock verify` writes the marker with
  `set $sentinel_page_open 1;`
- [X] T030 [US5] Run the `quality-gate` skill with the path `specs/019-page-access`
- [X] T048 [US5] Before the release, with its tests first, reviewed with the last review of the feature (findings L1
  to L5 of the review of the last round; L1 and L2 are regressions of it). **L1**: no pattern decides whether a
  warning is given. In `list_check` of `deploy/linux/xrc-page` the site's own `allow` lines and the kept words are
  always rated; the ordinary line with the count is printed only when the site has the include of `allow.conf`
  exactly as the installer writes it; otherwise one sentence true in every case (the site does not include the list
  as this version writes it, an older version or a line changed by hand: the installer writes it again), and a kept
  word that lets everyone in is said with "LETS EVERYONE IN" as in force if the site includes the list and applied by
  the next install; `site_names_list` and the split between "older" and "by hand" go away; the state script of
  `deploy/azure/setup.sh` counts `allow.conf` when the file exists and sends `extra 0` otherwise, with no match on
  the site; `contracts/check-lines.md` and the tests that pin the two old wordings change on purpose. **L2**: for
  `add` and `remove`, `allow_command` takes the list's lock before it reads the state, so a second run waits for the
  first and does not read its mark as a fault. **L3**: the catch-all location of the site passes the access check
  before its 404 (`try_files` ending in `=404`), so a refused address reads the refusal on an unknown path too; a
  direct request for the refusal's own location stays 404, said in `contracts/refusal.md`. **L4**: after a render
  that could not put back the files of before, neither the command nor the installer says that nothing changed: they
  say that `allow.conf` may hold the new list. **L5**: the Tab handler of the open detail gives the focus back to
  its close button

## Phase 8: Documentation and convergence

- [X] T031 [P] `docs/install.md`, "Open the page from another network": open it with the table of the
  specification; replace "two locks must let that address in" with the two cases; the command for the standalone
  list in place of "edit that file and run `sudo ./install.sh` again", which the fix wrote (editing the file stays
  as the second way); in the table "what the browser says", which is there, the row `403 Forbidden` becomes the
  text of the refusal (a timeout is the firewall, the text is the machine's list) (FR-031, US5 scenario 4)
- [X] T032 [P] `docs/azure/architecture.md` (the rule "Two locks, never one" and the row of the page in the table of
  the doors), `docs/azure/platform.md` (the sentence "The page's own list is kept in … it need
  not be given again", which the fix wrote: on Azure the list is not the place) and
  `docs/azure/machine.md`: the table of the specification; the lock that decides; what is lost with the cloud
  firewall; that between two runs of the setup nothing on the machine notices a rule opened in Azure; that whoever
  may change the network security group decides alone, and an alert of Azure on its changes is advised; that the
  virtual network is let in; that the template has no rule for the page's port and removes one written by hand if
  it is deployed again; that on Azure the guided setup is the way to update, and a machine updated with the
  installer keeps the machine's list until the setup runs; how to go back to two locks and back again
  (`sudo xrc-page lock machine`, and to return: `sudo xrc-page lock machine --by setup`, then the guided setup); that if the
  page is closed after a restart, a restart from the portal or a run of the setup puts it right
- [X] T033 [P] `docs/reference.md`: `xrc-page allow` and `xrc-page lock`, the files of `data-model.md`, the lines of
  the check, the refusal, the detail of a row, the three tries at a boot, and what is left for later. The rows
  the fix wrote for `DASHBOARD_ALLOW`, `DASHBOARD_PORT` and `/etc/intrusion-sentinel/page-network.env` (the tables
  of the settings and of the files) name the command, the two nginx files and that the machine itself is always let
  in
- [X] T034 [P] `deploy/linux/install.env.example` and `deploy/docker/server.env.example`: the comment of
  `DASHBOARD_ALLOW` says the two cases, the command, and that `all` is not accepted
- [X] T035 Tell the change of `all`: in `CHANGELOG.md` under Unreleased, "Changed", that `DASHBOARD_ALLOW=all` and a
  network that means everyone, which release 0.22.1 accepted with a warning, now stop the installer, and the start
  of a container whose settings give them, what a kept `all` does, and what to write instead; that the machine
  itself is now always let in, also by a list given without it; the same in `docs/install.md` and `docs/reference.md` where
  `DASHBOARD_ALLOW` is described
- [X] T036 `CHANGELOG.md`, under Unreleased: the change of who decides on Azure first, then the command, the check,
  the refusal, the detail
- [X] T037 Add to `.claude/review-context.md` what a reviewer cannot learn from the code: `/run` is where "in force"
  lives; the reading is never the present; nothing of this feature may run periodically. It is Markdown that
  instructs the agents: the gate reviews it as code
- [ ] T038 When specification 018 is on `main`: take the name and the values of its verdict for a place, and add the
  line and its words in both languages to `src/IntrusionSentinel.Server/wwwroot/index.html` and a test to
  `tests/IntrusionSentinel.Core.Tests/PageI18nTests.cs`. Until then the detail has no such line. **Checked on
  2027-01-02, with specification 018 merged from `main`**: the answer of the places (`CloudPlaceView`) carries no
  verdict of the release scan (018 says it in the alert, the report and `intrusion_cloud_alerts`, not on a place), so
  FR-028 has nothing to show and the detail stays without the line. Putting the verdict on a place is a change of
  018, left to its own redesign: this task stays open for it
- [ ] T039 Not done by an agent: a person follows step 7 of [quickstart.md](./quickstart.md) on a machine of their
  own, and writes the result in `specs/019-page-access/quickstart.md`
- [X] T040 Run `/speckit-converge` on `specs/019-page-access`, then the `quality-gate` skill with the path
  `specs/019-page-access` for what it added

## Dependencies

- T001 before everything. Phase 2 before every story.
- US1 needs Phase 2. US2 needs Phase 2 and T010 (the sub-command `allow` exists, with its refusal).
- US3 needs nothing of the others: it can start after T001.
- US4 needs T010 and T014. US5 needs Phase 2 and T010.
- T002 before T003, T004 and T005: it holds the changes on purpose to the existing tests, which the tasks that
  write code may not touch. T003 before T004 before T005.
- T012, T017, T025 and T029 change `deploy/linux/xrc-page` after T010; T014 and T026 change
  `deploy/linux/xrc-check`; T021 and T022 change `src/IntrusionSentinel.Server/wwwroot/index.html`: one at a time.

## Parallel

- T008 beside T010: different files.
- US3 (T020 to T023) beside US1, by another agent, in another worktree.
- T031 to T034: four documents.

## Strategy

US1 alone is the owner's question, and it already says which lock decides: stop after T015 and show it. US2 gives
the standalone server its command. US3 is independent. US4 adds what the setup read, with its date. US5 is last.

## Phase 9: Convergence

Found by `/speckit-converge` on 2027-01-02, with `main` merged in. Nothing of the requirements, scenarios, decisions
or abuse cases is missing from the code; what follows is wording, documents and one decision to record.

- [X] T049 Record, for the owner to accept, the one exception to "the guided setup names no command for a person": for a page's site that does not read the choice (reason `site`) it names the installer, `sudo ./install.sh`; and make `The_script_never_tells_a_person_to_run_a_command_while_it_works` in `tests/IntrusionSentinel.Core.Tests/Cloud/AzureSetupScriptTests.cs` pin that this is the only command the setup names per plan decision 9 and "Decided by the owner" 5 (contradicts). **Found while doing it**: the decision is about the step "Who may open the page" (`contracts/setup-firewall.md`: "here or anywhere in this step"); other steps of the setup name commands that earlier specifications wrote on purpose (`sudo xrc-check`, `sudo xrc-alerts test`, the `azure` advice), so the test of the whole script stays as it was and the new test `The_step_who_may_open_the_page_names_no_command_but_the_installer_of_an_older_site` pins the step. The owner's acceptance of the exception is asked in the report
- [X] T050 Rewrite the part of `docs/reference.md` about the lines of the check from `contracts/check-lines.md` as T048 left it (a site that does not include the list as this version writes it: no count, no `xrc-page allow`; the site's own lines; a kept wide network; the kept word in force or applied by the next install; every address reaches the sign-in) per FR-031 and Constitution VI (partial)
- [X] T051 Add to `docs/reference.md` the two refusals of `xrc-page allow` it lacks (a site without the exact include; the states `pending` and `open`), `lock machine --for-setup` in the table of the commands, and the files `page-network.lock` and `page-network.container` in the table of the files per FR-031 and `contracts/page-command.md` (partial)
- [X] T052 Say in `deploy/linux/xrc-page` (`OLD_SITE`, the refusals of `lock azure` and of `allow`) and in `deploy/azure/setup.sh` (the reason `site`) what the check says since T048, "an older version, or a line changed by hand", in place of "is of an older version" as a fact, with `contracts/page-command.md` and `contracts/setup-firewall.md`, and their tests first per T048 L1 (partial)
- [X] T053 Decide that a machine is a container in `deploy/linux/install.sh`, for its note about Azure, with the same three tests as `in_container` of `deploy/linux/xrc-page`, with a test per `contracts/check-lines.md` (partial)
- [X] T054 Add to `contracts/page-command.md`, under `xrc-page entra off`, the sentence the code prints when the marker cannot be taken away, and put the "not current" note of the detail first in the table of `contracts/place-detail.md`, as the page draws it per `contracts/page-command.md` and `contracts/place-detail.md` (unrequested, partial)
- [X] T055 Reword `README.md` ("The page does not open, or says `403 Forbidden`?") to the timeout and the refusal's text, and the sentence of `docs/reference.md` about the verdict of the release scan to the real reason (the answer of the places carries none) per FR-031 and T038 (partial)
- [X] T056 Note, without editing the delivered `spec.md`: AC-011 has a garbled sentence and plan "Reconciled with the fix" point 7 quotes wordings of AC-011 and FR-017 the specification no longer has; US5 scenario 1 and FR-023 say "any path", and a direct request for the refusal's own location is a 404; FR-003 and US1 scenario 4 say a machine set up earlier gets the mode at its next run, and on a site that does not read the choice it gets it after the installer; the Assumptions say specification 018 is not delivered, and it is. A change of these belongs to a specification that follows this one per `specs/` is a history (contradicts)
- [X] T057 Before the release, with its tests first and a review of what it changes (the last review of the feature, findings M1 and L1n to L4n). **M1**: the check describes the kept file, not `allow.conf`, the file nginx reads: after a kept `all` is taken out of the kept file by hand and the installer is not run, it gives the ordinary line while nginx lets everyone in. In `list_check` of `deploy/linux/xrc-page`, with a site in use and the exact include, in the three states: the `allow` lines of `allow.conf` are rated whether or not the kept file can be read (a word already said from the kept list is not said twice); when the kept file can be read and `allow.conf` does not say the same list, that is said as a part that is off with its fix, and the ordinary line is withheld; `allow list` and `lock machine` say the difference too; the fixtures of `PageCheckScriptTests.cs` and `PageLockScriptTests.cs` write both files from one list. **L1n, L3n**: after a reload that is not confirmed, or a list nginx refuses, when the files of before could not be put back, nothing says that they were or that the list of before is in force without saying that `allow.conf` may hold the new list. **L2n**: that advice ends with running the command again after `lock verify`. **L4n**: `allow add|remove` judges the site again under the lock per FR-014, `contracts/check-lines.md` and `.claude/review-context.md` "Healthy never hides a gap" (partial)
