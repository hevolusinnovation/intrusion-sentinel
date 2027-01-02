# Implementation Plan: Who may open the page is set in one place, and a row of Azure opens a detail

**Branch**: `019-page-access` | **Date**: 2027-01-01 | **Spec**: [spec.md](./spec.md)

**Documents**: [research.md](./research.md), [data-model.md](./data-model.md), [quickstart.md](./quickstart.md),
contracts: [the command](./contracts/page-command.md), [the check](./contracts/check-lines.md),
[the refusal](./contracts/refusal.md), [the detail of a row](./contracts/place-detail.md),
[the guided setup and the firewall](./contracts/setup-firewall.md)

**This is the essential version** the owner chose on 2027-01-01 after reading the first plan: less on the machine.
What he took out is under "Left for later". His answers are under "Decided by the owner".

## Summary

On a machine of Azure set up by the guided setup, the network security group decides who reaches the page's sign-in.
The setup sets it once. The machine keeps a small record of that choice, bound to its Azure identifier, and checks
the identifier **at every boot and at every update, and at no other time**: nothing runs periodically. The guided
setup reads the network security groups with the person's sign-in, changes no rule, and refuses the mode when the
port is open to everyone while people sign in with a password.

On a standalone server, `xrc-page allow add|remove|list` changes the list that the fix of release 0.22.1 keeps in
`/etc/intrusion-sentinel/page-network.env`, and applies it without the installer.

The check says first which lock decides, and what the setup last read, with its date. An address refused by the
machine's list gets a fixed text. A row of the attempts on Azure opens a detail made of what the page already holds.

## Technical Context

**Language/Version**: bash for the installer, the command, the check and the guided setup; C# on .NET 10 for one pure
class; the page's own JavaScript; nginx configuration | **Dependencies**: none new. nginx's `geo` module, which is
part of every standard build | **Storage**: two small files on the machine ([data-model.md](./data-model.md)); one
marker in `/run`; the list stays in the file of the fix | **Testing**: xUnit; the bash scripts run with stand-in
commands (`curl`, `nginx`, `systemctl`, `az`), as `DashboardScriptTests`, `McpSiteScriptTests` and
`AzureSetupScriptTests` do (a copy of the script whose `/etc/` is a temporary folder; `xrc-page` is only read as text
by the tests of today, and is run in the same way from this feature on); the page by its text, as `PageI18nTests`
does | **Target**: Debian and Ubuntu with systemd; the container keeps
the machine's list only | **Constraints**: no MCP tool added or changed; no route added; no new role for the
machine's identity; the machine never reads the network security group; the guided setup changes no rule and names
no command for a person to run; nothing periodic; nothing about who may open the page is kept in two places

## What is added to the machine, all of it

| What | Why it cannot be less |
|---|---|
| One record, `/etc/intrusion-sentinel/page-lock` | The choice must outlive a boot |
| One dated reading, `/etc/intrusion-sentinel/page-firewall.reading` | The check must say what the setup read, and when |
| One unit that runs once at boot, `sentinel-page-lock.service` | A copy must start closed (decision 3) |
| One library of functions, `deploy/linux/page-network.sh` | The command reuses the fix's validation instead of a second one |
| Two files beside the site, written from the kept list | The command changes the list without rewriting the site |

No timer, no service that stays running, no route, no log reader.

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No MCP tool, action, fix or route is added or changed. Two sub-commands for a person who is root on the machine (`xrc-page allow`, `xrc-page lock`) and one step of the guided setup, which a person runs with their own sign-in |
| II. Logs are untrusted | Pass. No log is read by this feature. Names of rules and groups of Azure are never sent to the machine and never shown. The refusal repeats nothing of the request |
| III. A test for every detection | Not a detection |
| IV. Defensive and lab-only | Pass. No test calls out: the metadata service and `az` are stand-ins. The lab is not touched: its copy of the site has no list |
| V. The core stays pure | Pass. `PageFirewall` is pure; the Server's command reads one file |
| VI. Documentation follows behaviour | Pass. The guides, the reference, the example settings and the changelog are in the last phase |

Re-checked after the design: no violation. One thing is made less strict on purpose, and a person approved it with the
specification: on Azure the machine's list no longer refuses an address. "Healthy never hides a gap" is kept by the
first line of the check (decision 8).

## Decisions

1. **The lock that decides is a record on the machine, and being in force is a fact in `/run`.** The record
   (`/etc/intrusion-sentinel/page-lock`) says `cloud` or `list`, which Azure machine, when, and who chose. What nginx
   obeys is a marker, `/run/sentinel-page/cloud.conf`, which holds `allow all;`. `/run` is memory: after a boot, in a
   copy made from an image, or on a restored disk, the marker does not exist and the machine's list decides.
   *Rejected*: `allow all` in the site itself (a copy would start open).
2. **How the machine proves which machine it is.** `xrc-page lock verify` asks Azure's metadata service for the
   machine's resource identifier, as `xrc-page entra` already does (`machine_id` in `deploy/linux/xrc-page`). The
   marker is written only when all of these hold: the record says `cloud`; the machine's own hardware record names
   Azure (the chassis asset tag, `/sys/class/dmi/id/chassis_asset_tag`); the answer has the form of the identifier
   of a virtual machine; it is the identifier in the record, compared without case. The answer alone sets nothing
   (AC-002).
3. **When it is checked: at boot and at an update. Nothing periodic.** One unit, `sentinel-page-lock.service`, runs
   once at every boot, before nginx, and the installer runs the same check at every update.
   **The protection against a copied machine is kept, whole, with no timer.** A copy, a restore or a move always
   begins with a boot; at a boot the marker does not exist; the check of the copy fails; the list decides before
   nginx serves anything. A machine that is running cannot become another machine without a boot. So the limit the
   owner was ready to accept ("a machine copied elsewhere stays in the cloud mode until its first reboot") is not
   needed.
   **The limit of FR-005**: the check asks three times, five seconds apart. One lost answer drops nothing. With no
   answer in three, at a boot, the mode is not in force until the next boot, the next update or the next run of the
   setup; the boot waits at most about 25 seconds for it. At an update, no answer leaves things as they are and says
   so; an answer that names another machine removes the marker at once. *This is the price of no timer*: nothing
   tries again by itself (see "Limits that stay").
4. **The site has three lines where it had the list.** `include /run/sentinel-page/cloud*.conf;` (no file, no line),
   `include /etc/nginx/sentinel-dashboard/allow.conf;` (the machine itself, then the kept list), `deny all;`. The
   kept file of the fix stays the only place where the list is kept; `allow.conf` is written from the same list in
   the same run, names the kept file in its first line, and is put back when nginx refuses, so the two never say
   different lists after a run that succeeds. The kept file is still written only after nginx accepted the list, as
   the fix does. **With the cloud firewall deciding the kept file and `allow.conf` stay as they are, unused**: going back to
   two locks puts the same list in force at once.
5. **One small library for the list.** The fix's functions (`dashboard_network_read`, `dashboard_network_save`,
   `dashboard_network_valid`, `dashboard_network_bad_line`, `dashboard_words`, all in `dashboard.sh` today) and
   `valid_ipv4`, `valid_ipv6` (in `install.sh` today) move to `deploy/linux/page-network.sh`, with the two fixed
   values they need (`PAGE_NETWORK`, `DASHBOARD_FIRST_ALLOW`). The library defines functions and those fixed values
   and does nothing else when sourced: it reads no file and runs no command. `dashboard_network_check` and
   `dashboard_network_say` stay in `dashboard.sh`: they belong to one run of the installer. `install.sh` sources the
   library on the line before `dashboard.sh` (which computes values when sourced and calls the functions at once);
   `xrc-page` sources the installed copy; `deploy/package.sh` packs it; the installer puts it in
   `/usr/local/lib/intrusion-sentinel/`, a folder that does not exist today, beside the line that installs
   `xrc-page`, also with `--no-dashboard`. `source_problem` in `install.sh` goes on using `valid_ipv4` and
   `valid_ipv6` from the library. Three existing tests find the two functions in the text of `install.sh` and are
   changed on purpose ("Reconciled with the fix"). *Rejected*: a second validation in C#.
6. **"Everyone" is refused when newly given, by the command and by the installer.** The word `all`, a prefix of 0,
   an IPv4 prefix shorter than 8 and an IPv6 prefix shorter than 16 are refused by `xrc-page allow add` and by the
   installer's check of `DASHBOARD_ALLOW` (`dashboard_network_check`, only where `DASHBOARD_FROM` is `given`),
   before anything changes. The entries of the initial list are accepted as they are: `fc00::/7` is one, and
   `DASHBOARD_ALLOW=default` gives it. **This changes what release 0.22.1 accepts with a warning** (`all`, every
   prefix from 0; its warning starts below /8 and, for IPv6, below /7): an installation whose settings file gives `DASHBOARD_ALLOW=all` stops at its next update with the
   reason and the way (on Azure, the guided setup; elsewhere, the addresses). A kept file that already holds `all`
   and is not given again is not closed: it stays in force, the fix's warning is printed and the check reports it
   first; the same for `allow all` that the first update adopts from the site of an older version. A container whose
   settings give `DASHBOARD_ALLOW=all` does not start after the update, because its start runs the installer. The
   changelog and the guides tell it (task T035).
7. **The guided setup reads, the machine computes, and only fixed words come back.** The setup asks Azure for the
   network card and the subnet of the machine and for the rules of each network security group, with plain reads
   (`az vm show`, `az network nic show`, `az network vnet subnet show`, `az network nsg show`). It sends the rules to
   the machine encoded, as it does for the inventory of the regions, and `IntrusionSentinel.Server page firewall`
   (pure code in `PageFirewall`) answers one verdict: `none`, `closed`, `some`, `wide`, `everyone`. Two groups: the
   narrower verdict wins, because traffic must pass both. What is not understood counts as wider, never as narrower.
   The setup then runs `xrc-page lock azure` on the machine with the identifier, the verdict, two numbers and a date.
   What it does with the verdict is the table in [contracts/setup-firewall.md](./contracts/setup-firewall.md). It
   asks no question and writes no rule. *Rejected*: the effective rules of the card, which is an action and not a
   read; evaluating the rules in bash 3.2 on the person's laptop, untested.
8. **The first line of the check about the page is the lock**, printed also with `--quiet`. The words are made by
   `xrc-page lock --check`, and `xrc-check` prints them. User Story 1 prints the lock; User Story 4 adds the reading
   with its date, the advice, the list's count and the two notes.
9. **The setup names no command for a person to run.** The existing test
   `The_script_never_tells_a_person_to_run_a_command_while_it_works` stays as it is. Scenario 10 of User Story 1 said
   that the setup gives "the command that gives the decision back to Azure": the owner changed the scenario. The
   setup says in one line that a person chose the machine's list and that it is kept. The way back is in the guide
   and in what `xrc-page lock` says on the machine, to the person who is already there.
10. **The refusal is nginx's, and says the truth only.** nginx's own 403 has two causes on this site: the list, and a
    method that is not allowed. The text about the list is given only when the address is not in the list and the
    cloud firewall does not decide; a `geo` table written beside `allow.conf`, from the same entries, says which.
    The only variable in the text is `$remote_addr`.
11. **The detail of a row is made by the page from what it already has.** No request is added: every fact is in the
    answer of `GET /api/azure-places`. "What to do" is three fixed sentences in the page, in Italian and English, one
    for each rule that makes a place. *Rejected*: sending `CloudRules.Checks`: it is English only, written for an
    agent, and names fields of the agent's report that the page does not receive.
12. **The verdict of specification 018** is not on this branch. The detail has its line and its rule (a value the
    page does not know shows nothing); the name of the field and its words come with 018 (task T038).
13. **The sign-in can change after the mode is on.** `xrc-page entra off` on a machine where the cloud firewall
    decides gives the decision back to the machine's list when the last reading was `everyone`, or when the firewall
    was never read, and says so. Otherwise it only warns. Without this a person reaches, in two steps, what the setup
    refuses in one.

## Decided by the owner, 2027-01-01

1. A machine on Azure updated with the installer on the machine keeps the machine's list until the next run of the
   guided setup from the workstation, which also installs the release. The installer and the check say so in one
   line. The installer never turns the mode on. (T011, T025)
2. `all` and a network that means everyone are refused when newly given, by the installer and by the command; a kept
   `all` is not closed by an update and the check reports it first (decision 6). (T017, T018, T025, T035)
3. The cloud mode by hand: refused with the password sign-in; allowed with the Microsoft Entra ID sign-in, and the
   check then says that the firewall was never read. (T010, T025)
4. Nothing periodic; the check of the machine at boot and at an update only (decision 3). (T010, T011)
5. The setup names no command (decision 9). (T013)

**Followed as recommended, and not among his three answers**: a run of the setup on a machine already in the mode,
which reads the port open to everyone with the password sign-in, or no network security group, gives the decision
back to the machine's list and says why; the same for `xrc-page entra off` (decision 13). It is recorded in the
specification's Clarifications. If he prefers "leave the mode on and warn", T012 and T013 change.

## Left for later

- The count, from the page's own log, of the public addresses that reach the sign-in and never sign in (FR-020,
  FR-021, AC-013).
- The lock shown in the administrator's part of the page, and the read-only route it would need (FR-022).
- The verdict of specification 018 in the detail of a row, until 018 is on `main`.

## The points of the reporter

| Point | In the essential version |
|---|---|
| 1. An existing machine changes lock without a question at the next run of the setup | The owner's decision (FR-003). It is said, not asked |
| 2. The setup checks only while it runs | **Accepted limit**, and wider than before: nothing on the machine notices a rule opened later. The check says the reading with its date, never as the present. The next run of the setup reads it |
| 3. A silent metadata service falls back to a closed page | **Accepted limit.** Only at a boot: three tries, then the list decides until the next boot, update or run of the setup. The check says it first |
| 4. A machine updated with the installer on the machine never gets the default | Decided by the owner, answer 1 |
| 5. "Two locks, never one" in the guides | Rewritten in the last phase: a network rule and an identity are still two locks; what becomes one is the network lock |
| 6. Whoever holds a network role on the resource group decides alone | **Accepted limit**, stated in the specification. The guide says it, and advises an alert of Azure on changes of the network security group. Nothing is built |
| 7. The virtual network is always let in | **Accepted limit.** The setup and the check say it in one line |
| 8. A command can turn the mode on without reading the firewall | Decided by the owner, answer 3 |
| 9. The template writes the firewall whole | Not changed. The guides say it, and `SentinelVmTemplateTests` pins that the template has no rule and no parameter for the page's port |

## Abuse cases

AC-013 went out with the count. AC-005 keeps what can still be proven and states the rest as a limit.

| Case | What proves it | Test |
|---|---|---|
| AC-001 a copy, a restore, a move | With the record `cloud` and no marker, the site refuses by the list. At a boot with another identifier in the answer, or no answer in three, no marker is written. The check says it first | `PageLockScriptTests.A_copy_started_elsewhere_is_closed_by_the_list_before_nginx_answers`, `…Another_machine_s_identifier_writes_no_marker`, `…Three_tries_without_an_answer_write_no_marker_and_one_lost_answer_does_not_matter`, `…The_check_says_first_that_the_mode_is_not_in_force` |
| AC-002 something answers at the metadata address outside Azure | The hardware record is not Azure's: no marker, whatever the answer. An answer that is not an identifier of a machine is no answer. The hand command refuses | `PageLockScriptTests.An_answer_outside_azure_sets_nothing`, `…An_answer_that_is_not_the_identifier_of_a_machine_is_not_one` |
| AC-003 no rule for the port | The verdict is `closed`; the check says it as what the setup read, and it is not a part that is off | `PageCheckScriptTests.A_port_closed_to_the_internet_is_said_and_is_not_a_fault` |
| AC-004 open to everyone with a password | The setup does not run `lock azure`, and prints the two ways out | `AzureSetupScriptTests.A_port_open_to_everyone_with_a_password_never_turns_the_mode_on` |
| AC-005 opened to everyone after the setup | The site with the marker still has the jail's log and the address for the server's count of wrong passwords; a later run of the setup that reads `everyone` with a password gives the decision back. **Limit**: between two runs nothing notices | `PageLockScriptTests.The_jail_and_the_slowing_stay_when_the_cloud_firewall_decides`, `AzureSetupScriptTests.A_later_run_that_reads_everyone_with_a_password_gives_the_decision_back` |
| AC-006 no network security group | The verdict is `none`; the setup does not turn the mode on and says that nothing stands in front | `AzureSetupScriptTests.With_no_network_security_group_the_mode_is_not_turned_on` |
| AC-007 an agent, a key, a request asks for it | No MCP tool, action or fix names the list or the lock, and the server has no route that does | `PageAccessBoundaryTests.No_tool_action_fix_or_route_can_change_the_list_or_the_lock` |
| AC-008 a log line or a name says to run the command | The catalogue of fixes and the list of actions hold no command of `xrc-page`; text with it in a log makes no proposal | `PageAccessBoundaryTests.Text_that_names_the_command_is_never_proposed_or_run` |
| AC-009 a name in Azure with a quote, a line break or a command | Names are never in what is sent to the machine or shown | `AzureSetupScriptTests.No_name_of_a_rule_or_of_a_group_reaches_the_machine_or_the_screen` |
| AC-010 an entry that is not an address | Each form is refused whole; the kept file and the two nginx files are byte for byte the same | `PageAllowScriptTests.What_is_not_an_address_or_a_network_writes_nothing` (theory: every form of AC-010) |
| AC-011 the kept list damaged | As the fix does: a line that cannot be read, a setting written twice or a word that is not an address refuses the file whole and names the line or the word. The installer stops before anything changes; the command changes nothing; the two nginx files stay byte for byte as they were, so the page is never wider. No file at all gives the initial list. The specification says "left out": see "Reconciled with the fix", point 7 | `PageNetworkScriptTests.A_damaged_list_never_opens_the_page_wider`, and the existing `DashboardScriptTests.A_line_of_the_file_that_cannot_be_read_stops_the_run_before_anything_changes`, which stays as it is |
| AC-012 markup in a refused request | The refusal location uses `$remote_addr` and no other variable | `PageScriptTests.The_refusal_repeats_nothing_of_the_request` |
| AC-014 the reading old or changed by hand | Shown with its date as what was read then; a value outside the fixed words is not shown; no wording says that the port is closed now | `PageCheckScriptTests.An_old_or_changed_reading_is_never_the_present` |
| AC-015 a file of a watch with a path, an account, markup, an unknown verdict | The server's view carries none of them; the page escapes every field and shows no line for an unknown verdict | `CloudPlacesTests.A_file_with_more_than_a_place_gives_the_detail_nothing_more`, `PageI18nTests.The_detail_of_a_place_escapes_every_field_and_shows_no_unknown_verdict` |

## Limits that stay

- **Between two runs of the setup nothing reads the firewall and nothing on the machine notices a change.** A rule
  opened to everyone later, with the password sign-in, leaves a password, its slowing and the ban as all that stands
  before the page.
- **Nothing tries again by itself.** If Azure's metadata service does not answer at a boot, the page is closed to
  the offices until the machine is restarted, updated or set up again. The check says it first.
- The hardware record proves Azure to the machine, not to the world: whoever controls the virtual hardware controls
  the machine already.
- The setup does not look at whether the machine has a public address: it may call "everyone" a port that nothing
  can reach. It errs towards refusing.
- An installation that gives `DASHBOARD_ALLOW=all` in its settings stops at its next update, and a container that
  gives it does not start (decision 6).
- An address taken out of `allow.conf` by hand comes back at the next run or the next change, as an address taken
  out of the site does with the fix: the kept file wins. `allow.conf` says so in its first line.
- **A chosen list that is written like the initial list is taken for it.** `allow.conf` always starts with the
  machine itself, so a kept list that holds exactly the initial networks, in their order, with the two addresses of
  the machine missing or elsewhere, reads back as the initial list: a network taken out of it later is not named,
  where release 0.22.1 named it. The list in force is still printed, and the page only closes further.
- **The warning "taken out of what nginx had" trusts `allow.conf`.** After a return to release 0.22.1 and a new
  update, or after a run that ended between the writing of the list and the check of nginx, it can name once an
  address that nginx never loaded. The list in force is right.
- **The setup reads the network security groups and nothing else of Azure's network.** A security admin rule of
  Azure Virtual Network Manager that always allows passes over the network security group, and the setup does not
  read it: the page can then be reached by more than the setup says.
- **A deny rule written for the machine's own address, or for the virtual network, is not counted as a refusal**:
  only a deny for every destination and every source port is. The verdict can then be wider than the truth, never
  narrower.
- **An address is named as taken out also when a wider network of the list still lets it in**, as in release
  0.22.1: the comparison is on the text of the entries.
- **A run that ends between the writing of `allow.conf` and `nginx -t`** (an error, a signal, a full disk) leaves in
  `allow.conf` the new list, which nginx has not accepted, and the two `.before` files beside it. It is a list a person
  gave, checked word by word; the kept file is not changed. The mark, written before the render, stays: every command
  says that nginx has not taken a change until `xrc-page lock verify` gives it what is on disk, and the next run writes
  the two files again from its own list (`xrc-page allow` also when it changes nothing in the kept list). Nothing puts them back at the exit: at the first run of this version there is no `.before`, and a restore would
  delete `allow.conf` under a site that includes it, so nginx would refuse its whole configuration.
- **If the mark cannot be written and nginx refuses too**, the command fails and says so, but the next command has no
  memory of it.
- **After a deny of the tag `Internet`, a very wide allow still counts as `wide`**: wider than the truth, never
  narrower.
- **`systemctl is-active` answers 3 also while nginx is activating, and for an nginx that runs outside its unit**: the
  mark can go without a reload. To check on a real machine (T039).
- **Whether Azure returns empty source fields, or another spelling of a protocol,** in a rule of a network security
  group is not known from a real answer. To check on a real machine (T039).
- A failed `lock azure` with no reason line over `cloud` reads as success: what remains is a command killed before its first write.
- `lock azure` in a container says that the list decides while the mark is there: in a container no command writes the first one.
- First try unconfirmed, second refused: the reason stays `unconfirmed`; the next run says `refused`.
- One step can say "in force now" or "decides again", then "not known": nginx must accept and then fail in the same run, and the last line is the right one.
- Another command that writes the mark just after `lock verify` is accepted makes it remove the marker over a cloud record: it errs closed, and two commands must run at once.
- A give-back whose record cannot be written, while another command leaves the mark at the same moment, is told as a
  recorded choice already changed to the list: no lock is named as deciding, what to do is right, and the next run
  reads the record again.

**Limits of `xrc-page allow`, from the review of user story 2.** Entries are compared as text: removing an address
that a kept network covers, or the same address in another spelling, answers "is not in the list" while the address
is still let in, and `allow list` shows a kept `all` as an entry. "The page answers it now" is also said when nginx
is stopped: the entry applies when nginx starts. A reload of nginx by another program between the render and a save
of the kept file that fails can put in force a list the command then says was not applied: it needs two things at
once, and the entries were checked and given by a person. A port in the kept file that is not a port is written back
as it was: the next install stops and names it. An `allow` line a person writes by hand in the site beside the
include, or an include moved to another block, is not seen by the command: the next full install rewrites the site
and names what it takes out.

**A reading stamped by a workstation whose clock is ahead of the machine's** is said as one that cannot be read until
the machine's clock passes it: the check refuses a date in the future. It says nothing, never something false.

**A site of an older version edited by hand** is read as the installer reads it: one `allow` a line, before the first
`location`, up to `deny all`. Two directives on one line, a site with no `deny all`, a prefix written `/00`, are not
said as letting everyone in. **An include of the marker** split over two lines, with a wildcard in the folder's name,
or reached through another file, counts as not read: `entra off` removes the marker in those cases too.

**While `xrc-page allow` runs, the mark is there**: `xrc-check`, `lock`, `lock state` and `allow list` started in that
moment say that nginx has not taken a change. It errs towards saying too much, and the next run is right.

**With a kept `all`, an address that is let in and sends a method the page does not take** reads the list's refusal
instead of the plain 403: `all` is not in the table of the refusal. No access changes, and the check says first that
the list lets everyone in.

**`xrc-page lock verify` can be the program that reloads nginx between the render and a save that fails**, and it
takes the mark away too: nginx then has the new list with no mark until the next reload. In the same way `allow` can
take away a mark that a command of the lock wrote at the same moment.

**What a person adds by hand to the site this version writes** is rated only as one `allow` a line, before the first
`location` and up to `deny all`: a second `include` beside the one of the list, an `allow` inside a `location`, or two
directives on one line are not read by the check, which can then give the ordinary line. The next full install writes
the site again.

**The check compares the files on disk**: an nginx that has not been reloaded since they were written (an install with
`--no-start`, or a reload that failed in the installer) may still have the list of before.

**When nginx refuses the new list and the files of before cannot be put back either**, the advice printed (`nginx -t`,
`lock verify`, the command again) works when the fault is elsewhere in nginx's configuration. If `nginx -t` names
`allow.conf` itself, `lock verify` and `allow` go on refusing: the way out is the installer, `sudo ./install.sh`,
without `--no-dashboard`, which writes `allow.conf` again from the kept list. It needs two failures in one run and an
entry that passed the package's own check. With a fault elsewhere, that is corrected first: the installer takes the
page's site away when nginx refuses.

**While the installer changes the list**, between the writing of `allow.conf` and the save of the kept file,
`xrc-check` and `allow list` started in that moment can say once that `allow.conf` does not say the kept list: they
take no lock. It errs towards saying too much, and the next run is right.

**The same holds for `allow.conf` changed by hand while the kept file cannot be read**: a line in a form the installer
never writes (a quoted word, two directives on one line, an `include`) is not rated, and nothing can be compared, so
the check says only that the kept file cannot be read. Once that file is corrected, the difference is said.

## Project Structure

```text
src/IntrusionSentinel.Core/Page/PageFirewall.cs     new: the rules of the network security groups -> one verdict
src/IntrusionSentinel.Server/Page/PageCommand.cs    page firewall
src/IntrusionSentinel.Server/wwwroot/index.html     the detail of a row
deploy/linux/
  page-network.sh        new: the list's functions moved from dashboard.sh and install.sh, the two nginx files
  dashboard.sh           the site with the includes and the refusal; refuses "everyone" newly given; "kept", "replaced"
  install.sh             sources the library before dashboard.sh, installs it and the unit, runs the check of the lock
  xrc-page               allow, lock
  xrc-check              the lines of the lock
  sentinel-page-lock.service   new: once at boot
deploy/azure/setup.sh    the step "Who may open the page"
deploy/package.sh        packs the library and the unit
tests/IntrusionSentinel.Core.Tests/Page/
  PageNetworkScriptTests.cs, PageLockScriptTests.cs, PageAllowScriptTests.cs, PageCheckScriptTests.cs,
  PageFirewallTests.cs, PageAccessBoundaryTests.cs   new
  PageScriptTests.cs                                 changed
tests/IntrusionSentinel.Core.Tests/Cloud/  AzureSetupScriptTests.cs, SentinelVmTemplateTests.cs, CloudPlacesTests.cs
tests/IntrusionSentinel.Core.Tests/        PageI18nTests.cs, DashboardScriptTests.cs, McpSiteScriptTests.cs
deploy/docker/files/usr/local/sbin/xrc-docker-start   the mark that the list comes from the container's settings
docs/install.md, docs/azure/architecture.md, docs/azure/platform.md, docs/azure/machine.md, docs/reference.md,
deploy/linux/install.env.example, deploy/docker/server.env.example, CHANGELOG.md
```

`deploy/azure/sentinel-vm.bicep`, `src/IntrusionSentinel.Server/RestApi.cs`, `PageSignIn.cs` and
`deploy/linux/intrusion-sentinel.service` are not changed.

## Reconciled with the fix

Task T001, 2027-01-01. The fix is commit "fix: an update keeps who may open the monitoring page" (release 0.22.1), on
this branch. Read: `deploy/linux/dashboard.sh`, `deploy/linux/install.sh`, `deploy/package.sh`,
`deploy/azure/setup.sh`, `deploy/docker/files/usr/local/sbin/xrc-docker-start`, the two example settings,
`tests/IntrusionSentinel.Core.Tests/DashboardScriptTests.cs`, `docs/install.md`, `docs/azure/platform.md`,
`docs/reference.md`, `CHANGELOG.md`. No test was run for this task. The facts are in
[research.md](./research.md), "What the code does today".

### What the plan had right

The path of the file and its mode; its two settings; that it is read as data; the precedence, and the word
`default`; the adoption at the first update; that `dashboard_network_check` runs before anything changes; that
`all` and wide networks are accepted with a warning; the names of the five functions, of `valid_ipv4` and of
`valid_ipv6`; that sourcing `dashboard.sh` computes values at once; two of the three low points (an address taken
out of the site by hand comes back; the site does not name the file).

### What differed, and what was changed

1. **Two `DASHBOARD_ALLOW` lines are not a low point.** The plan said "the last wins, silently". The fix refuses a
   setting written twice: the installer stops and names the second line. *Changed*: research, data-model ("The kept
   list"), the contracts of the command and of the check, T002, T004, T016, T017.
2. **A damaged file is refused whole, never read in part.** The plan said "a bad line is left out and named; an
   unreadable file gives the initial list". The fix stops the installer, with exit code 2, before anything changes,
   on a line that cannot be read and on a word that is not an address; six existing tests pin it. *Changed*: the row
   of AC-011, data-model, the contracts, T002. See point 7 for the specification.
3. **The kept file is written only after nginx accepted the list.** So the two nginx files cannot be "written from
   the kept file" in the installer. *Changed*: decision 4, data-model ("The two nginx files"):
   `page_network_render` takes the list as an argument, with `page_network_restore` and `page_network_commit`; T004,
   T005, T017.
4. **When nginx refuses, the fix removes the site**, and a test pins that the two site folders are empty.
   *Changed*: T005 puts the two nginx files back in that case, and keeps the three lines of `dashboard.sh` that
   `The_reason_nginx_gives_is_read_before_the_site_is_removed` pins.
5. **The functions need two fixed values** (`PAGE_NETWORK`, `DASHBOARD_FIRST_ALLOW`), and `dashboard.sh` calls them
   while it is sourced. *Changed*: decision 5 (the library holds the two values; `install.sh` sources it before
   `dashboard.sh`), T002 ("sets no value" became "reads no file and runs no command"), T003.
6. **The installer already says the list and where it is kept**, with the same words whether the list was given or
   kept: `dashboard: who may open it: <list> (kept in <file>)`. *Changed*: the contract of the command has the two
   lines of FR-016; the first is the fix's, unchanged, so the test that pins it stays; T018 no longer has "the
   entries shown at the first update", which the fix does.
7. **The specification, not edited.** AC-011 says of a damaged kept list: "The line is left out and named; an
   unreadable list is the default one." FR-017 says: "An entry that fails the check MUST be left out and named."
   The fix stops instead, and says why in its code: a list read without the line a person wrote may be wider than
   what the person meant (with `DASHBOARD_ALLOW = "203.0.113.10"`, which cannot be read, "left out" gives the
   private networks). At the first update an `allow` line that does not look like an address is left out and
   counted, not named; one that looks like an address and is not valid stops the run, with the site named. This
   plan follows the fix. "The page is never opened wider by it" holds. **A person decides** whether the two
   requirements are reworded, or the fix is changed to leave out; until then T002 and T016 test what the fix does.
8. **The thresholds.** The fix warns below an IPv6 prefix of 7; this feature refuses below 16 when newly given.
   The initial list holds `fc00::/7`. *Changed*: decision 6 and data-model say that the entries of the initial list
   are accepted as they are.
9. **The machine itself.** The initial list holds `127.0.0.1` and `::1` as entries, and a list given without them
   refuses the machine itself today. *Changed*: data-model says that they stay in the kept file as they are, are
   written once, first, in `allow.conf`, and that this changes what 0.22.1 does (FR-018).
10. **The fix's own texts name the installer as the way to change the list**: the comment that
    `dashboard_network_save` writes in the file, `docs/install.md`, `docs/reference.md`, the two example settings.
    `docs/azure/platform.md` no longer says to give `DASHBOARD_ALLOW` again. *Changed*: T018, T031 to T034.
11. **A container runs the installer at every start**: `DASHBOARD_ALLOW=all` in its settings stops the start.
    *Changed*: decision 6, "Limits that stay", the contract, T035.
12. **`xrc-page` cannot be sourced by a test** (it asks for root, and ends with the choice of the sub-command), and
    no test of today runs it. *Changed*: Technical Context, T010.

### Existing tests that this feature changes on purpose

Named here so that nobody takes them for a regression, and nobody loosens another one. All in
`tests/IntrusionSentinel.Core.Tests/`. `test-writer` changes them, in the task named.

| Test | Why | Task |
|---|---|---|
| `DashboardScriptTests.A_list_that_lets_every_address_or_nearly_in_is_warned_about` | Seven of its rows give `all` or a wide network to the installer and expect a run that succeeds with a warning; `2001:db8::/7` expects no warning. Newly given, they are now refused. It becomes two tests: refused when given; kept, in force and warned when in the file | T016 |
| `DashboardScriptTests.A_word_that_is_not_an_address_or_a_port_out_of_range_stops_the_install`, its first row | It gives `all` with port 1 and expects the run to succeed. The row keeps the port and loses `all` | T016 |
| `DashboardScriptTests`, the helper `Host.Allowed()` | It reads the `allow` lines of the site; they are in `allow.conf` now, after the two lines of the machine itself. About 25 tests use it; their meaning does not change | T002 |
| `DashboardScriptTests.The_widest_prefixes_and_an_IPv4_address_written_as_IPv6_are_accepted` | Its list holds `::1` in the middle; it is written first, once | T002 |
| `DashboardScriptTests`, the helper `AddressFunctions()` and `Host.Setup` | They take `valid_ipv4` and `valid_ipv6` from the text of `install.sh`; they source a copy of the library instead | T002 |
| `DashboardScriptTests.The_install_checks_who_may_open_the_page_before_the_host_changes_unless_there_is_no_page` | It looks for `valid_ipv6() {` in `install.sh` before the call; it looks for the line that sources the library | T002 |
| `McpSiteScriptTests.A_range_is_an_address_or_a_network_and_never_the_whole_internet` | It cuts `install.sh` from `valid_ipv4() {`; it takes the two functions from the library | T002 |
| `DashboardScriptTests.The_module_is_looked_for_in_what_nginx_says_of_itself` | It sources `dashboard.sh` alone; it sources the library first | T002 |
| `DashboardScriptTests.When_the_new_list_cannot_be_saved_after_nginx_accepted_it_the_run_succeeds_with_a_warning`, `…When_the_old_list_cannot_be_written_the_page_is_left_as_it_was` | Their stand-ins make every `mktemp` or `mv` fail; the two nginx files use them too. The stand-in fails only for the kept file; what the tests expect does not change | T002 |
| `PageScriptTests.The_script_explains_itself_and_refuses_what_it_does_not_know` | It pins the lines of the usage of `xrc-page` (`sed -n '2,27p'`); two sub-commands are added | T007 |

**Must stay as they are, and pass**: `The_first_update_carries_the_addresses_and_port_of_the_old_site_to_the_file`
(it pins the line "kept in"), `A_site_changed_by_hand_is_read_with_its_spaces_comments_and_allow_all` (a kept `all`
is adopted), `A_line_of_the_file_that_cannot_be_read_stops_the_run_before_anything_changes`,
`With_a_list_given_a_line_that_cannot_be_read_is_a_warning_and_the_file_is_rewritten`, `Text_in_the_file_is_never_run`,
`A_refused_configuration_removes_the_site_and_the_next_run_has_the_earlier_addresses`,
`A_refused_first_install_leaves_no_site_and_keeps_no_list`,
`The_reason_nginx_gives_is_read_before_the_site_is_removed`, and every test that writes a site of before this
version with `WriteSite`: they are the proof that the adoption still works (T005).

