# Data model: Who may open the page is set in one place

Every file is read as data, line by line, against fixed patterns. None is executed or sourced. In the two files of
this feature (`page-lock`, `page-firewall.reading`) a line that does not match is left out; it never widens anything.
The kept list is the fix's file and has the fix's rule: a line that cannot be read refuses the whole file, and
nothing changes.

## PageLock: `/etc/intrusion-sentinel/page-lock`

The lock a person chose. `root:intrusion-sentinel` 0640, written whole with `mktemp` and `mv`. Absent: the machine's
list decides and nobody chose (a standalone server, or a machine never set up by the guided setup).

| Field | Values | Rule |
|---|---|---|
| `PageLock.lock` | `cloud`, `list` | Anything else: the file counts as absent, and the check names it |
| `PageLock.machine` | the Azure identifier of a virtual machine | Required with `cloud`. The form of `MachineRole.IsMachineId`. Compared without case |
| `PageLock.vmid` | the `vmId` of the virtual machine, a UUID | Written with `cloud`, from what the machine itself reads at the metadata service. Compared without case. A `cloud` record without a valid one is never in force |
| `PageLock.set` | a date and time, UTC, ISO 8601 | Not in the future |
| `PageLock.by` | `setup`, `person` | `list` with `person`: the setup keeps it (FR-010). `list` with `setup`: the setup gave the decision back (plan, "For the owner", point 5) and may turn the mode on again |

Written only by `xrc-page lock azure` and `xrc-page lock machine`, and by `xrc-page entra off` when it gives the decision
back. A record that already says `list` by the same one is not written again: `set` is the date of the choice.

`xrc-page lock machine --for-setup`, what the guided setup runs, never rewrites a `list` record with `by=person`; over
anything else it writes `list` by `setup`. Who is protected: a person's list is replaced only by a person's command. A
recorded choice of the firewall of Azure, whoever made it, is replaced only by a person's command or by the setup after
an unsafe reading (verdict `none`, or `everyone` with the password sign-in), which says so. No failure, pending change
or unreadable Azure ever replaces a recorded choice.

## The marker: `/run/sentinel-page/cloud.conf`

What nginx obeys: with it the page lets every address reach the sign-in. With the record `cloud` and no mark, "the cloud
firewall decides now". Content, fixed: a comment, `allow all;` and `set $sentinel_page_open 1;` (for the refusal's text). Written only by `xrc-page lock azure` and `xrc-page lock verify`;
removed by `lock verify` and by `xrc-page lock machine`. Gone at every boot. Beside it only the mark below is kept in `/run`.

## The mark: `/run/sentinel-page/.pending`

Empty. Its presence means only "a running nginx may not have what is on disk". It says nothing about who chose: that is
read only from the record. Written before the marker, in both directions: before it is removed (only when the marker or
the mark is there) and before it is added (`lock verify`; `lock azure`, where it is the first write). A marker is never
added when the mark cannot be written. Removed when nginx accepted and reloaded its configuration, or is not running
(`is-active` exits 3 or 4); also, by `lock azure`, a mark that command itself wrote, when nothing was asked of nginx
(`nginx -t` refused, or a file could not be written). Gone at every boot. The site's `include` of `cloud*.conf` does not match it.

What giving nginx the files returns (`apply_nginx`): 0 taken or stopped; 1 `nginx -t` refused; 2 the reload not
confirmed, or not known whether nginx runs.

## The state, computed in one place

`lock_state` in `xrc-page` reads the record, the marker and the mark, never the network. It gives `STATE` (first row that
matches), `CHOICE` (`cloud`, `list`, `none`, or `unreadable` for a record file that cannot be understood) and `BY`
(`setup`, `person`, `-`, from the record, also for `cloud`).

| `STATE` | When |
|---|---|
| `pending` | the mark is there |
| `cloud` | marker, and the record says `cloud` |
| `open` | marker, and the record does not say `cloud` |
| `off` | no marker, and the record says `cloud` |
| `list` | no marker, and the record says `list` |
| `none` | no marker, and no usable record |

Why a chosen cloud mode is not in force is asked of the metadata service apart, only by `lock` and `lock --check`.

Changes:

```text
record cloud, boot or update  --a good answer in three tries-->   marker            (in force)
record cloud, boot            --no answer in three tries-->       no marker         (the list decides until the next boot, update or setup)
record cloud, update          --no answer in three tries-->       as it was, and said
marker                        --another machine, or not Azure-->  no marker, at once
any                           --lock machine-->                   record list, no marker
any                           --boot, image, restore-->           no marker, then the first line
a change nginx does not take  --lock machine, verify, azure-->    mark, until nginx takes it or a boot
mark                          --lock verify, nginx takes it-->    no mark; the record as it was
```

The guided setup, the installer and every other reader take the state from these words. Scripts read them from
`xrc-page lock state`, three tab-separated lines (`state`, `choice`, `by`;
[page-command.md](./contracts/page-command.md)), and never from the sentences written for people.

## PageFirewallReading: `/etc/intrusion-sentinel/page-firewall.reading`

What the guided setup saw. `root:intrusion-sentinel` 0640. Never current by itself.

| Field | Values | Rule |
|---|---|---|
| `PageFirewallReading.at` | a date and time, UTC | Not in the future; shown always. Older than 30 days: the age in days is added |
| `PageFirewallReading.verdict` | `none`, `closed`, `some`, `wide`, `everyone`, `unread` | `unread`: the mode was turned on by hand. A value outside the list: the reading is not shown, and the check says that it cannot be read |
| `PageFirewallReading.groups` | 0, 1, 2 | Network security groups in front |
| `PageFirewallReading.sources` | 0 to 9999 | Addresses and networks let in on the page's port |
| `PageFirewallReading.network` | `yes`, `no` | Whether the virtual network is let in |
| `PageFirewallReading.port` | 1 to 65535 | The page's port at that time |

The program that judges the rules also prints `more<TAB>yes|no` (more sources than the 20 it shows) and, right after it,
`unread<TAB>yes|no` (`PageFirewallReading.Unread`: in the group that decides, at least one rule on the port was not
understood, in any field (source, protocol, ports, priority, direction, access), a deny included, or a line could not
be read). Both are used by the setup's words and are not kept.

No name of a rule or of a group is in it.

## The kept list: `/etc/intrusion-sentinel/page-network.env`

The fix's file, not redefined here (`PAGE_NETWORK`). Written by root, 0640, with `mktemp` and `mv`; no group is set,
and the service does not read it. As `dashboard_network_save <addresses> <port>` writes it: two comment lines,
`DASHBOARD_ALLOW="<entries, one space between them>"`, `DASHBOARD_PORT=<n>`. A person's edit may also hold comment
lines, `export `, other quotes, a comment after a value, CRLF, commas or tabs between the entries: all are read.
Every write is of the whole file, with both settings: the command reads the port and writes it back unchanged, and a
person's comments do not outlive a write.

What the fix decides, and this feature keeps:

- **A file with a line that cannot be read, or a setting written twice, is refused whole**
  (`dashboard_network_bad_line` gives the line's number). The installer stops before anything changes, as today.
  `xrc-page allow add|remove` changes nothing and names the line; `allow list` and the check say it. Nothing is
  "left out", and the last of two lines is never taken silently. The list in force stays the one nginx already has
  (`allow.conf`), which is never wider than what was last accepted. With a list given to the installer the line is
  a warning and the file is written again, as today.
- **A word of the kept list that is not an address or a network** stops the installer, with the word and the file
  named, as today. The command refuses to change such a file in the same way.
- **No file, or a file with no list**: the `allow` lines of a site of before this version, if there is one, else the
  initial list (`DASHBOARD_FIRST_ALLOW`). A site written by this version has no `allow` line, so for it this is the
  initial list.
- **The file is written only after nginx accepted the list** (the adoption at the first update apart, which is
  written first). A list nginx refused is never the one kept.

What this feature adds:

- `PageList.entry`, for what is **newly given** (to the command, or `DASHBOARD_ALLOW` to the installer, where
  `DASHBOARD_FROM` is `given`): one IPv4 or IPv6 address or network, as `dashboard_network_valid` accepts, and never
  the word `all`, a prefix of 0, an IPv4 prefix shorter than 8 or an IPv6 prefix shorter than 16 (FR-014). The
  entries of the initial list are accepted as they are (`fc00::/7` is one of them, and `DASHBOARD_ALLOW=default`
  gives it). This is stricter than the fix's warning, which starts below an IPv6 prefix of 7.
- What is **kept** (`DASHBOARD_FROM` is `file`, or `site` at the adoption) is not checked against `PageList.entry`:
  a kept `all` or a kept wide network is read as it is, `allow all;` is written, the fix's warning is printed and
  the check reports it first.
- The machine itself (`127.0.0.1`, `::1`) is written first in `allow.conf` always, and `remove` refuses it
  (FR-018). The initial list holds both as entries, and a list a person gave may hold them or not: they stay in the
  kept file as they are, and are not written a second time in the nginx files. **This changes what release 0.22.1
  does**: a list given without them no longer refuses the machine itself.
- The first comment line that `dashboard_network_save` writes names the command beside the installer.

## The two nginx files: `/etc/nginx/sentinel-dashboard/allow.conf`, `listed.conf`

Written together by `page_network_render <entries>` in `deploy/linux/page-network.sh`, **from the list that is
about to be in force, given as an argument, not read from the kept file**: the installer keeps the file only after
nginx accepted the list, and the command does the same. After every run that succeeds the two files and the kept
file say the same list.

`allow.conf`: a first line that names the kept file and the command, `allow 127.0.0.1;`, `allow ::1;`, then one
`allow` for each other entry, `allow all;` for a kept `all`. `listed.conf`: the same entries as `<entry> 1;` for the
`geo` table of the refusal, without `127.0.0.1` and `::1` (the table has them) and without `all` (with it the list
refuses nobody). Both files always exist where the site exists: nginx refuses an `include` of a missing plain path.

`page_network_render` keeps the two files of before aside; `page_network_restore` puts them back and
`page_network_commit` forgets them. The installer renders, writes the site, runs `nginx -t`: when nginx refuses, the
site is removed as the fix does and the two files are put back; when it accepts, the kept file is saved. The command
renders, runs `nginx -t`, saves the kept file, reloads nginx; a step that fails puts the two files back and leaves
the kept file as it was (FR-015).

What a run of the installer says is taken out. Before the render it reads the `allow.conf` that nginx has, and the
site, line by line against a pattern. With no list given it names the addresses that are there and not in the list of
the run (never `127.0.0.1` or `::1`; nothing for a file that holds the initial list), and counts the `deny` lines
written by hand and the `allow` lines that cannot be read. **What is read from `allow.conf` is only said: it is never a
source of the list.** With a list given nothing of it is said.

## The detail of a place

Not stored. Built by the page from one `CloudPlaceView` of the last answer of `GET /api/azure-places`. The key that
finds the place again after a refresh: watch, kind, address or country, state and city, rule, level. Several places of
one answer can still share it (one address refused by two database servers: the answer does not name the server).
Among them, the one with the same first time; if none has it, the only one left, when its first time is earlier,
because a first time only moves back. Otherwise the place is not found.

Limits that remain:

- Two places share the key and the first time of the open one moves back: the detail says that the place is no longer
  in the period, although it is there. It keeps its lines and never shows the other's.
- The open place leaves the answer and the only other with its key has an earlier first time: it is taken for it.
- Two places with the same key and the same first time cannot be told apart after a refresh.
- A place whose signal was dropped and found again has a later first time: an open detail says that it is no longer
  in the period, although it is there.
