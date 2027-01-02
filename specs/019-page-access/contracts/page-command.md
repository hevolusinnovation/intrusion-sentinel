# Contract: `xrc-page allow` and `xrc-page lock`

Run as root, as the rest of `xrc-page`. Exit 0 done or nothing to do, 1 refused or failed (nothing changed, except where
nginx has not taken a change, see "The mark", or the files of before could not be put back), 2 usage.
No output holds text from a log or from Azure. The addresses are invented.

## The two files this command writes

Read as data, line by line, against fixed patterns; `#` lines and anything else are left out. Both are
`root:intrusion-sentinel` 0640 and written whole. The names are the fields of
[data-model.md](../data-model.md).

`/etc/intrusion-sentinel/page-lock`:

```text
lock=cloud
machine=/subscriptions/<guid>/resourceGroups/<group>/providers/Microsoft.Compute/virtualMachines/<name>
vmid=<guid>
set=2027-01-01T09:00:00Z
by=setup
```

`lock` is `cloud` or `list`; `machine` and `vmid` are there only with `cloud`; `by` is `setup` or `person`. With any
other `lock`, or `cloud` without a valid `machine`, the file counts as absent. `cloud` without a valid `vmid` (the form
of a UUID) stays the choice and is never in force: the guided setup records it again.

`/etc/intrusion-sentinel/page-firewall.reading`: `at=`, `verdict=`, `groups=`, `sources=`, `network=`, `port=`.

## `xrc-page allow list`

On a standalone server, or where the machine's list decides:

```text
lock: the machine's own list decides
port: 8471
always let in: this machine (127.0.0.1, ::1)
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
fc00::/7
203.0.113.10
1 entry beyond the default list. Kept in /etc/intrusion-sentinel/page-network.env
```

When `allow.conf`, the file nginx reads, does not say the kept list (other entries, or no file; the order does not
matter), this line follows, exit 0:

```text
allow.conf, which nginx reads, does not say the kept list. To write it again from that list, run the installer of the package, sudo ./install.sh, without --no-dashboard.
```

On a machine where the cloud firewall decides: the refusal below, exit 0, and no entry is printed.

## `xrc-page allow add <entry>…`, `xrc-page allow remove <entry>…`

Standalone, done:

```text
added 203.0.113.10. The page answers it now.
```

then the output of `allow list`. `remove` answers `removed <entry>` first, then the list. Already there, or not there to
remove: one line saying so, exit 0:

```text
203.0.113.10 is already in the list: nothing to add.
127.0.0.1 is this machine, which is always let in: nothing to add.
203.0.113.99 is not in the list: nothing to remove.
```

When `remove` takes the last entry a person gave, the kept file keeps `DASHBOARD_ALLOW="127.0.0.1 ::1"`, never an empty
value, which the installer would read as no list.

Refused, exit 1, nothing written to the kept file or to nginx:

```text
xrc-page: '203.0.113.10; allow all' is not an address or a network. Write one IPv4 or IPv6 address or network, such as 203.0.113.10 or 198.51.100.0/24. Nothing changed.
xrc-page: 'all' would let the whole internet in: it is not accepted as a new entry. Nothing changed.
xrc-page: this machine (127.0.0.1) is always let in and is not removed. Nothing changed.
xrc-page: nginx refuses the new list: the list of before is in force. nginx said: <its last [emerg] line, or its last line when there is none; letters digits and plain punctuation only>
xrc-page: the monitoring page is not installed on this machine (--no-dashboard). Nothing changed.
xrc-page: /etc/intrusion-sentinel/page-network.env: line 4 cannot be read. Write each setting once, on one line: DASHBOARD_ALLOW="address address". Correct the file, or give the whole list to the installer. Nothing changed.
```

The last one is the fix's rule, kept: a kept file with a line that cannot be read, a setting written twice, or a word
that is not an address is refused whole (`dashboard_network_bad_line`, `dashboard_network_valid`). The command never
leaves a line out and never takes the last of two. `allow list` prints the same line, then the entries nginx has in
force (`allow.conf`), exit 1.

The other refusals and failures:

```text
xrc-page: /etc/intrusion-sentinel/page-network.env: 'host.example' is not an address or a network. Correct the file, or give the whole list to the installer. Nothing changed.
xrc-page: another run is changing the list: try again when it ends. Nothing changed.
xrc-page: the lock file /etc/intrusion-sentinel/page-network.lock cannot be opened. Nothing changed.
xrc-page: /etc/intrusion-sentinel/page-network.env could not be written: the list of before is in force. Nothing changed.
xrc-page: nginx did not confirm the reload: the list of before is put back in the files.
xrc-page: the monitoring page's site on this machine does not read the list this command changes (an older version, or a line changed by hand). Run the installer of the package, sudo ./install.sh, without --no-dashboard. Nothing changed.
```

The one about the page's site is for `list` too: the site in use (the file of its own in `sites-enabled`,
else the one of `sites-available`, else of `conf.d`) has no line `include /etc/nginx/sentinel-dashboard/allow.conf;`
as the installer writes it (spaces before it and a comment after it do not matter).

After the reload that is not confirmed the mark is there and its sentence is printed (see "The mark"), exit 1: a running
nginx may have read the new files, and `sudo xrc-page lock verify` gives it the ones put back.

`add` and `remove` write the mark (see "The mark") before the two nginx files. It goes after a reload that is confirmed
(or with nginx stopped), and when everything was put back before any reload was asked; otherwise it stays.

`add` and `remove` judge the site first, then the form of the entries, then take the list's lock (waiting up to 60
seconds), and only then judge the site again (the page may have been taken away meanwhile) and read the state and the
kept list. A second run waits for the first and does not read its mark as
a fault; a mark still there under the lock is of a run that stopped, and is refused. While another run keeps the lock the
answer is "another run is changing the list", not the sentence of the mark.

When the files of before could not be put back, nothing says that nothing changed, and the mark stays. The first line is
for the two nginx files, the second for the kept file that could not be written (each follows the line that says which
files could not be put back). The advice ends with the command again, after `lock verify`: run before it, it is
refused because of the mark.

```text
xrc-page: the list could not be written, and the files of before could not be put back in /etc/nginx/sentinel-dashboard: allow.conf may hold the new list, which a reload of nginx would apply. Run sudo nginx -t, then sudo xrc-page lock verify, then this command again.
xrc-page: /etc/intrusion-sentinel/page-network.env could not be written: allow.conf may hold the new list, which a reload of nginx would apply. Run sudo nginx -t, then sudo xrc-page lock verify, then this command again.
```

The same text is said in the two other cases where the files of before could not be put back. After a reload that is
not confirmed it takes the place of "the list of before is put back in the files.":

```text
xrc-page: nginx did not confirm the reload: allow.conf may hold the new list, which a reload of nginx would apply. Run sudo nginx -t, then sudo xrc-page lock verify, then this command again.
```

After a list nginx refuses, a second line follows the one that says so (which is of the running nginx):

```text
xrc-page: allow.conf may hold the new list, which a reload of nginx would apply. Run sudo nginx -t, then sudo xrc-page lock verify, then this command again.
```

The installer says the same of its own run, and asks to run it again:

```text
dashboard: the page's list could not be written, and the files of before could not be put back in /etc/nginx/sentinel-dashboard: allow.conf may hold the new list, which a reload of nginx would apply. Run install.sh again
```

A run that changes nothing in the kept list still applies it when `allow.conf` does not say the same list (render,
`nginx -t`, reload; the kept file is not written), and says after its line:

```text
allow.conf did not say the kept list: the kept list is applied to nginx now.
```

The installer, when the lock file cannot be opened, stops with:

```text
dashboard: the lock file /etc/intrusion-sentinel/page-network.lock cannot be opened: the page is left as it was
```

The text a person gave is repeated only after it is cut to 60 characters and to printable ASCII.
Several entries: all are checked first; one bad entry refuses them all.
`remove all` is accepted: it takes away the word `all` that release 0.22.1 may have kept.

The installer refuses the same forms of "everyone" when `DASHBOARD_ALLOW` gives them (in the environment, or in the
file of `--env-file`), in `dashboard_network_check`, before anything changes, exit 2. "Everyone" is the word `all`, an
IPv4 prefix shorter than 8 or an IPv6 prefix shorter than 16; the entries of the initial list are accepted as they are. `DASHBOARD_ALLOW=default` is
accepted. In a container whose settings give `all` this stops the start: the text names the way.

```text
DASHBOARD_ALLOW: 'all' would let the whole internet in: it is no longer accepted. Give the addresses that may open the page. On a machine of Azure the guided setup makes the network security group the one place.
```

A kept file that already holds `all`, or `allow all` in the site of an older version at the first update, and no
list given: left in force. The installer prints the fix's warning, unchanged, then one line:

```text
WARNING: the monitoring page answers every address, or nearly (all): strangers can reach its sign-in
dashboard: the kept list lets everyone in ("all"). It is kept as it was; sudo xrc-check says it first.
```

What the installer says of the list, at every run. The first line is the fix's, unchanged, and a test pins it:

```text
dashboard: who may open it: 127.0.0.1 ::1 203.0.113.10 (kept in /etc/intrusion-sentinel/page-network.env)
dashboard: who may open it: 127.0.0.1 ::1 203.0.113.10 (replaced: the list given takes the place of the kept one, in /etc/intrusion-sentinel/page-network.env)
```

The first with no list given (the kept file, or at the first update the entries of the old site); the second with
`DASHBOARD_ALLOW` given (FR-016). The fix's third form, `(only until the next update)`, stays for a file that could
not be written. Then the run says what the next update does with the file as it stays:

```text
WARNING: /etc/intrusion-sentinel/page-network.env could not be written: the next update has the initial list (the machine itself and the private ranges). If that is not the list of this run, give DASHBOARD_ALLOW again once the file can be written
WARNING: /etc/intrusion-sentinel/page-network.env could not be written: the next update has the list kept in the file. If that is not the list of this run, give DASHBOARD_ALLOW again once the file can be written
WARNING: /etc/intrusion-sentinel/page-network.env could not be written: the next update stops on line 4 of the file, which cannot be read. If that is not the list of this run, give DASHBOARD_ALLOW again once the file can be written
```

The next update takes the port from the file. When it is not the port of this run, the line names it and asks for
`DASHBOARD_PORT` too; when a word or the port of the file is not valid, the line says that the update stops on it:

```text
WARNING: /etc/intrusion-sentinel/page-network.env could not be written: the next update has the list kept in the file, on port 8471. If that is not the list and the port of this run, give DASHBOARD_ALLOW and DASHBOARD_PORT again once the file can be written
WARNING: /etc/intrusion-sentinel/page-network.env could not be written: the next update stops on 'host.example' in the file, which is not an address or a network. If that is not the list of this run, give DASHBOARD_ALLOW again once the file can be written
WARNING: /etc/intrusion-sentinel/page-network.env could not be written: the next update stops on the port '70000' of the file, which is not a number from 1 to 65535. If that is not the list and the port of this run, give DASHBOARD_ALLOW and DASHBOARD_PORT again once the file can be written
```

With no list given, the installer also says what it takes out of what nginx had: the site of an older version, or
`allow.conf`, read before it is written again and never used as the list.

```text
WARNING: taken out of what nginx had for the page (its site, or allow.conf), because /etc/intrusion-sentinel/page-network.env does not have them: 198.51.100.7
WARNING: 1 'allow' line(s) of /etc/nginx/sentinel-dashboard/allow.conf could not be read and are not kept: check /etc/intrusion-sentinel/page-network.env
WARNING: 1 'deny' line(s) written by hand in /etc/nginx/sentinel-dashboard/allow.conf are not kept: only the addresses let in are
```

In a container whose settings give the list, after a change:

```text
This list comes from the container's settings at every start: the change lasts until the next start. To keep it, change DASHBOARD_ALLOW in the container's settings.
```

## On a machine where the cloud firewall decides: the refusal of `allow`

`allow` takes the state from `lock state` and changes nothing in any of these. While the state is `pending`, `add`,
`remove` and `list` print the sentence of the mark and exit 1. While it is `open`, they print the "every address
reaches the sign-in" line of `lock` and exit 1. In state `cloud`, `add` and `remove` exit 1 and `list` exits 0, with:

```text
On this machine the firewall of Azure decides who reaches the page. The machine's list is not needed and not used.
Write the rule in Azure: the machine -> Networking -> an inbound rule, TCP, destination port 8471, from your addresses.
For two locks (the firewall of Azure and this machine's list): sudo xrc-page lock machine
```

"The cloud firewall decides" is the state `cloud` of `lock state`: the marker there, the choice of the firewall of
Azure recorded, and no mark. Where the firewall of Azure was chosen and is not in force, the list decides.

## The mark: nginx has not taken a change

`/run/sentinel-page/.pending`, empty, in memory. It means one thing: **a running nginx may not have what is on disk**.
It says nothing about who chose; who chose is read only from the record (`lock=`, `by=`). A boot clears it.

Giving nginx what is on disk has three results:

| Result | When | The mark |
|---|---|---|
| 0, taken | `nginx -t` and the reload succeed, or nginx is stopped (`systemctl is-active nginx` exits 3 or 4) | removed |
| 1, refused | `nginx -t` refuses the configuration | stays |
| 2, not confirmed | the reload is not confirmed, or it cannot be known whether nginx runs (any other exit of `is-active`) | stays |

It is written before the marker, in both directions, so that a run stopped after any single write leaves the state
`pending`, which `lock verify` repairs:

- Removing the marker (`lock machine`, `entra off`, `lock verify`): only when the marker or the mark is there. With
  neither, nginx has nothing to take: no mark is written, also when nginx refuses for another reason. A mark that
  cannot be written does not keep the marker in place.
- Adding the marker (`lock verify`, and `lock azure`, where it is the first write, before the record, the reading and
  the marker): a mark that cannot be written means that the marker is not added, and the command fails.
- `lock azure` takes away a mark it wrote itself, and never one that was there before, when nothing was asked of nginx:
  `nginx -t` refused the configuration (result 1), or a file could not be written.

## The two warnings and the `reason` line

Result 1 and result 2 are said with different lines, on standard error:

```text
WARNING: nginx refuses its configuration: until it is corrected, the page answers as before. See: sudo nginx -t
WARNING: nginx did not confirm the reload, or it cannot be known whether it runs: the page may answer as before.
```

A `lock azure`, `lock machine` or `lock verify` that fails also prints one line `reason<TAB><word>` on standard
output, once. The guided setup reads the word, never a sentence.

| Word | Why |
|---|---|
| `refused` | `nginx -t` refuses the configuration |
| `unconfirmed` | the reload is not confirmed, or it cannot be known whether nginx runs |
| `azure` | this is not a machine of Azure |
| `another` | another machine than the one named with `--machine` |
| `container` | in a container |
| `person` | a person's choice stands in the way |
| `password` | the sign-in is by password where Entra is needed |
| `write` | a file could not be written or removed |
| `site` | the page's site on this machine does not read the marker (an older version, or a line changed by hand) |

A value of an option that is not in its form, a usage error and a missing part of the installation print no `reason`.
`lock verify` on another machine than the one of the choice does its work (exit 0) and prints no `reason`.

## `xrc-page lock state`

Read-only, for scripts. Exactly three lines, tab-separated, exit 0, nothing else on standard output; it asks nothing on
the network and writes nothing.

```text
state<TAB>pending|cloud|open|off|list|none
choice<TAB>cloud|list|none|unreadable
by<TAB>setup|person|-
```

`state` is the first row that matches; every command and script that reads the state takes it from here.

| `state` | When |
|---|---|
| `pending` | the mark is there |
| `cloud` | the marker, and the record says `cloud` |
| `open` | the marker, and the record does not say `cloud` |
| `off` | no marker, and the record says `cloud` |
| `list` | no marker, and the record says `list` |
| `none` | no marker, and no usable record |

On a site in use with no uncommented `include` of anything under `/run/sentinel-page/` (an older version) the marker
counts as absent, whatever is on disk: a record that says `cloud` gives `off`. Only `lock azure` asks for the line as
the installer writes it, `include /run/sentinel-page/cloud*.conf;`.

`choice` is what the record says; `unreadable` is a record file that is there and cannot be understood. `by` is who the
record says chose, for a `cloud` record too, or `-`.

While it is there, nothing says that a lock decides or is in force. Every place that reports it says:

```text
lock: nginx has not taken the change of who may open the page, which may answer as before. To apply it: sudo nginx -t, then sudo xrc-page lock verify
```

The one retry a text names is `sudo xrc-page lock verify`, which never rewrites the record.

## `xrc-page lock`

Where the firewall of Azure was chosen and the marker is not there, `lock` and `lock --check` ask the metadata service
once, to say why. A mode turned on by hand says `Set by a person on <date>`.

Shows, changes nothing. `xrc-page lock --check` prints the same facts as the lines of
[check-lines.md](./check-lines.md), for `xrc-check`. One of:

```text
lock: nginx has not taken the change of who may open the page, which may answer as before. To apply it: sudo nginx -t, then sudo xrc-page lock verify
lock: every address reaches the sign-in, and no choice of the firewall of Azure is recorded. To close it: sudo xrc-page lock verify
lock: the firewall of Azure decides. Set by the guided setup on 2027-01-01. In force: this machine answers as the machine of the setup.
lock: the firewall of Azure was chosen, and is NOT in force: <Azure did not say which machine this is at the last start | this is another machine | this is not a machine of Azure | the record does not say which virtual machine it was made for>. The machine's own list decides.
lock: the machine's own list decides (chosen by a person on 2027-01-01). To give the decision back to Azure: sudo xrc-page lock azure
lock: the machine's own list decides.
```

On a site of an older version (see `lock state`) with a record that says `cloud`, `lock` and `lock verify` (exit 0,
after removing a marker that is there) print instead:

```text
lock: the machine's own list decides. The firewall of Azure was chosen, and the page's site on this machine does not read that choice (an older version, or a line changed by hand). Run the installer of the package, sudo ./install.sh, without --no-dashboard.
```

The first is the state of the mark, said before any other. These sentences are for people: no script reads them, the
guided setup and the installer read `lock state`.

## `xrc-page lock azure [--machine <id> --verdict <word> --groups <n> --sources <n> --network yes|no --read-at <time>]`

With the options: what the guided setup runs. Without: a person's choice by hand.

Refused, exit 1, nothing changed:

```text
xrc-page: this machine does not answer as a machine of Azure. The firewall of Azure cannot decide here. Nothing changed.
xrc-page: this machine is not the machine the setup named. Nothing changed.
xrc-page: people sign in with a password, and this machine cannot read the firewall of Azure. Run the guided setup, which reads it, or turn the Microsoft Entra ID sign-in on first (sudo xrc-page entra). Nothing changed.
xrc-page: the port is open to everyone and people sign in with a password. Nothing changed.
xrc-page: in a container the machine's list decides. Nothing changed.
xrc-page: a person chose on this machine that its own list decides. Nothing changed.
xrc-page: the monitoring page's site on this machine does not read the choice of the firewall of Azure (an older version, or a line changed by hand). Run the installer of the package, sudo ./install.sh, without --no-dashboard. Nothing changed.
```

Each of these refusals, and those below, also prints its `reason` line.

The last one is only for the command with the options: by hand, a person may change their own choice. By hand with the
password sign-in, over a person's choice of the list, the refusal names the way back instead:

```text
xrc-page: a person chose the machine's own list, and people sign in with a password: this machine cannot read the firewall of Azure. Run sudo xrc-page lock machine --by setup, then the guided setup. Nothing changed.
```

- The machine reads its own `vmId` from the metadata service and records it; the setup gives none. Without an answer
  that has the form of a UUID the machine does not answer as a machine of Azure.
- `--machine` must have the form of the identifier of a virtual machine, and be what the machine itself answers.
- A container is a machine where the variable `container` is set, or `/.dockerenv` is there, or
  `systemd-detect-virt --container` says so.
- The six options go together. A value that is not in its form is refused, exit 1: `xrc-page: --verdict is not a value
  the guided setup gives. Nothing changed.` (with the option's name).
- The machine is asked three times, five seconds apart, and only when its hardware record names Azure.
- `--verdict` is one of `closed`, `some`, `wide`, `everyone`; `none` is refused; `everyone` is refused with the
  password sign-in. The numbers are digits; the time is ISO 8601.
- By hand the reading is written with the verdict `unread`, and the check says at every run that the firewall was
  never read.

Done:

```text
The firewall of Azure now decides who reaches the page. The machine's list (1 entry beyond the default) is kept and not used.
```

When nginx is running and refuses its configuration (result 1), the record, the reading and the marker are put back,
exit 1:

```text
xrc-page: nginx refuses its configuration (see: sudo nginx -t). Nothing changed.
```

When the reload is not confirmed, or it cannot be known whether nginx runs (result 2), nginx may have read the marker
already. The three are put back, the mark stays and nginx is given the files once more; exit 1, never "Nothing
changed":

```text
xrc-page: nginx did not confirm that it took the change: the firewall of Azure was not turned on, and the files are as before.
```

When the second try is not taken either, the mark stays, and the `WARNING` line of that try and the sentence of the
mark are printed with it. The reason is `unconfirmed` in both cases.

## `xrc-page lock machine [--by setup|person]`, `xrc-page lock machine --for-setup`

`--by person` is the default: the guided setup keeps that choice. `--by setup` is the guided setup giving the decision
back: a later run of it may turn the mode on again. No other value is accepted (usage, exit 2). `--by setup` typed by a
person is that person's own command: it is how a person gives up their choice. A record that already says the list by
that same one is not written again: its date stays, and the marker is still taken away.

`--for-setup` is what the guided setup runs to give the decision back. Over a person's list it does not rewrite the
record (`by=person` and its date stay) and still takes the marker away; over anything else it records the list by the
setup.

```text
The machine's own list decides now. The page answers: <n> entries (sudo xrc-page allow list).
To give the decision back to Azure: sudo xrc-page lock azure
```

On a site in use with the include as the installer writes it, when the kept file can be read and `allow.conf` does not
say the same list, the line of `allow list` about it follows the two lines.

`<n>` counts the entries of the kept list (or of the initial list) without the machine itself. When nginx refuses its
configuration, does not confirm the reload, or it cannot be known whether it runs, and it had something to take (the
marker or the mark), exit 1: the choice is recorded and the marker removed, and

```text
<one of the two WARNING lines>
lock: nginx has not taken the change of who may open the page, which may answer as before. To apply it: sudo nginx -t, then sudo xrc-page lock verify
xrc-page: the machine's own list does not decide alone yet: see the line above.
reason<TAB><refused|unconfirmed|write>
```

The mark stays, and every command says so until nginx has taken the change. Where the list already decides, with no
marker and no mark, there is nothing to take: exit 0 and no mark, whatever nginx says. A marker that cannot be removed
is said (`xrc-page: /run/sentinel-page/cloud.conf could not be removed.`), exit 1.

## `xrc-page lock verify`

Run once at every boot by `sentinel-page-lock.service`, before nginx, and by the installer at every update. Nothing
runs it periodically. It asks three times, five seconds apart, for the identifier of the machine and its `vmId`: both
must be those of the record, without regard to capitals. A `vmId` that does not answer is as a service that does not
answer. Where the record does not say `cloud`, a marker that is there (state `open`) is removed and nginx is given the
change. It reads the record again after Azure has answered, just before it writes the mark and the marker: a choice that
is no longer `cloud` is treated as above, and nginx is never given the marker.
Where it adds the marker it writes the mark first. It prints `lock: in force` only when the state afterwards is
`cloud`. Prints one line:

```text
lock: in force
lock: not in force (Azure did not say which machine this is, in three tries)
lock: not in force (this is another machine)
lock: not in force (this is not a machine of Azure)
lock: not in force (the record does not say which virtual machine it was made for)
lock: as it was (Azure did not say which machine this is, in three tries)
lock: the machine's own list decides
```

The `as it was` line is for an update: no answer then changes nothing. At a boot nginx is not yet running, so nothing is
reloaded. At an update nginx is given the change when the marker was written or removed, or the mark is there, and is
reloaded only after `nginx -t` passes. Not a machine of Azure, and a container, are not asked anything. While nginx
does not take the change, also of a marker just written, the mark stays, a `WARNING` line, the sentence of the mark and
the `reason` line are printed instead of the lines above (never `in force`), and the exit is 1. A marker that cannot be
written says the same sentence, never "not in force". A mark that cannot be written, before the marker is added, is said
by its path, with `reason<TAB>write`, exit 1. Otherwise `lock verify` exits 1 only when the marker cannot be written or
removed, and 0 in every other case. It never rewrites the record.

## `xrc-page entra off`, where the cloud firewall decides

While the state is `pending` or `open` it first clears it and gives the decision back to the machine's list, whatever was
read. In state `cloud` or `off` it does the same when the last reading is `everyone` or `unread`, or cannot be read (a
field missing or not in its form, or a date in the future: the same reading of the file as the check). It says:

```text
With a password the firewall of Azure no longer decides alone: the machine's own list decides now.
```

The decision is recorded as given back by the setup (`by=setup`), so a later run of the setup may turn the mode on
again. A record that already says the list is not written again: only the marker is taken away, so the date and who
chose stay. When it cannot be given back, the Microsoft Entra ID sign-in stays on:

```text
xrc-page: the decision could not be given back to the machine's list: the Microsoft Entra ID sign-in stays on.
```

That is for a file that could not be written or removed. When the files are as they should be and only nginx has not
confirmed the change, also of a marker with no choice behind it, the line is (exit 1):

```text
xrc-page: nginx has not confirmed the change: the Microsoft Entra ID sign-in stays on. Run sudo nginx -t, then sudo xrc-page entra off again.
```

A marker that is there while the state is not `cloud` (on a site that does not read it, see `lock state`) is taken away
before the sign-in changes, whatever was read. When it cannot be removed, after the line that names it, exit 1:

```text
xrc-page: the marker of the firewall of Azure could not be taken away: the Microsoft Entra ID sign-in stays on.
```

With another reading the mode stays, and after turning the sign-in off it warns, only when the state is then `cloud`:

```text
NOTE: the firewall of Azure still decides who reaches the sign-in, now with a password: keep the rule for the page's port narrowed to your addresses.
```

## The program behind it

`IntrusionSentinel.Server page firewall --rules <file> --port <n>`: lines `verdict<TAB>…`, `groups<TAB>n`,
`sources<TAB>n`, `network<TAB>yes|no`, `more<TAB>yes|no` (whether there are more sources than are shown),
`unread<TAB>yes|no` (whether a rule on the port, or a line, was not understood: [data-model.md](../data-model.md)), then
at most 20 lines `source<TAB><address, network or service tag>`, each
checked against a pattern. It reads one file and changes nothing.
