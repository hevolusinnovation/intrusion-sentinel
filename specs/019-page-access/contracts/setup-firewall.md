# Contract: what the guided setup reads of the network security group, and what it says

A step of `deploy/azure/setup.sh`, "Who may open the page", after Intrusion Sentinel is installed and started on the
machine and before the final check. It asks no question. It changes nothing in Azure.

## What it reads, with the person's sign-in

| From | What |
|---|---|
| The machine, through Azure's agent (`on_machine`) | Whether the page is installed; its port (digits); how people sign in (`entra`, `password`); the three lines of `xrc-page lock state` (below); how many entries the list has beyond the default. Each line is checked against a pattern on the workstation |
| `az vm show` | The identifiers of the machine's network cards |
| `az network nic show` | The network security group of each card, and its subnets |
| `az network vnet subnet show` | The network security group of each subnet |
| `az network nsg show` | For each group: the custom rules and the default rules: priority, direction, access, protocol, source or sources, destination ports, destination or destinations, source ports, name |

Only these commands, and only `show`. No `create`, `update`, `delete` or `set` under `az network`; a test reads the
stand-in's record of every call.

An identifier of a card, a subnet or a group is used as an argument only when it has the form of an Azure identifier
of that kind. A name of a rule or of a group is never an argument.

The lock is read from the three lines of `xrc-page lock state`, copied as they are. No sentence of `xrc-page` is read.

| Line | Words |
|---|---|
| `state` | `pending`, `cloud`, `open`, `off`, `list`, `none` |
| `choice` | `cloud`, `list`, `none`, `unreadable` |
| `by` | `setup`, `person`, `-` |

A line that is missing, doubled or holds another word: the state of the page is not understood.

The entries beyond the default are counted when `allow.conf` is there, however the site includes it; without the file (a
site of an older version) the number is sent as 0. The step goes on, and such a machine answers `lock azure` with the
reason `site`.

## What goes to the machine

1. The rules, as lines of nine tab-separated fields, encoded, for `IntrusionSentinel.Server page firewall`: group,
   priority, direction, access, protocol, sources, destination ports, destinations, source ports. A protocol, sources,
   ports or destinations that are empty or hold odd characters are sent as `?` (a destination made of application
   security groups is empty). The names of the rules are not in them.
2. After the verdict: `xrc-page lock azure --machine <the machine's identifier> --verdict <word> --groups <n>
   --sources <n> --network yes|no --read-at <time>`. Every value is a fixed word, digits, a time, or the identifier
   the setup built from the names it already checked.
3. `xrc-page lock machine --for-setup`, to give the decision back. It never rewrites a person's choice of the list.
4. `xrc-page lock verify`, for a pending change or an open page. It never rewrites the record.

Each of these commands is followed, in the same script, by `xrc-page lock state`. The setup judges the result from
those three words and from the line `reason<TAB>word` that a failed command prints (`refused`, `unconfirmed`, `azure`,
`another`, `container`, `person`, `password`, `write`, `site`), never from a sentence.

The program answers with lines of fixed words and numbers: `verdict`, `groups`, `sources`, `network`, `more`, then
`unread<TAB>yes|no`, then the `source` lines. `unread` is `yes` when, in the group that decides, a rule on the port was
not understood in any field (source, protocol, ports, priority, direction, access), a rule that refuses included, or a
line could not be read. The setup reads a missing line, or another value, as `no`.

## What it does, by what it read

| State | The firewall | Sign-in | The setup |
|---|---|---|---|
| The page is not installed | any | any | Says so. Nothing else |
| `pending`, any record | any | any | Before it reads Azure: `lock verify`. Still `pending`, or no state answered: says so, names no lock, the step stops. Otherwise says that the change was taken and goes on with the new state |
| `open` | any | any | The same `lock verify`, before the port, the sign-in and the entries are checked. `list` or `none` afterwards: says that the page is closed now and goes on. `cloud` or `off`: goes on, without that sentence. Still `open`, or no state answered: says that the machine did not close the page, the step stops. `pending`: as above |
| `list`, by a person | any | any | Keeps it. One line |
| any other | could not be read | any | Does not turn the mode on; leaves what there is. Says which read failed |
| `cloud`, `off` | no group in front (`none`) | any | Gives the decision back to the list |
| `cloud`, `off` | `everyone` | password | Gives the decision back to the list |
| `list` by setup, `none` | `none`, or `everyone` with password | any / password | Does not turn the mode on. The two ways out |
| `cloud`, `off`, `list` by setup, `none` | `everyone` | Entra | Turns it on or keeps it. Says that the whole internet reaches the sign-in |
| `cloud`, `off`, `list` by setup, `none` | `wide` | any | Turns it on or keeps it. Shows the range and warns |
| `cloud`, `off`, `list` by setup, `none` | `some`, `closed` | any | Turns it on or keeps it |

"Turns it on or keeps it" sends `lock azure`, which refreshes the reading of a recorded choice too. This holds also in
a run where `lock verify` has just had a pending change taken.

The mode is in force only when the state afterwards is `cloud` and there is no `reason` line. The decision is back only
when the state afterwards is `list`.

A person's list is replaced only by a person's command. A recorded choice of the firewall of Azure, whoever made it, is
replaced only by a person's command or by the setup after an unsafe reading (verdict `none`, or `everyone` with the
password sign-in), which says so. No failure, pending change or unreadable Azure ever replaces a recorded choice.

## What it says

On, for a new machine or one already in the mode:

```text
Who may open the page: the firewall of Azure decides. Nothing is configured on the machine.
  The rule is written in Azure: portal -> sentinel-01 -> Networking -> inbound rule, TCP, destination port 8471, from your addresses.
  Read now: port 8471 open to 3 address(es) or network(s): 203.0.113.10, 203.0.113.11, 198.51.100.20
  The machine's own virtual network also reaches the sign-in, as Azure's default rule lets it.
```

On, for a machine set up before this version:

```text
Who may open the page: from now on the firewall of Azure decides. The machine's list (3 entries beyond the default) no longer decides; it is kept. The rule in Azure is enough.
```

With no rule for the port: `Read now: port 8471 closed to the internet. To let an office in, write the rule above.`

Warnings, then it goes on:

```text
NOTE: port 8471 is OPEN TO EVERYONE in the network security group: the whole internet reaches the sign-in. Only the Microsoft Entra ID sign-in stands before the page.
NOTE: port 8471 is open to a wide range (198.51.0.0/15): look at the rule again.
```

Not turned on:

```text
Who may open the page: the firewall of Azure does NOT decide, and the machine's own list goes on deciding.
  why: port 8471 is open to everyone in the network security group, and people sign in with a password kept on the machine.
  what to do: narrow the rule for port 8471 in Azure to your addresses, or turn the Microsoft Entra ID sign-in on. Then start this setup again.
```

```text
Who may open the page: the firewall of Azure does NOT decide, and the machine's own list goes on deciding.
  why: no network security group stands in front of the machine: nothing in Azure refuses anyone.
  what to do: put a network security group on the machine's subnet or network card. Then start this setup again.
```

On a machine that was in the mode, both texts begin instead: `Who may open the page: the firewall of Azure NO LONGER
decides: the machine's own list decides from now.` A machine where the mode was chosen and not in force (`off`) keeps
the first line `does NOT decide`: its list was deciding already.

A person's choice, kept:

```text
Who may open the page: the machine's own list decides, as a person chose on the machine (two locks). It is kept.
```

The setup names no command for a person to run, here or anywhere in this step, with one exception, the reason `site`
(below): on Azure nothing else is run on the machine. The existing test `The_script_never_tells_a_person_to_run_a_command_while_it_works` covers this step too.
The way back to the firewall of Azure is in the guide.

An open page that the machine confirmed closed, said before anything else:

```text
Who may open the page: the page could answer every address, with nothing that decided it. It is closed now: the machine's own list decides again.
```

After that line, or the line about a change taken, the setup never says that nothing changes. The text below that begins
`so nothing changes` then reads `so nothing more changes`, and names the lock of the new state.

A change that `lock verify` had taken:

```text
Who may open the page: a change that nginx had not taken is in force now.
```

A change still pending after `lock verify` or `lock azure`. No lock is named. The second "why" is for the reason
`refused`, the third for `write`; the first for `unconfirmed` or no reason:

```text
Who may open the page: nginx on the machine has not taken the last change, so it is not known which lock answers now. Nothing else was changed.
  why: nginx did not confirm the reload on the machine: start this setup again.
```

```text
  why: nginx refuses its configuration on the machine: starting this setup again does not help until that is corrected.
```

```text
  why: a file could not be written or removed on the machine: start this setup again.
```

A change still pending after the give-back. The first "why" is one of the three above; then why the choice was changed
and what to change, of what was read:

```text
Who may open the page: nginx on the machine has not taken the last change, so it is not known which lock answers now. The choice recorded on the machine is now its own list, no longer the firewall of Azure.
  why: nginx refuses its configuration on the machine: starting this setup again does not help until that is corrected.
  why the choice was changed: port 8471 is open to everyone in the network security group, and people sign in with a password kept on the machine.
  what to do: narrow the rule for port 8471 in Azure to your addresses, or turn the Microsoft Entra ID sign-in on. Then start this setup again.
```

A page that stays open:

```text
Who may open the page: the machine did not close the page: it may still answer every address.
  what to do: start this setup again.
```

## Texts when nothing changes

The machine's firewall could not be read or judged (a read of Azure failed, an identifier or an answer had not its
form, or the machine has more than one network card). Nothing on the machine changes:

```text
Who may open the page: the firewall of Azure could not be read or judged, so nothing changes: <the firewall of Azure goes on deciding, as before | the machine's own list goes on deciding>.
  why: <which read failed>.
  what to do: start this setup again.
```

When it is the machine's own answer about the page that is not understood, the first line ends `what decided before
goes on deciding.`

The page is not installed:

```text
Who may open the page: the monitoring page is not installed on this machine: there is nothing to set.
```

The machine did not confirm that the firewall of Azure decides (the reason is one of fixed words; what the machine
wrote is never repeated):

```text
Who may open the page: the firewall of Azure was not set to decide; the machine's own list goes on deciding.
  why: <the machine does not answer as a machine of Azure | the machine does not answer as the machine sentinel-01 | Intrusion Sentinel runs in a container there, and the machine's own list decides | nginx refuses its configuration on the machine | a file could not be written on the machine | people sign in with a password on the machine, and the port is open to everyone | the machine did not confirm the change>.
  what to do: <start this setup again | correct the configuration of nginx on the machine, then start this setup again>.
```

With the reason `site` the two lines are:

```text
  why: the page's site on the machine does not read that choice (an older version, or a line changed by hand).
  what to do: on the machine, run the installer of the package, sudo ./install.sh, without --no-dashboard, then start this setup again.
```

The second "what to do" is for the reason `refused`. With the reason `person` the step says only the line of a person's
choice, kept: no first line, no "why", whatever was read; and no `NOTE:` when the state is `list`.

No state answered after `lock azure`: which lock answers is not known, and these two lines are all the step says:

```text
Who may open the page: the machine did not answer after the change was sent, so it is not known which lock answers now.
  what to do: start this setup again.
```

When `lock azure` fails in any way (a pending change and no answer included) and the verdict read was `everyone`, the
reading may not be kept on the machine, so this follows, except for the reason `person` with the state `list`:

```text
NOTE: port 8471 is open to everyone in the network security group: keep the Microsoft Entra ID sign-in on, or narrow the rule.
```

After the reason `password` it says `turn the Microsoft Entra ID sign-in on` in place of `keep the Microsoft Entra ID
sign-in on`.

The machine did not confirm that the decision went back to its list (the state afterwards is neither `list` nor
`pending`, or none was answered): a `NOTE:` that the firewall of Azure may still decide, and the first line `Who may
open the page: the firewall of Azure should NOT decide, and the machine did not confirm the change.` The "why" and
"what to do" lines of what was read follow.

"From now on" is said when the mode was not on and the list has at least one entry beyond the default ("1 entry");
it is followed by the same lines about the rule and what was read as the text of a new machine. A `wide` range has no
"Read now" line: the NOTE names the sources that can be shown, at most 20, then "and more" when the machine's answer
holds `more<TAB>yes` (or counts more sources than it gave). When the answer holds `unread<TAB>yes`, ` and a rule that
could not be read` follows them, inside the same parentheses. With no source to show, it says `a rule that could not be
read`, once.

## Names from Azure

A source shown on the terminal is an address, a network, or a service tag of letters, digits and dots, at most 60
characters; anything else is shown as `(a source that cannot be shown)`. The name of a rule is not shown.
