# Contract: the lines of `xrc-check` about who may open the page

They are the first lines about the page, before "the monitoring page: served by nginx". The words are made by
`xrc-page lock --check`, which reads the state (as `xrc-page lock state` gives it), the reading and how people sign in,
and changes nothing.
`xrc-check` prints them and adds each `OFF` to its count.

The line `lock` is printed always, also with `--quiet`. `note` lines are hidden by `--quiet`; `OFF` lines never.
No line holds text from a log or from Azure: nothing of this reads a log.

They come before every other line about the page, the lines of the maps included. When `xrc-page lock --check` gives
no answer, `xrc-check` says so as a part that is off:

```text
OFF      the page's lock: xrc-page could not say who may open the page
         fix: run install.sh again from the package's folder
```

Built with user story 1: the line `lock` of the two locks, and the `OFF` lines of "not in force" and of the two cases
under "A record that does not fit". The other lines come with user story 4 (T024 to T026); until then the line of the
machine's list is `lock     the page: the machine's own list decides.`

## nginx has not taken a change

Said before any other state, in place of the line `lock`, while `/run/sentinel-page/.pending` is there:

```text
OFF      the page: nginx has not taken the change of who may open the page, which may answer as before.
         fix: sudo nginx -t, then sudo xrc-page lock verify
```

## The cloud firewall decides, in force

```text
lock     the page: the firewall of Azure decides. The page is open to whatever the network security group lets in on port 8471; nothing is configured on this machine for it. Sign-in: Microsoft Entra ID.
note     the page's firewall: the guided setup read it on 2027-01-01: port 8471 open to 3 address(es) or network(s), and to the machine's virtual network. This machine cannot read the firewall itself: this is what was read then, not what is true now.
```

With the password sign-in the first line ends:

```text
… Sign-in: user name and password. Turn the Microsoft Entra ID sign-in on before the port is opened to everyone: it is done on the machine with xrc-page entra.
```

The reading, by verdict (always "the guided setup read it on <date>"; with more than 30 days, "(<n> days ago)"):

| Verdict | Words |
|---|---|
| `closed` | `port 8471 closed to the internet: no rule let an outside address in` (a note, never a fault) |
| `some` | `port 8471 open to <n> address(es) or network(s)` |
| `wide` | `port 8471 open to a wide range` |
| `everyone` | `port 8471 OPEN TO EVERYONE` |
| `unread` | `THE FIREWALL WAS NEVER READ: the mode was turned on by hand on <date>. The guided setup reads it.` This one is printed also with `--quiet` |
| not one of these, or no file | `what the setup read of the firewall cannot be read on this machine: nothing is said of it` |

The line of the firewall never read begins `lock     the page's firewall: ` in place of `note`, and is not counted.
The port is the one of the reading. `, and to the machine's virtual network` follows `some` when the reading says
`network=yes`. A reading with a field that is missing or does not fit its form, or a date in the future, is the last row.

## The cloud firewall was chosen and is not in force

```text
OFF      the page: the firewall of Azure does NOT decide now: <Azure did not say which machine this is at the last start | this is another machine than the one of the setup | this is not a machine of Azure>. The machine's own list decides.
         fix: run the guided setup again from your workstation, or restart the machine from the portal; nothing tries again by itself
OFF      the page: the firewall of Azure does NOT decide now: the record does not say which virtual machine it was made for. The machine's own list decides.
         fix: run the guided setup again from your workstation; nothing tries again by itself
```

On a site that does not read the marker:

```text
OFF      the page: the firewall of Azure does NOT decide now: the page's site on this machine does not read that choice (an older version, or a line changed by hand). The machine's own list decides.
         fix: run the installer of the package, sudo ./install.sh, without --no-dashboard
```

In these cases a kept list that lets everyone in (`all`, or a wide network), or a kept file the next update would
refuse, is said after them with the lines of "The machine's list decides". What the site itself says is said after them
too, with the lines of "A site that does not include the list as this version writes it".

## A record that does not fit

```text
OFF      the page: every address reaches the sign-in, and no choice of the firewall of Azure is recorded on this machine
         fix: sudo xrc-page lock verify
OFF      the page's lock: /etc/intrusion-sentinel/page-lock cannot be read: the machine's own list decides
         fix: run the guided setup again from your workstation, or: sudo xrc-page lock machine
```

The first is a marker without a record of the choice (changed by hand): it takes the place of the line `lock`. The
second follows the line `lock` of the list.

## The machine's list decides

```text
lock     the page: the machine's own list decides (1 entry beyond the default). To see or change it: sudo xrc-page allow list
```

A kept list that holds `all`:

```text
lock     the page: the machine's own list decides, and THE LIST LETS EVERYONE IN (it holds "all", kept from an earlier version). To take it away: sudo xrc-page allow remove all
```

A kept network that would be refused as a new entry for letting everyone in (FR-014: a prefix of 0, an IPv4 prefix
shorter than 8, an IPv6 prefix shorter than 16; the entries of the initial list are not one), one line for each:

```text
lock     the page: the machine's own list decides, and THE LIST LETS EVERYONE IN (it holds "0.0.0.0/0", a network wider than is accepted as a new entry). To take it away: sudo xrc-page allow remove 0.0.0.0/0
```

These lines and the one of `all` take the place of the line with the count.

The `allow` lines of the site itself (before the first `location` and up to `deny all`) are always rated, whatever the
site includes; the installer writes none. One that is `all` or such a wide network takes the place of the line with the
count too, and no `xrc-page allow` takes it away:

```text
lock     the page: the machine's own list decides, and THE LIST LETS EVERYONE IN (the page's site itself allows "all", beside the list). To replace the list, run the installer of the package with DASHBOARD_ALLOW, sudo ./install.sh, without --no-dashboard.
```

A kept file that the next update would refuse (a line that cannot be read, a setting written twice, a word that is
not an address: the fix's rule):

```text
OFF      the page's list: /etc/intrusion-sentinel/page-network.env: line 4 cannot be read: the next update stops on it, and xrc-page allow changes nothing. The page answers the list nginx already has.
         fix: write each setting once, on one line (DASHBOARD_ALLOW="address address"), or give the whole list to the installer
```

A word of the kept list that is not an address or a network:

```text
OFF      the page's list: /etc/intrusion-sentinel/page-network.env: 'host.example' is not an address or a network: the next update stops on it, and xrc-page allow changes nothing. The page answers the list nginx already has.
         fix: correct the file, or give the whole list to the installer
```

With a file the update would refuse, the line `lock` ends at `decides.`, with no count.

A kept port that the update would refuse (not a number from 1 to 65535; no port, or an empty one, is no fault) is said
the same way, after the line `lock` with no count. The check says it; `xrc-page allow` is not changed by it.

```text
OFF      the page's list: /etc/intrusion-sentinel/page-network.env: the port '70000' is not a number from 1 to 65535: the next update stops on it. The page answers the list nginx already has.
         fix: write DASHBOARD_PORT in the file as a number from 1 to 65535
```

### `allow.conf`, the file nginx reads

On a site in use with the include as the installer writes it, in the three states (`none`, `list`, not in force), the
`allow` lines of `/etc/nginx/sentinel-dashboard/allow.conf` are rated too, whether or not the kept file can be read. A
word that lets everyone in, and that a kept list which can be read does not already say, takes the place of the line
with the count:

```text
lock     the page: the machine's own list decides, and THE LIST LETS EVERYONE IN (allow.conf, which nginx reads, allows "all"). To replace the list, run the installer of the package with DASHBOARD_ALLOW, sudo ./install.sh, without --no-dashboard.
```

When the kept file can be read and `allow.conf` does not say the same list (other entries, or no file; the order does
not matter), this is a part that is off, and the line `lock` ends at `decides.`, with no count:

```text
OFF      the page's list: allow.conf, which nginx reads, does not say the list kept in /etc/intrusion-sentinel/page-network.env: who reaches the page is not who that list says.
         fix: run the installer of the package, sudo ./install.sh, without --no-dashboard
```

The files on disk are compared: nothing here says which list a running nginx has read.

### A site that does not include the list as this version writes it

A site in use without the line `include /etc/nginx/sentinel-dashboard/allow.conf;` as the installer writes it: a site of
an older version, which has its list written in itself, or a line changed by hand (other spaces, quotes, a relative
path, a wildcard, another file). No pattern tells one from the other. In the three states (`none`, `list`, not in force)
there is no count and no `xrc-page allow`, and this line takes the place of the line with the count:

```text
lock     the page: the machine's own list decides. The page's site does not include the list as this version writes it (an older version, or a line changed by hand): the installer, sudo ./install.sh, without --no-dashboard, writes it again.
```

When an `allow` line of the site lets everyone in, this one is said instead:

```text
lock     the page: the machine's own list decides, and THE LIST LETS EVERYONE IN (the page's site itself allows "all"; it does not include the list as this version writes it: an older version, or a line changed by hand). To replace the list, run the installer of the package with DASHBOARD_ALLOW, sudo ./install.sh, without --no-dashboard.
```

A word of the kept list that lets everyone in adds one line, whether or not the site reads the list:

```text
lock     the page: the list kept in /etc/intrusion-sentinel/page-network.env holds "all" and LETS EVERYONE IN: in force if the page's site includes the list, and applied by the next install. To give another list, run the installer of the package with DASHBOARD_ALLOW, sudo ./install.sh, without --no-dashboard.
```

A kept file or port that the update would refuse is still a part that is off there, without the words `, and xrc-page
allow changes nothing`.

On a machine whose hardware record names Azure, where nobody chose a lock, outside a container:

```text
note     the page on Azure: the rule in the network security group can be the one place. Run the guided setup from your workstation: it also installs a new release. Nothing is run here.
```

## What the check never says

That the port is closed now; that the firewall is narrow now; a name of a rule or of a group; that nobody opened the
port since the setup ran. Between two runs of the setup nothing on the machine notices a change in Azure.
