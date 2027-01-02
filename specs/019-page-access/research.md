# Research: Who may open the page is set in one place

What was read in the code, what was decided from it, and what was not verified here. No host was contacted.

## What the code does today

- **The list is written inside the site, from a kept file.** `dashboard_setup` in `deploy/linux/dashboard.sh` writes
  one `allow` line for each word of `DASHBOARD_ALLOW`, then `deny all;`, and rewrites the site at every run.
- **The fix of release 0.22.1** (commit "fix: an update keeps who may open the monitoring page", on this branch; read
  by task T001 in `deploy/linux/dashboard.sh`, `deploy/linux/install.sh` and
  `tests/IntrusionSentinel.Core.Tests/DashboardScriptTests.cs`). Each fact below is what the code does.
  - *The file*: `/etc/intrusion-sentinel/page-network.env` (`PAGE_NETWORK` in `dashboard.sh`). Written by root with
    `mktemp` beside it, `chmod 0640`, `mv`: no `chown` and no `chgrp`, so it is `root:root` on an installed machine and
    the service does not read it. Read as data with `sed`, never sourced.
  - *Its content*, as `dashboard_network_save <addresses> <port>` writes it: two comment lines (the second says "edit
    this file, then run sudo ./install.sh"), `DASHBOARD_ALLOW="a b c"`, `DASHBOARD_PORT=8471`. A person's edit may add
    comment lines, `export ` before a setting, single quotes or no quotes, a comment after the value, CRLF line ends,
    and commas or tabs between the addresses. `dashboard_network_save` writes the file whole: a person's comments
    are lost at the next write.
  - *Who reads and writes it*: only `dashboard.sh`, sourced by `install.sh`. It is read when the script is sourced and
    written in `dashboard_setup`, in two places: the adoption, before the site is touched, and after `nginx -t`
    accepted the new site, and then only when the file does not already say the same list and port. **A list nginx
    refused is never the one kept.** The container runs `install.sh` at every start, so the same holds there.
  - *Precedence of the list*: `DASHBOARD_ALLOW` given (`DASHBOARD_FROM=given`), then the file (`file`), then the
    `allow` lines of the site in use (`site`), then the initial list (`DASHBOARD_FIRST_ALLOW`). A value of separators
    only counts as not given. `DASHBOARD_ALLOW=default` is the initial list, and counts as given. The port has its
    own chain: given, the file, the site, 8471. "The site in use" is the file nginx loads (a plain file that replaced
    the link in `sites-enabled` wins), and only its lines before the first `location`, up to `deny all;`.
  - *The adoption*: at the first update, in `dashboard_setup`, when the file has no list, the site has one and the
    file has no line that cannot be read, the site's list and port are saved before the site is rewritten. The run
    then prints `dashboard: who may open it: <list> (kept in <file>)`. An `allow` line of the old site that does not
    look like an address is not carried and is counted in a warning, not named. `allow all` of the old site is
    carried.
  - *What is validated, and where*: `dashboard_network_check`, called by `install.sh` before anything changes
    (`… || exit 2`). It stops the run, with the site and the file untouched, on: a line of the file that is not a
    comment or one of the two settings in the form above, or **a setting written twice** (`dashboard_network_bad_line`
    gives the number of the line; the message names it); a word of the list that is not an address or a network
    (`dashboard_network_valid`, which uses `valid_ipv4` and `valid_ipv6`; the message names the word and where it was
    read: `DASHBOARD_ALLOW`, the file, or the site); a port that is not 1 to 65535. With a list given, a line that
    cannot be read is only a warning, and the file is written again. **Nothing is "left out": a damaged file stops
    the installer.**
  - *`all` and wide networks*: `dashboard_network_valid` accepts the word `all` and every prefix from 0.
    `dashboard_network_say` prints `WARNING: the monitoring page answers every address, or nearly (<entry>)` for
    `all`, an IPv4 prefix shorter than 8 and an IPv6 prefix shorter than 7, whether the list was given or kept, after
    the site is written.
  - *The functions*: `dashboard_network_read <setting>`, `dashboard_network_save <addresses> <port>`,
    `dashboard_network_valid <word>`, `dashboard_network_bad_line`, `dashboard_words <text>`, all in `dashboard.sh`;
    they use the values `PAGE_NETWORK` and `DASHBOARD_FIRST_ALLOW` of that script. `dashboard_network_check` and
    `dashboard_network_say` read the values of one run of the installer (`DASHBOARD_FROM`, `DASHBOARD_ALLOW`,
    `DASHBOARD_PORT`, `DASHBOARD_OLD_*`) and their texts speak of the installer: the command cannot call them.
    `valid_ipv4` and `valid_ipv6` are in `install.sh`, after the line that sources `dashboard.sh`, and
    `source_problem` (the trusted sources, `MCP_ALLOW`) uses them too. Sourcing `dashboard.sh` computes values at
    once: it reads the site, the file and the environment.
  - *When nginx refuses the site*: the site and its link are removed, the reason is printed, the run fails, and the
    file is left as it was.
  - *Low points it leaves*: an address a person takes out of the site by hand comes back at the next run, silently,
    because the file wins (only the other way is said: an address of the site that the file does not have); the site
    does not name the file. **Not a low point any more**: two `DASHBOARD_ALLOW` lines. The fix refuses the second
    one by its line number; it does not take the last silently.
  - By the owner's decision of 2027-01-01 this feature changes one thing the fix does: `all` and a network that means
    everyone are refused when newly given.
- **The machine already asks Azure which machine it is.** `machine_id` in `deploy/linux/xrc-page` asks
  `http://169.254.169.254/metadata/instance/compute/resourceId` with the header `Metadata: true`, no proxy, 5 seconds.
  `MachineRole.IsMachineId` in `src/IntrusionSentinel.Core/Page/MachineRole.cs` is the form of that identifier.
- **The guided setup knows the identifier** (`VM_SCOPE` in `deploy/azure/setup.sh`) and already runs scripts on the
  machine through Azure's agent (`on_machine`), with every value checked before it is written into the script.
  When the release on the machine is older it installs the new one: the setup is also a way to update.
- **The template** (`deploy/azure/sentinel-vm.bicep`) makes one network security group, `<machine>-nsg`, with a rule
  for port 443 only when `allowedHttpsSources` is given, and no rule or parameter for port 8471.
- **The check** (`deploy/linux/xrc-check`) prints `ok`, `note` and `OFF` lines; `--quiet` hides the first two. One
  line is already printed in both forms on purpose (`PRESENT`).
- **The page.** `drawAzure` in `src/IntrusionSentinel.Server/wwwroot/index.html` writes the rows of the attempts on
  Azure with no handler. A row of the machine's attackers opens `openInvestigation`, in the overlay `inv-wrap`, which
  closes with Escape. Every field of a place is in `CloudPlaceView` (`CloudPlaces.cs`); `azRule` and `azCountOf` hold
  the words for the three rules that make a place, in both languages. `GET /api/azure-places` is one of the map's
  routes (`PageSignIn.MapRoutes`): a viewer reads it in the public view.
- **`CloudRules.Checks`** is the guidance of each rule for an agent: English, and it names fields of the agent's
  report (`entered`, `functions`) that the page does not receive.
- **The lab's copy of the site** (`lab/server/nginx-sites/tunnel`) has no list: it is not changed.

## Decisions

### Where "in force" lives

- **Decision**: a marker in `/run/sentinel-page/`, included by the site with a pattern.
- **Rationale**: `/run` is memory. An image, a restore or a boot never carries it. nginx accepts an `include` with a
  pattern that matches no file; an `include` of a plain path that is missing is an error, which is why the pattern.
- **Alternatives**: `allow all` in the site (a copy starts open); the service answering 403 (nginx answers first).

### Proof of being on Azure

- **Decision**: the chassis asset tag of Azure's virtual machines and the metadata answer, both.
- **Rationale**: the metadata address is link-local: on another network anything on the same segment can answer
  there. The hardware record is read from the machine itself. It is how cloud-init tells Azure from other platforms.
- **Not verified here**: the exact value of the tag (`7783-7084-3265-9085-8269-3286-77`, as cloud-init's source has
  it) was not read on a real machine. Task T039, done by a person, confirms it. The value is one constant in
  `deploy/linux/xrc-page`.
- **Alternatives**: the signed document of the metadata service, which needs a certificate chain checked in bash.

### When the machine is checked

- **Decision**: once at every boot, before nginx, and at every update. No timer. Three tries, five seconds apart.
- **Rationale**: the owner asked for nothing periodic. A copy, a restore or a move begins with a boot, and at a boot
  the marker does not exist: the protection against a copied machine needs no more than the boot-time check. A
  running machine does not become another machine.
- **What is given up**: a second chance. When Azure's metadata service does not answer at a boot, nothing asks
  again until the next boot, update or run of the setup.
- **Alternatives**: a timer every five minutes (the first plan; taken out by the owner); a unit that waits for an
  answer without end (a boot that hangs).

### Reading the network security groups

- **Decision**: plain reads of each group, evaluated by pure code on the machine.
- **Rationale**: Reader is enough. The rules of Azure, as Microsoft's documentation of network security groups
  describes them (written here from memory, not read again in this session; T008 checks them against the
  documentation a person gives): inbound rules are tried by priority, lowest number first, and the first that matches decides; the custom
  ones are 100 to 4096; three default rules follow (the virtual network, the load balancer, deny all). A rule names
  one source or a list (`sourceAddressPrefix`, `sourceAddressPrefixes`), an address, a network, `*`, or a service
  tag such as `Internet` or `VirtualNetwork`. A rule matches only when protocol, source, source port, destination and
  destination port all match; one that does not match is passed over. Traffic from outside passes the subnet's group,
  then the card's.
- **Simplifications, each towards "wider"**: the destination and the source ports of a rule that lets in are not
  looked at: its destination is taken as the machine; a rule that refuses counts only for every destination (`*` or
  `Any`) and every source port (`*` or `0-65535`), also when it is written for the machine's own address; a rule that
  refuses some sources before a rule that lets everyone in is still `everyone`; the tag `Internet`, as `*`, `Any`,
  `0.0.0.0/0` and `::/0`, is `everyone` (FR-007, AC-004); any other service tag that is not the virtual network or the
  load balancer is `wide`; a rule that cannot be parsed is `wide`, and never refuses anything.
- **`wide`**: an IPv4 network shorter than /16, an IPv6 one shorter than /32, or a service tag.
- **A very wide network let in is `everyone`**: an IPv4 prefix shorter than /8, an IPv6 one shorter than /16, except
  inside `fc00::/7`: the thresholds of plan decision 6. A rule that refuses closes a whole family only with a prefix
  of 0.
- **What is shown**: the service tags and wide networks first, at most 20 sources, and a line that says whether more
  are there.
- **Alternatives**: the effective rules of the card, which is an action on the machine's network card and needs the
  machine running.

### The refusal

- **Decision**: `error_page 403` to an internal location that answers plain text, with `geo` to tell the list's
  refusal from a refused method.
- **Rationale**: `limit_except … { deny all; }` also answers 403, to a person who is in the list. The text must not
  say that the list is closed then. The tests of the site assert `limit_except`, so it stays.
- **Alternatives**: the same text for every 403 (false for a refused method); a page of the service (the list refuses
  before the service).

### The words of "what to do"

- **Decision**: three sentences in the page, both languages, and a test that every rule of `CloudPlaces` has one.
- **Alternatives**: `CloudRules.Checks` in the answer (English, for an agent, names fields the page lacks).

## Open, and who closes it

| What | Who |
|---|---|
| The fix's facts | Done by T001: plan, "Reconciled with the fix" |
| AC-011 and FR-017 say "left out and named"; the fix stops the installer on a damaged file | The owner: plan, "Reconciled with the fix", point 7 |
| Whether nginx's `geo` takes every form the fix accepts (`::ffff:192.0.2.9`, a `/128`) | T039, a person |
| The name and the values of the verdict of specification 018 | T038, when 018 is on `main` |
| The asset tag, the pattern `include`, the refusal in a real nginx, the unit at a real boot | T039, a person |
