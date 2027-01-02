# Feature Specification: Who may open the page is set in one place, and a row of Azure opens a detail

**Feature Branch**: `019-page-access`

**Created**: 2027-01-01

**Status**: Approved by the owner on 2027-01-01, with the answers in Clarifications; narrowed by him with the plan
on the same day (see "Approved with the plan, 2027-01-01")

**Input**: User description: "If I configure the firewall on Azure, from the network settings of the virtual machine, those rules are enough for me. Why must I configure the firewall and nginx on the machine once more? If we are in Azure we must trust the firewall of Azure; in the other cases, with Sentinel on a standalone server, we consider the server's own firewall. Sentinel must look at the logs: we must leave the system-administration part to Azure, otherwise we double the work and the complexity. And if I click on the list of the intrusions I get no detail."

It builds on [Sign-in to the page with Microsoft Entra ID](../005-entra-page-sign-in/spec.md),
[The guided setup of Azure](../007-azure-guided-setup/spec.md),
[The attempts on the application on Azure, on the map](../009-azure-places/spec.md) and
[Lines from the attempts on Azure to the application](../017-azure-map-lines/spec.md). It changes who decides which
address may reach the page's sign-in, so a person approved this specification before anything is built.

The names and addresses below are invented.

## The answer in one table

**On Azure, the inbound rule for the page's port in the network security group of the machine is all a person
writes.** Nothing is configured on the machine, and no command is run there.

| Where the machine runs | The one place where access to the page is set | What a person runs on the machine |
|---|---|---|
| On Azure, set up by the guided setup of Azure | The network security group of the machine, in Azure (portal: the machine, *Networking*): one inbound rule for the page's port, from the addresses that may open it | **Nothing** |
| A standalone server, with nothing in front | The machine's own list | `sudo xrc-page allow add`, `remove`, `list` |

The command `xrc-page allow` is for the standalone server only. On a machine on Azure it is not needed and not used,
and it says so when someone runs it there.

## Why

**The principle.** Intrusion Sentinel looks at the logs. On Azure it does not repeat a control that Azure already
gives and that a person already configures there. Who may reach the page's port is the job of the firewall of Azure
(the network security group in front of the machine). So on Azure a person configures access to the page in **one**
place, Azure, and the machine asks nothing more of them. On a standalone server nothing stands in front, and the
machine's own list is that one place. What Intrusion Sentinel still does on Azure is read and say: which lock is
deciding, and when the port looks open wider than a person probably meant. Saying so is watching, not administering.

The owner opened the page of a machine on Azure and found two things that this specification answers.

**Two locks for one decision.** The owner wrote, in the network security group of the machine, one inbound rule for
the page's port from three addresses. The page still refused them: the same addresses had to be written again on the
machine, with a terminal, and kept there. Both lists are kept by hand, by the same person, and say the same thing.

**A row that opens nothing.** Under the map, a row of an address that attacks the machine opens a detail. A row of the
list "attempts on the application on Azure" opens nothing, though the watch knows more than the row shows.

A third thing, that the machine's list was lost at every run of the installer, is corrected apart (see Dependencies).

### The owner's decision, and what it costs

On 2027-01-01 the owner decided: on Azure the page trusts the firewall of Azure, by default, and the machine's own
list does not refuse an address that the firewall of Azure let in. Choosing the installation on Azure is the person's
choice: no further question is asked. On a standalone server the machine's own list decides, as today. The project had
stated the trade-off before (two network locks, opened in two places). The decision was taken knowing it. This
specification records it and makes it safe, without adding a step for the person.

What makes it safe:

- **Nothing is shown before signing in.** This is already true. The network lock decides who reaches the sign-in, and
  the sign-in decides who sees anything. "Two locks, never one" still holds: a network rule and an identity.
- **Only the guided setup of Azure, or a person on the machine, puts a machine in this mode.** No MCP tool, no key and
  no page can. The installer run by hand never does it by itself.
- **The mode belongs to one machine of Azure.** It is bound to that machine's Azure identifier. A copy of the machine
  started elsewhere, or outside Azure, is not in this mode. The person does nothing for this and does not see it.
- **The setup looks before it acts.** It reads the network security group with the person's sign-in. It refuses the
  mode when the page's port is open to everyone while people sign in with a password, and says what to change.
- **It is said first.** The machine's check says which lock decides.
- **The advice stays.** Turn the Microsoft Entra ID sign-in on before the port is opened to everyone: a password kept
  on the machine should never be what stands between the page and the internet.

What is lost:

- A mistake in the network security group (a rule wider than meant) shows the sign-in to everyone that rule lets in.
  Before, the machine's list would still have refused them.
- Whoever may change the network security group decides alone who reaches the sign-in. Before, an administrator of
  the machine had to agree.
- The machine cannot read the network security group. After the setup ends, it can only say what the setup read, with
  its date. A rule opened to everyone after the setup ran is noticed by nothing on the machine; the next run of the
  setup reads it.

### What this does not change

- Nothing is shown before signing in, and who sees what after signing in (a viewer, an administrator) stays as it is.
- The page only reads. No MCP tool is added, and no tool, key or page changes who may open the page.
- The MCP server on port 443 keeps its own list (`MCP_ALLOW`) and its key.
- The machine changes nothing in Azure, and its identity gets no new role. The guided setup changes no rule of the
  network security group.
- The map, its marks and its lines stay as specifications 009 and 017 left them.
- A place of Azure still carries nothing that whoever made the attempt chose.

### Dependencies

- **The machine's list is kept across updates.** Another change, a bug fix on its own branch, makes the installer
  keep the list that was in force when a person gives none. This specification starts from a list that is kept and
  does not build that. What is new here is the command that changes the list, its validation, and the lock that
  decides.
- **The machine's template has no rule and no parameter for the page's port.** The person writes the rule in the
  portal, which is their one place. The template writes the network security group whole: if a person deploys the
  template again on that machine, a rule written by hand is removed, and the page closes to those addresses until the
  rule is written again. The guided setup deploys the template only for a new machine, so running the setup again
  does not remove the rule.

### Terms

- **The cloud firewall**: the network security group of Azure in front of the machine, on its network card or on its
  subnet.
- **The machine's list**: the addresses and networks that the machine itself lets reach the page's port.
- **The lock that decides**: which of the two says who may reach the page's sign-in. On Azure, after the guided
  setup: *the cloud firewall*. On a standalone server: *the machine's list*.
- **The Azure machine of the setup**: the machine's Azure identifier, as the guided setup gave it to the machine.

## Clarifications

### Session 2027-01-01

- Q: On Azure, must a person also run a command on the machine, or answer a question, for the rule in the network
  security group to be enough? → A: No. On a machine set up by the guided setup of Azure the cloud firewall decides by
  default. The rule in the network security group is all a person writes. The command for the machine's list is for a
  standalone server.
- Q: How does the machine know that a cloud firewall stands in front of it? → A: It does not read the firewall and gets
  no new role. The mode is bound to the Azure identifier of the machine of the setup, checked at every start and at
  every update. Where the identifier differs or does not answer, the mode is not in force. Only the guided setup reads
  the firewall, with the sign-in of the person who runs it.
- Q: With the cloud firewall deciding, is the Microsoft Entra ID sign-in required? → A: It is advised, with one hard
  edge. The setup refuses the mode when it reads the page's port open to everyone while people sign in with a
  password. When the machine's own log later shows the same, the check reports a part that is off, not a note.
- Q: What is the kept list at the first update of a machine that already has a list? → A: The entries in force on the
  machine at that moment, each checked, and shown. The default list is not put in their place.
- Q: Is keeping the list across updates part of this work? → A: No. It is corrected apart, as a bug fix. This
  specification depends on it.

### Approved with the plan, 2027-01-01

The owner read the plan and narrowed the feature: he asked for less system administration, and the first plan added
more on the machine than it removed. Where an answer here differs from the session above, this one holds.

- Nothing runs periodically on the machine for this feature. The machine checks that it is the Azure machine of the
  setup at every start, before the page is served with the cloud firewall deciding, and at every update. Nothing
  else checks it.
- Left for later, out of this feature: the count, from the page's own log, of the public addresses that reach the
  sign-in and never sign in (FR-020, FR-021, and the abuse case AC-013); and showing the lock in the administrator's
  part of the page (FR-022). The second half of the third answer above ("when the machine's own log later shows the
  same…") goes with them. The port opened to everyone after the setup ran is an accepted limit: nothing on the
  machine notices it; the next run of the setup does.
- A machine on Azure updated with the installer on the machine keeps the machine's list until the next run of the
  guided setup from the workstation, which also installs the release. The installer and the check say so in one
  line. The installer never turns the mode on by itself.
- The word `all` and a network that means everyone: from this version the installer and the command refuse them when
  newly given. A kept list that already holds `all` is not closed by an update; the check reports it first. This
  changes what release 0.22.1 accepts with a warning.
- Turning the cloud mode on by hand with the command is refused while people sign in with a password. With the
  Microsoft Entra ID sign-in it is allowed, and the check then says that the firewall was never read.
- The guided setup names no command for a person to run on the machine: on Azure nothing is run there. Scenario 10
  of User Story 1 is changed for this.
- A run of the setup on a machine already in the mode, which reads the port open to everyone with the password
  sign-in, or no network security group, gives the decision back to the machine's list and says why.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - On Azure, the rule in the network security group is all a person writes (Priority: P1)

A person runs a machine on Azure, set up by the guided setup. To let the office open the page they write one inbound
rule for the page's port in the network security group of the machine, from the office's addresses. The page's
sign-in answers those addresses. They run nothing on the machine and keep no list there. To let another office in, or
to take one out, they change that rule and nothing else. An update changes nothing of this.

**Why this priority**: It is the owner's question and the owner's decision.

**Independent Test**: On a machine that answers as the Azure machine of the setup, with no entry added to the
machine's list, a request from `203.0.113.10` that reaches the machine gets the sign-in. After an update, the same.
On the same machine started as a copy elsewhere, the request is refused.

**Acceptance Scenarios**:

1. **Given** a new machine made by the guided setup of Azure, **When** the setup ends, **Then** the cloud firewall
   decides, without a question about it, and the setup says so in one line with where the rule is written in Azure.
2. **Given** that machine and a rule in the network security group that lets in `203.0.113.10`, `203.0.113.11` and
   `198.51.100.20` on the page's port, **When** one of them opens the page, **Then** it gets the sign-in, and nothing
   of the page is shown before signing in.
3. **Given** that machine and no rule for the page's port, **When** an address on the internet tries, **Then** the
   cloud firewall refuses it: the page is closed to the internet, as the template leaves it.
4. **Given** a machine on Azure set up before this version, **When** a person runs the guided setup on it again,
   **Then** the cloud firewall decides from then on, and one line says that the machine's list no longer decides and
   that the rule in Azure is enough.
5. **Given** a machine where the cloud firewall decides, **When** the installer runs again, by the setup or by hand,
   **Then** the mode is kept and one line says so.
6. **Given** the setup reads that the page's port is open to everyone while people sign in with a password, **When**
   it reaches this step, **Then** it does not turn the mode on, the machine's list goes on deciding, and it says why
   and the two ways out: narrow the rule in Azure, or turn the Microsoft Entra ID sign-in on; then run the setup again.
7. **Given** the setup reads that the port is open to everyone and people sign in with Microsoft Entra ID, **When** it
   turns the mode on, **Then** it says plainly that the whole internet reaches the sign-in.
8. **Given** the setup finds no network security group in front of the machine, **When** it reaches this step,
   **Then** it does not turn the mode on and says that nothing stands in front of the machine.
9. **Given** a machine where the cloud firewall decides, **When** someone runs `xrc-page allow add`, `remove` or
   `list` there, **Then** the command changes nothing and says: on this machine the firewall of Azure decides, the
   list is not needed and not used, write the rule in the network security group; and how to go back to the machine's
   own list for whoever wants two locks.
10. **Given** a person who wants two locks on Azure, **When** they choose the machine's list with the command,
    **Then** the list decides at once, the command for the list works, and a later run of the setup keeps that choice
    and says so in one line. The setup names no command: the way back is in the guide and in what the command on the
    machine says.
11. **Given** a copy of the machine started from an image, restored or moved, so that it no longer answers as the
    Azure machine of the setup, **When** it starts, **Then** the mode is not in force, the machine's list decides
    before the page answers anyone, and the check says so first. The person did nothing for this.

---

### User Story 2 - On a standalone server, one command for the machine's list (Priority: P2)

**This story is the standalone case.** On a server with nothing in front, the machine's list is the one place. A
person adds, removes and lists the addresses that may open the page with one command, in the style of the existing
ones (for example `sudo xrc-page allow add 203.0.113.10`). The change is in force at once, without the installer, and
the installer reads that list at every later run.

**Why this priority**: The standalone server needs its one place to be a command, not a run of the installer with
every option repeated.

**Independent Test**: On a standalone server with the default list, add `203.0.113.10` with the command: the page
answers that address at once. Run the installer with no setting for the list: the page still answers it, and the
command lists it.

**Acceptance Scenarios**:

1. **Given** a standalone server with the default list, **When** a person adds `198.51.100.0/24`, **Then** the page
   answers that network at once, and the command says what the list is now.
2. **Given** a list that holds `203.0.113.10`, **When** a person removes it, **Then** the page refuses that address at
   once and the other entries are unchanged.
3. **Given** any machine, **When** a person lists, **Then** the command shows which lock decides, the page's port and,
   where the list decides, each entry.
4. **Given** a text that is not an address or a network (`office`, `203.0.113.10;`, `203.0.113.300`, a host name),
   **When** a person gives it, **Then** nothing is written, and the message names the text and says what to write,
   with an example.
5. **Given** a list changed with the command, **When** the installer runs with no setting for the list, **Then** it
   reads that list and says that it was kept.
6. **Given** a person who gives the list to the installer, as today, **When** the installer runs, **Then** that list
   takes the place of the kept one, and the installer says that it replaced the list.
7. **Given** a person who removes every entry they added, **When** they list, **Then** the machine itself can still
   open the page.
8. **Given** a machine updated to this version that had a list in force, **When** the update ends, **Then** the kept
   list is those entries, each checked, and they are shown.

---

### User Story 3 - A row of the attempts on Azure opens a detail (Priority: P2)

A person clicks a row of the list "attempts on the application on Azure". A detail opens, as it does for a row of the
machine's attackers. It shows what the watch already knows of that place and nothing that whoever made the attempt
chose: the rule in plain words, the level, how many requests, the first and the last, which watch, why the place is a
city and not an address when the log hides it, and what to do.

**Why this priority**: The owner clicked and got nothing. The facts exist and the page does not show them together.

**Independent Test**: With a watch that holds a refused database login from `198.51.100.7` and an exploring place of
one city, a click on each row opens a detail with the seven items above in the page's language, and neither detail
holds a path, a fragment of a request, an account name or a program name.

**Acceptance Scenarios**:

1. **Given** a row of a precise place, **When** a person clicks it, **Then** the detail shows the address, the rule in
   words, the level, the count with what it counts, the first and the last time, the watch, and what to do.
2. **Given** a row of a wide place, **When** a person clicks it, **Then** the detail also says that the log hides the
   address, so the place is a city, or the middle of a country when the city is not known.
3. **Given** a place counted together for several states with a city of that name, **When** the detail opens, **Then**
   it says so, as the list does.
4. **Given** an answer that carries the verdict of the release-scan check of specification 018 for that place,
   **When** the detail opens, **Then** it shows the verdict in plain words. **Given** an answer without it, **Then**
   the detail has no such line and no empty label.
5. **Given** a viewer, **When** they open a detail, **Then** it shows no more than the list gives a viewer: the
   watch's name as the public view gives it, and no source that is not watched by name.
6. **Given** a detail that is open, **When** the person presses Escape or clicks outside it, **Then** it closes. A
   person who uses only the keyboard can open and close it.
7. **Given** a detail that is open, **When** the watch stops answering, **Then** the detail says that its facts are
   no longer current, as the list does.

---

### User Story 4 - The machine says which lock decides (Priority: P2)

The machine's check says which lock decides. Where the cloud firewall decides, the check says first and plainly
that the page is open to whatever that firewall lets in, how people sign in, and what the guided setup last read of
the firewall, with its date.

**Why this priority**: The machine gives up a lock. In exchange it must never let a person believe the lock is there.

**Independent Test**: On a machine where the cloud firewall decides, the first line of the check about the page names
the cloud firewall and the way people sign in, also in the quiet form. On a copy of that machine the first line says
that the mode is not in force.

**Acceptance Scenarios**:

1. **Given** a machine where the cloud firewall decides, **When** the check runs, also in its quiet form, **Then** its
   first line about the page says that the page is open to whatever the firewall of Azure lets in, and that nothing
   is configured on the machine for it.
2. **Given** that machine with the password sign-in, **When** the check runs, **Then** it repeats the advice: turn the
   Microsoft Entra ID sign-in on before the port is opened to everyone, and how.
3. **Given** a machine where the machine's list decides, **When** the check runs, **Then** it says so in one line,
   with how many entries the list has beyond the default.
4. **Given** what the guided setup read of the cloud firewall, **When** the check shows it, **Then** it gives the date
   of that reading and says that the machine cannot read the firewall itself.
5. **Given** a machine that should be in the mode and no longer answers as the Azure machine of the setup, **When**
   the check runs, **Then** it says first that the mode is not in force, that the machine's list decides, and that
   running the guided setup again puts it right.
6. **Given** a kept list that holds `all`, **When** the check runs, **Then** it says first that the list lets
   everyone in.
7. **Given** a machine on Azure where nobody chose a lock, **When** the check runs, **Then** one line says that the
   rule in the network security group can be the one place, by running the guided setup from the workstation.

---

### User Story 5 - A refused address is told which lock is closed (Priority: P3)

A person opens the page from an address that the machine's list refuses: on a standalone server, or on a machine
where the list decides. In place of a bare "Forbidden" the answer says that the machine's own list is the lock that
is closed, shows the address the machine saw, and says what an administrator runs on the machine. It shows nothing
else.

**Why this priority**: It saves a search in a log on the machine. The other stories work without it.

**Independent Test**: From `203.0.113.50`, not in the list, a request to any path of the page's port gets a refusal
whose text names the lock, that address and the command, and holds no title, logo, name of the organisation, version,
host name or data.

**Acceptance Scenarios**:

1. **Given** an address that the machine's list refuses, **When** it asks for any path of the page, **Then** the
   answer is a refusal with a fixed text: which lock is closed, the address the machine saw, the command to add it.
2. **Given** that answer, **When** it is read, **Then** it holds nothing of the installation: no title, logo, name,
   version, host name, account or data, and no link.
3. **Given** a request that carries a forwarded address, a strange host name or markup in its path, **When** it is
   refused, **Then** the answer shows only the address of the connection and repeats nothing of the request.
4. **Given** the cloud firewall refuses an address, **When** the browser waits and gives up, **Then** nothing of the
   machine is involved, and the guide says that a timeout means the rule in Azure.

---

### Edge Cases

- A machine on Azure installed by hand, never through the guided setup: the machine's list decides, as on a standalone
  server, until a person runs the guided setup on it or chooses the cloud firewall with the command. The installer
  says in one line that on Azure the rule in the network security group can be the one place, and how.
- The machine's Azure identifier does not answer at a start: it is asked a fixed number of times. With no answer the
  mode is not in force until the next start, the next update or the next run of the setup. See FR-005.
- A network security group on the subnet and another on the network card: the setup reads both, and "open to
  everyone" means open through both.
- A rule for the page's port from a range that is wide but not everyone: the setup shows it and warns, and goes on.
- The default rules of a network security group let in the machine's own virtual network and the networks joined to
  it. With the cloud firewall deciding, those reach the sign-in, as the private networks do today.
- A person opens the port to everyone in Azure after the setup ran: the setup is not there to refuse, and nothing on
  the machine notices it. The next run of the setup reads it. An accepted limit.
- A load balancer or a gateway in front of the machine: every request arrives from its address, and the refusal shows
  that address.
- The kept list cannot be read, or holds a line that is not an address or a network: the installer and the command
  stop, name the line, and change nothing; the page stays as it was. Leaving the line out would use a list the person
  did not write, which can be wider than the one they meant. A damaged list never opens the page wider.
- In a container the list can come from the container's settings at every start: the command says that an entry it
  adds lasts until the next start, and names the setting to change.
- Both IPv4 and IPv6 addresses and networks are accepted. A network that means "everyone", and the word `all`, are
  not accepted when newly given, by the command or by the installer. A kept list that already holds `all` stays in
  force and the check reports it first.
- The page is not installed (`--no-dashboard`): the command says so and changes nothing.
- A detail is asked for a place that left the list at the last refresh: the detail stays open with the lines it had and
  says that the place is no longer in the period.
- A watch written by an older version gives a place without a field the detail shows: that line is left out, not
  shown empty.

## Requirements *(mandatory)*

### Functional Requirements

**On Azure, the cloud firewall decides**

- **FR-001**: On a machine set up by the guided setup of Azure the cloud firewall MUST be the lock that decides, by
  default, without a question about it, without a command on the machine and without a list kept there. The setup
  MUST say so in one line, with where the rule is written in Azure.
- **FR-002**: While the cloud firewall decides, the machine's list MUST NOT refuse an address that reached the
  machine. The sign-in, its slowing of wrong passwords and the ban of an address that goes on trying MUST stay.
- **FR-003**: A machine on Azure set up before this version MUST get the mode at its next run of the guided setup,
  which MUST say in one line that the machine's list no longer decides. An update by the installer alone MUST NOT
  turn the mode on.
- **FR-004**: The mode MUST be bound to the Azure identifier of the machine, as the guided setup gave it. The machine
  MUST check at every start and at every update that it answers as that machine. It MUST NOT be given a new role and
  MUST NOT read the network security group.
- **FR-005**: On a machine that does not answer as the Azure machine of the setup (imaged, restored or moved
  elsewhere, or outside Azure) the mode MUST NOT be in force: the machine's list MUST decide before the page answers
  anyone, and the check MUST say it first. One failed reading of the identifier MUST NOT drop the mode; the limit is
  fixed and stated. Nothing of this asks a step of the person, and nothing runs periodically for it.
- **FR-006**: Before it turns the mode on, the guided setup MUST read, with the sign-in of the person who runs it,
  every network security group in front of the machine for the page's port. It MUST change no rule. What it read
  MUST be kept on the machine with its date.
- **FR-007**: The setup MUST NOT turn the mode on, and MUST leave the machine's list deciding, when it reads the
  page's port open to everyone while people sign in with a password, and when no network security group stands in
  front of the machine. It MUST say why, and what to change before running it again.
- **FR-008**: The setup MUST warn, and go on, when it reads the page's port open to everyone with the Microsoft Entra
  ID sign-in on, and when a rule lets in a wide range.
- **FR-009**: Only the guided setup of Azure and a command run on the machine by its administrator MUST be able to
  change the lock that decides. No MCP tool, no key of any role, no page, no fix of the catalogue and no action MUST
  be able to change it or the machine's list. The command MUST refuse the cloud firewall on a machine that does not
  answer as a machine on Azure, and while people sign in with a password. The installer MUST NOT turn the mode on.
- **FR-010**: A person MUST be able to go back to the machine's list with one command, for two locks. The list MUST
  then decide at once. A later run of the setup MUST keep that choice and say so in one line.
- **FR-011**: This feature MUST NOT add a setting that a person has to keep in two places. With the cloud firewall
  deciding, nothing about who may open the page is asked of the person on the machine.

**On a standalone server, the machine's list**

- **FR-012**: A person on the machine MUST be able to add, remove and list the addresses and networks that may open
  the page, with one command of the existing family, run as an administrator of the machine.
- **FR-013**: On a machine where the cloud firewall decides, that command MUST change nothing and MUST say that the
  list is not needed and not used there, that the rule is written in the network security group, and how to go back
  to the machine's list.
- **FR-014**: An entry MUST be one IPv4 or IPv6 address or network in its usual form. Anything else MUST be refused
  with a message that names the text and shows what to write, and nothing MUST be written. A network that lets the
  whole internet in, and the word `all`, MUST be refused when newly given, by the command and by the installer. A
  kept list that already holds `all`, or such a network, MUST stay in force at an update, and the check MUST report it
  first.
- **FR-015**: A change made with the command MUST take effect without a run of the installer. If the change cannot be
  applied, what was there before MUST stay in force and the command MUST say so.
- **FR-016**: When a person gives no list to the installer, the kept list, with the changes of the command, MUST be
  the only thing the installer reads for it. A list given to the installer MUST replace it. The installer MUST say
  which happened: kept, or replaced.
- **FR-017**: At the first update to this version the kept list MUST be the entries in force on the machine at that
  moment, each checked as FR-014 says, and shown. A line that does not look like an address is left out and counted;
  one that looks like an address and is not valid stops the update, which names it and changes nothing.
- **FR-018**: The machine itself MUST always be able to open the page. No command removes it from the list.

**Saying which lock decides**

- **FR-019**: The check MUST say which lock decides in its first line about the page, at every run and in its quiet
  form. With the cloud firewall deciding it MUST say that the page is open to whatever that firewall lets in, name
  the way people sign in, and with the password sign-in repeat the advice about Microsoft Entra ID. It MUST show what
  the setup last read of the firewall only with the date of the reading, and MUST say that the machine cannot read
  the firewall itself. When the mode was turned on by hand it MUST say that the firewall was never read.
- **FR-020**: Left for later (approved with the plan): the count, from the page's own log, of the public addresses
  that reach the sign-in and never sign in.
- **FR-021**: Left for later, with FR-020.
- **FR-022**: Left for later (approved with the plan): the lock shown in the administrator's part of the page.
- **FR-023**: An address refused by the machine's list MUST get a fixed text that says which lock is closed, the
  address of the connection, and the command an administrator runs on the machine. The answer MUST hold nothing else
  of the installation and MUST repeat nothing of the request.

**The detail of a row of Azure**

- **FR-024**: A click on a row of the attempts on the application on Azure MUST open a detail with: the rule in plain
  words, the level, the count and what it counts, the first and the last time, the watch, the place and its kind,
  the regions of what was tried when they are known, and what to do.
- **FR-025**: For a wide place the detail MUST say that the log hides the address, and whether the mark is on a city
  or in the middle of a country.
- **FR-026**: The detail MUST NOT show, and the page MUST NOT be sent for it, anything that whoever made the attempt
  chose: no path, no fragment of a request, no account name, no program or function name. The constraint of
  specification 009 (FR-004) and of 017 (FR-019) stays.
- **FR-027**: "What to do" MUST be the toolkit's own fixed words for the rule, in Italian and in English. A rule the
  page does not know MUST get no invented advice.
- **FR-028**: When the answer carries the verdict of the release-scan check of specification 018 for a place, the
  detail MUST show it in plain words. When the answer does not carry it, or carries a value the page does not know,
  the detail MUST show nothing for it.
- **FR-029**: The detail MUST show a person no more than the list gives them for their role, MUST be usable with the
  keyboard alone, and MUST close with Escape. The page MUST ask nothing it does not already ask, unless the plan
  shows that a fact of the detail is missing from the present answer; then the same read-only answer carries it.
- **FR-030**: No MCP tool is added or changed. The page only reads.

**Documentation and tests**

- **FR-031**: The install guide, the guide of Azure (architecture, platform, machine), the reference, the example
  settings and the changelog MUST open the subject with the table of this specification. They MUST describe the lock
  that decides, what is lost with the cloud firewall, the command for the standalone list, and that the template has
  no rule for the page's port, so a rule written in the portal is removed if the template is deployed again.
- **FR-032**: Every abuse case below MUST have a test.

### Abuse cases

Each one becomes a test.

- **AC-001**: A machine in the mode is copied from an image, restored or moved, and starts outside Azure or as another
  machine of Azure. The mode is not in force: the machine's list decides before the page answers, and the check says
  it first.
- **AC-002**: On a machine outside Azure something on the local network answers at the address where Azure's machines
  ask who they are. The answer alone sets nothing: an identifier that is not the one the setup gave, or not in the
  form of an Azure identifier, is not the machine of the setup.
- **AC-003**: The network security group has no rule for the page's port. The page is closed to the internet by the
  cloud firewall. Nothing on the machine opens it, and the check does not call this a fault.
- **AC-004**: The network security group has a rule for the page's port open to everyone, and people sign in with a
  password. The setup does not turn the mode on and says the two ways out.
- **AC-005**: The port is opened to everyone after the setup ran, with the password sign-in. The slowing of wrong
  passwords and the ban stay. Nothing on the machine notices the change: an accepted limit. The next run of the
  setup reads it and gives the decision back to the machine's list.
- **AC-006**: No network security group stands in front of the machine on Azure. The setup does not turn the mode on
  and says that nothing stands in front.
- **AC-007**: An agent, a key of any role, a request to the page or to the API asks to add an address or to change
  the lock that decides. No route does it: every such request is refused and changes nothing.
- **AC-008**: A log line, a name in Azure or a message says to run the command that adds an address or changes the
  lock. It is text: nothing runs it, and no fix or action proposes it.
- **AC-009**: A name of a rule or of a network security group in Azure carries a quote, a line break or a command.
  It changes nothing on the machine: it is shown as text, or left out.
- **AC-010**: An entry is given as `203.0.113.10; allow all`, with a line break, a quote, a host name, `all` or a
  network that means everyone. It is refused whole, and nothing is written to the list or to the web server.
- **AC-011**: The kept list is changed by hand and holds a line that is not an address, or cannot be read. The line
  installer and the command stop and name the line, and nothing changes. The page is never opened wider by it.
- **AC-012**: A refused request carries markup or a command in its path, its host name or a forwarded address. The
  refusal holds the fixed text and the address of the connection, and nothing of the request.
- **AC-013**: Left for later, with FR-020. Nothing of this feature reads the page's log.
- **AC-014**: The reading of the cloud firewall kept on the machine is old, or was changed by hand. It is shown with
  its date as what the setup read then, and it never makes the check say that the port is closed.
- **AC-015**: A file of a watch carries, for a place, a path, an account name, markup in the city, or a verdict of the
  release scan that is not one of the known ones. The detail shows none of them, and markup is shown as text.

### Key Entities

- **The lock that decides**: the cloud firewall or the machine's list; for the first, the Azure machine of the setup
  and when the setup set it; for the second on Azure, that a person chose it.
- **The reading of the cloud firewall**: what the guided setup saw for the page's port, and the date. Never current
  by itself.
- **The machine's list**: the entries a person gave, each an address or a network; always with the machine itself.
- **The detail of a place of Azure**: the facts of one row as the watch already gives them, and the toolkit's fixed
  words for its rule.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On a machine set up by the guided setup of Azure, a person lets an office open the page by writing one
  rule in the network security group, with zero commands on the machine and zero questions answered about it.
- **SC-002**: After ten updates in a row of that machine, the addresses that reach the sign-in are still exactly those
  of the rule in Azure.
- **SC-003**: In the tests, a machine that is not the Azure machine of the setup never serves the page with the cloud
  firewall deciding: 0 cases.
- **SC-004**: In the tests, the setup never turns the mode on with the port open to everyone and the password
  sign-in: 0 cases.
- **SC-005**: On a standalone server a person lets a new address in with one command, in under one minute, without
  the installer.
- **SC-006**: A person who reads only the first lines of the check about the page can say which lock decides and
  what the setup last read of the firewall, with its date.
- **SC-007**: Every row of the attempts on Azure opens a detail, and in the tests no detail holds text that whoever
  made the attempt chose.
- **SC-008**: A person refused by the machine's list can tell from the answer alone which lock is closed and what to
  ask of the machine's administrator, and the answer holds no fact of the installation.
- **SC-009**: No text that is not an address or a network is ever written to the list: 0 out of the forms of AC-010.
- **SC-010**: A person who reads only the table at the top of the guide can say whether they must run anything on
  their machine.

## Assumptions

- **Running the guided setup of Azure is the person's choice of the mode.** The setup asks no question about it, as
  the owner decided. A person who does not want it goes back with one command (FR-010).
- **The guided setup reads the cloud firewall and does not write it.** A person writes the rule for the page's port in
  Azure. The machine's template still creates no rule and no parameter for that port. Whether the setup or the
  template should write that rule is left to a later specification.
- **The machine's identity gets no new role**, as in specification 017 (FR-021). What the machine knows of the cloud
  firewall after the setup is the dated reading.
- The list given to the installer replaces the kept one, as the list of the MCP server does today.
- The detail of a row shows what the answer for the map already carries, plus the toolkit's fixed advice for the rule.
  The map's popup of specification 009 stays as it is.
- Specification 018 is not delivered. Its verdict is shown only when an answer carries it; nothing here depends on it.
- The detail is shown to whoever sees the list, a viewer too: it holds nothing beyond what that person already sees,
  put together, and fixed words.
- The refusal text tells a stranger that a monitoring page is on this port. The port's refusal already tells them
  that something is there. The owner asked for the text; it names no organisation and no version.
- The Microsoft Entra ID sign-in exists only for a machine on Azure (specification 005). On a standalone server the
  machine's list does not let the whole internet in when newly given; a list kept from release 0.22.1 that holds
  `all` is reported first by the check.
- In a container the settings of the container stay the source of the list when they give one.
