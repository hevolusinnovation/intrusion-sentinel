# Quickstart: checking that the feature works

Steps 1 to 6 run here, with stand-in commands, and contact no host. Step 7 is for a person, on a machine of their own.
The expected lines are in the contracts; they are not repeated here.

## Before

The fix that keeps the page's list (release 0.22.1) is on this branch, and the plan was reconciled with it (task
T001, done: [plan.md](./plan.md), "Reconciled with the fix").

## 1. The tests

```bash
scripts/check
```

Passing means that this command passes. The classes of this feature: `PageNetworkScriptTests`, `PageLockScriptTests`,
`PageAllowScriptTests`, `PageCheckScriptTests`, `PageFirewallTests`, `PageAccessBoundaryTests`, and the changed
`PageScriptTests`, `AzureSetupScriptTests`, `SentinelVmTemplateTests`, `CloudPlacesTests`, `PageI18nTests`,
`DashboardScriptTests`.

## 2. Story 1: on Azure the rule is all a person writes

In `PageLockScriptTests`, with a stand-in `curl` that answers as the machine of the setup and a hardware record that
names Azure:

- after `xrc-page lock azure` with the setup's options, the marker exists and the site lets in `203.0.113.10` with no
  entry added to the list;
- after a run of the installer, the same, and one line says that the mode is kept;
- with the marker gone (a boot, a copy) and a stand-in that answers as another machine, or not at all in three
  tries, the marker is not written;
- no timer is installed: the only new unit runs once at boot.

In `AzureSetupScriptTests`: each row of the table of [contracts/setup-firewall.md](./contracts/setup-firewall.md),
no call of the stand-in `az` that writes, and no line that tells a person to run a command.

## 3. Story 2: one command on a standalone server

In `PageAllowScriptTests`: `allow add 203.0.113.10` writes the kept file and the two nginx files and reloads nginx;
every form of AC-010 writes nothing; a kept file with a line that cannot be read changes nothing and names the line
([contracts/page-command.md](./contracts/page-command.md)). In `DashboardScriptTests`: a run of the installer with
no list keeps it and says "kept", a list given says "replaced"; `DASHBOARD_ALLOW=all` given to the installer stops
it before anything changes, and a kept `all` stays.

## 4. Story 3: the detail of a row

`PageI18nTests` and `CloudPlacesTests` ([contracts/place-detail.md](./contracts/place-detail.md)). Then, by hand, on
this machine only: start the lab's console as `docs/lab.md` says, open the page at `127.0.0.1`, click a row of a
precise place and a row of a wide place, close with Escape, open and close with the keyboard alone.

## 5. Story 4: the check says which lock decides

In `PageCheckScriptTests`: the first line about the page in each state of
[contracts/check-lines.md](./contracts/check-lines.md), also with `--quiet`; the reading always with its date; a
mode turned on by hand says that the firewall was never read.

## 6. Story 5: the refusal

In `PageScriptTests`: the site's refusal location, its one variable, and the two cases where the plain 403 stays
([contracts/refusal.md](./contracts/refusal.md)).

## 7. On a real machine: a person, not an agent (task T039)

1. On a machine of Azure of your own, made by the guided setup: write one inbound rule for port 8471 from your
   address in the network security group. Run the guided setup again from your workstation. The page's sign-in
   answers your address; you ran nothing on the machine.
2. `sudo xrc-check` on the machine: its first line about the page names the firewall of Azure.
3. Read `/sys/class/dmi/id/chassis_asset_tag` and compare it with the constant in `deploy/linux/xrc-page`.
4. Restart the machine: the page answers your address again within a minute, and `systemctl list-timers` shows no
   timer of this feature.
5. `sudo nginx -t` passes with no file in `/run/sentinel-page/`.
6. On a standalone server: `sudo xrc-page allow add` with your address; open the page; from another address read the
   refusal.
