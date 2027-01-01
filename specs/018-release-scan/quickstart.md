# Quickstart: proving it works

Contracts: [settings and commands](contracts/settings-and-commands.md),
[report and message](contracts/report-and-message.md), [the call](contracts/code-host-call.md).
Names are invented: `example-org/shop-web`, `release-scan.yml`, `shop.example.com`.

## In the repository (an agent may run this; nothing here uses the network)

1. `scripts/check`. Expected: every test passes, the new ones among them. No test calls a host: the code-hosting
   service is a stand-in in each.
2. The decision, with no network: `ReleaseScanTests`. Expected: the case of the specification (a run 13:17 to 13:21,
   requests 13:17 to 13:20 from `203.0.113.40`) gives `scan`; each condition of FR-003 has a case that gives
   `run-does-not-count` with its reason (SC-002).
3. The watch with stand-ins: `CloudWatchTests`. Expected:
   - with nothing configured, the stand-in was called 0 times and the questions to the workspace are today's texts
     (SC-004);
   - with a run that counts, the first round sends one message at the signal's level, with the words and the link
     (SC-001, SC-003);
   - with a stand-in that never answers, the message leaves after the fixed wait, and it is today's (FR-007);
   - with a stand-in that fails in each way, every affected signal says `not-checked` (SC-007).
4. The credential: `ReleaseScanSecretTests`. Expected: the invented token is in no log, message, file, answer or
   output (SC-006).
5. The question: `KqlAnalysisTests` here; `KqlEngineTests` in the workflow "Azure queries".

The lab is not changed by this feature and is not needed to prove it.

## On a machine (a person; the agent never does this)

It needs a repository with a workflow that scans the application, a token the repository's administrator made for
that repository only, with read access to Actions, and a watch of Azure that is running.

1. Before anything: `sudo xrc-check`. Expected: `note … the release-scan check is not configured`. The messages and
   `intrusion_cloud_alerts` are as before the upgrade.
2. `sudo xrc-scan set`. Give the repository, the workflow, the application's host name, and the token when asked.
   Expected: `SCAN-OK the runs of the workflow can be read`, and no line shows the token.
3. `sudo xrc-check`. Expected: `ok … release scan: the runs of the workflow can be read`. With a token of the older
   kind: a `note` that it may do more.
4. `sudo grep -r "<the first characters of the token>" /var/lib/intrusion-sentinel-azure` and
   `sudo journalctl -u intrusion-sentinel-azure | grep "<the same>"`. Expected: nothing.
5. Release the application, so that the workflow scans it. Expected: the alert of the watch arrives as always, at the
   same level; its title ends with "probable release scan"; the link opens the run. Ask `intrusion_cloud_alerts`: the
   signal has `scan.outcome = scan` and the run.
6. Start the workflow by hand. Expected: the alert of today, and `scan.outcome = run-does-not-count`,
   `scan.reason = event`.
7. Take the token away in the service (revoke it), and release again. Expected: the alert of today, at once;
   `scan.outcome = not-checked`, `scan.reason = refused`; the note of the report begins with the check that could not
   be made; `sudo xrc-check` says `OFF … release scan` with its fix; `sudo xrc-check --request` says what to ask of the
   repository's administrator.
8. Only on a machine in the Azure-only mode: after step 2, expected `SCAN-REFUSED` and `not-checked: azure-only`.
   Then `sudo xrc-perimeter allow release-scan`, and step 5 holds.
9. `sudo xrc-scan off`. Expected: the settings and the token's file are gone; step 1 holds again.

What step 5 also answers, for the points the plan could not prove: whether the link can be pressed in the channel
(V17), and whether the firewall's log and the application's log show the scanner under one address (V16). If the
report says `more-than-one-origin` for the scanner alone, they do not.
