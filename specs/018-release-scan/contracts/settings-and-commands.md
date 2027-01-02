# Contract: the settings and the commands a person uses

Invented names throughout: `example-org/shop-web`, `release-scan.yml`, `shop.example.com`.

## Settings

| Setting | File | Meaning |
|---|---|---|
| `Azure__ReleaseScan__Repository` | the watch's (`azure.env`, `azure.d/<name>.env`) | `example-org/shop-web`. With `Workflow` and one target, the check is on |
| `Azure__ReleaseScan__Workflow` | the watch's | `release-scan.yml` |
| `Azure__ReleaseScan__Targets__N` | the watch's | `shop.example.com`. 1 to 5, numbered from 0 with no gap |
| `Azure__ReleaseScan__Events__N` | the watch's | none = `push` |
| `Azure__ReleaseScan__Branches__N` | the watch's | none = `main` |
| `Azure__ReleaseScan__TokenFile` | the watch's | the path of the credential's file. Not a secret |
| (one line, the token) | `azure.scan-token`, `azure.d/<name>.scan-token` | **Secret.** root, group of the service, 0640. Never in the environment |
| `Perimeter__AllowReleaseScan` | `perimeter.env` | `true`: in the Azure-only mode the watch may call `api.github.com`. It does not turn the check on |

None of the lines: the check is off, nobody is called, every message is today's. Some of the three first lines and
not all: the watch does not start, and names the missing setting.

## `sudo xrc-scan` (new, root; it is what a person runs)

```text
xrc-scan set [--instance <name>]     asks the repository, the workflow, the application's host names, the events
                                     and branches that count (Enter: a push to main), then the credential, hidden.
                                     Checks everything, writes, restarts that watch, runs the check
xrc-scan status [--instance <name>]  the settings, whether a credential is stored, whether the Azure-only mode
                                     allows the call. Never the credential
xrc-scan check [--instance <name>]   asks the service once and says whether the runs can be read
xrc-scan off [--instance <name>]     removes the settings and the credential's file, restarts that watch
```

- The credential is read from the terminal with no echo, or from the input when it is not a terminal. Never an
  argument, never printed, never in a temporary file outside `/etc/intrusion-sentinel`.
- `set` writes nothing when any answer is refused. It says so, with the reason, and never repeats the credential.
- `set` prints, before asking for the credential, what to make: "a token limited to the repository
  example-org/shop-web only, with read access to Actions and nothing else".
- `pull_request` and `pull_request_target` are refused. `workflow_dispatch`, `schedule` and `workflow_run` are taken
  with a warning: "whoever can start these can have 'probable release scan' written on their own requests".
- Exit 0 done, 1 refused or failed, 2 usage.

## `IntrusionSentinel.Server azure scan …` (what `xrc-scan` calls; in the style of `azure hosts`)

```text
azure scan list  [--instance <name> | --env-file <file>]
azure scan set   --repository <owner>/<name> --workflow <file> --target <host>... [--event <event>...]
                 [--branch <branch>...] --token-file <path> [--instance <name> | --env-file <file>]
azure scan off   [--instance <name> | --env-file <file>]
azure scan check [--instance <name> | --env-file <file>]
```

- `list`: tab-separated lines, `repository`, `workflow`, `target`, `event`, `branch`, `credential` (`stored` or
  `missing`). Never the credential.
- `set` and `off` change the settings file and nothing else, as `azure hosts` does: every other line stays where it
  is; on a refusal nothing changes. They say how to restart the watch; they do not restart it. Neither reads or
  writes the credential's file: `--token-file` is only the path to record, and must be one of the two the script uses.
- No command takes the credential as an argument or prints it.
- Exit 0 done, 1 refused or failed (with the reason), 2 usage.

### The lines of `azure scan check`

The first word is fixed: scripts read it. One line each, in this order; only the lines that apply.

```text
SCAN-OFF     the release-scan check is not configured: every alert is said as always. To turn it on: sudo xrc-scan set
SCAN-REFUSED the Azure-only mode refuses the code-hosting service. To allow this one host: sudo xrc-perimeter allow release-scan
SCAN-OK      the runs of the workflow can be read (latest run started 2027-01-01 13:17 UTC)
SCAN-OK      the runs of the workflow can be read (it has never run)
SCAN-WIDE    the credential may do more than read the runs of one repository: it is not a token limited to chosen repositories
SCAN-WIDE    the credential may do more than read the runs of one repository: with it the repository can be written
SCAN-LOOSE   these events count and can be started outside a release: workflow_dispatch
SCAN-FAILED  the runs of the workflow cannot be read: the service refuses the credential. Ask whoever administers the repository for a token limited to it, with read access to Actions; then: sudo xrc-scan set
```

`SCAN-FAILED` says one reason of the fixed list of [data-model.md](../data-model.md), each with what to ask of whom:

| Reason | What to do |
|---|---|
| `no-credential` | `sudo xrc-scan set` |
| `refused` | ask the repository's administrator for a new token; `sudo xrc-scan set` |
| `not-found` | was the repository or the workflow renamed or moved? `sudo xrc-scan status`; or the token may not see it |
| `rate-limited` | wait; is the token used elsewhere? |
| `redirect` | the repository was renamed or moved: `sudo xrc-scan set` with its new name |
| `unreachable`, `timeout`, `server-error` | the machine's way out to `api.github.com`; try again |
| `bad-answer` | a newer version of the toolkit |

Exit 0 when nothing is `SCAN-FAILED` or `SCAN-REFUSED`, 1 otherwise, 2 usage. No line holds the credential, a
header, or text the service sent.

## `sudo xrc-check` (changed)

For each watch of Azure, after its sources, as the service's user:

| Line of `azure scan check` | Line of `xrc-check` |
|---|---|
| `SCAN-OFF` | `note     the watch of Azure: the release-scan check is not configured (sudo xrc-scan set)` |
| `SCAN-OK` | `ok       the watch of Azure: release scan: the runs of the workflow can be read` |
| `SCAN-WIDE` | `note     the watch of Azure: release scan: the credential may do more than … (make one limited to that repository, read access to Actions)`, shown also with `--quiet` |
| `SCAN-LOOSE` | `note     the watch of Azure: release scan: these events count and can be started outside a release: …` |
| `SCAN-REFUSED` | `OFF      the watch of Azure: release scan: the Azure-only mode refuses the code-hosting service` / `fix: sudo xrc-perimeter allow release-scan, or sudo xrc-scan off` |
| `SCAN-FAILED` | `OFF      the watch of Azure: release scan: <reason>` / `fix: <what to do>` |

A check that is configured and cannot work is a part that should be on and is off: it counts in "NOT WHOLE" and in
the exit code. One that is not configured is not a fault.

## `sudo xrc-check --request` and `azure request` (changed)

One more entry, when the check is configured and the runs cannot be read:

```text
3. THE RUNS OF THE RELEASE SCAN CANNOT BE READ
   These watches cannot ask whether the organisation's own scan was running:
     - shop (watch default): the service refuses the credential
   Ask: whoever administers the repository example-org/shop-web.
   To do: make a token limited to that repository only, with read access to Actions and nothing else, and give it
   to the person who administers the machine, who runs: sudo xrc-scan set
   Until then every alert is said as always: nothing is hidden.
```

The repository's name comes from the settings and fits its pattern, or is written `?`.

## `sudo xrc-perimeter` (changed)

```text
xrc-perimeter allow release-scan   in the Azure-only mode, the watch of Azure may call api.github.com to read the
                                   runs of a workflow. Restarts the watches. It does not turn the check on
xrc-perimeter deny release-scan    takes that back
```

`on` keeps the line when it is there. `status`, and the line of `azure check`, say
`Refused: telegram, rdap, …, release-runs`, or, when allowed, the list without it and
`Allowed by a person: release-runs (api.github.com)`.

## Units

- `intrusion-sentinel.service`: `InaccessiblePaths` gains `-/etc/intrusion-sentinel/azure.scan-token`.
- `intrusion-sentinel-azure@.service`: `InaccessiblePaths` gains `-/etc/intrusion-sentinel/azure.scan-token`.
- No unit loads the credential's file into its environment.
- `install.sh` keeps the file's owner and mode at an upgrade, as it does for `alerts.env`.
