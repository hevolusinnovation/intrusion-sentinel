#!/usr/bin/env bash
# setup.sh: Intrusion Sentinel on Azure, from an empty resource group to a running watch, after one sign-in.
#
#   az login
#   deploy/azure/setup.sh
#
# It asks Azure, not you: which subscriptions you can read, which workspaces hold logs, which host names your resources
# have, what you may do. It asks you only for decisions, shows what it found for each, and never tells you to run a
# command or to edit a file. What your sign-in may not do (give a role) it does not attempt: it goes on with the rest
# and ends with one request, complete, for whoever may.
#
# Nothing is created, changed, installed or given before you say yes to exactly that. It is safe to run again: it finds
# what exists and goes on from there.
#
#   --release <tag>   the release of Intrusion Sentinel to install (default: the one this file came with)
#   --repo <o/r>      where the releases are (default: agent-engineering-studio/intrusion-sentinel)
#   --help
#
# Needs: the Azure command line (az), signed in; openssl; ssh-keygen; base64. Runs on Linux and macOS (bash 3.2).
# Secrets: the keys are made here and shown once, on your terminal; only their fingerprints go to the machine. The
# address of the Teams channel goes to the machine as a protected parameter, from a file only you can read, never on a
# command line. Everything that Azure returns (names of resources, of subscriptions, host names) is data: it is checked
# here and travels to the machine encoded, so that no name can become a command there.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$HERE/sentinel-vm.bicep"
REPO="${SENTINEL_REPO:-agent-engineering-studio/intrusion-sentinel}"
RELEASE="${SENTINEL_RELEASE:-$(cat "$HERE/../../VERSION" 2>/dev/null || sed -n 's/^VERSION ?= //p' "$HERE/../../Makefile" 2>/dev/null || true)}"
GRAPH="https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"
# A Teams workflow's address: https, a host of Microsoft's workflows, no space and no quote. The machine checks it again.
TEAMS_RE='^https://[A-Za-z0-9.-]+\.(logic\.azure\.com|api\.powerplatform\.com)(:443)?/[A-Za-z0-9._~%-][A-Za-z0-9._~:/?#@!$&()*+,;=%-]*$'
GUID_RE='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
PERSON_RE='^[A-Za-z0-9._%+#-]+@[A-Za-z0-9.-]+$'
READER_OF_LOGS="Log Analytics Data Reader"
ADMIN_LOGIN="Virtual Machine Administrator Login"
USER_LOGIN="Virtual Machine User Login"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release) [[ $# -ge 2 ]] || { echo "--release needs a tag, such as 0.12.1" >&2; exit 2; }; RELEASE="${2#v}"; shift ;;
    --repo)    [[ $# -ge 2 ]] || { echo "--repo needs owner/name" >&2; exit 2; }; REPO="$2"; shift ;;
    --help|-h) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option $1 (--help)" >&2; exit 2 ;;
  esac
  shift
done

# ---------------------------------------------------------------------------------------------------------------- tools

WORK="$(umask 077 && mktemp -d)"
ALERTS_COMMAND=0
# On every way out: the private folder goes, and so does the command that carried the Teams address, if it was made.
cleanup() {
  if [[ $ALERTS_COMMAND -eq 1 ]]; then
    az vm run-command delete --subscription "$VM_SUB" -g "$VM_GROUP" --vm-name "$VM_NAME" --name sentinel-alerts --yes --output none 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
REQUEST="$PWD/sentinel-request-for-administrator.txt"
: > "$WORK/request"

say()   { printf '%s\n' "$*"; }
step()  { printf '\n== %s\n' "$*"; }
warn()  { printf 'NOTE: %s\n' "$*" >&2; }
# stop <what happened> <why> <what to do>: every message a person must act on says all three.
stop()  { printf '\nSTOPPED: %s\n  why: %s\n  what to do: %s\n' "$1" "$2" "$3" >&2; exit 1; }

# ask <question> [default]: one line from the person.
ask() {
  local answer
  if [[ -n "${2:-}" ]]; then printf '%s [%s]: ' "$1" "$2" >&2; else printf '%s: ' "$1" >&2; fi
  IFS= read -r answer || answer=""
  printf '%s' "${answer:-${2:-}}"
}
# agree <question>: true only for an explicit yes. Enter alone is a no: nothing is created or approved by default.
agree() {
  local answer
  printf '%s [y/N]: ' "$1" >&2
  IFS= read -r answer || answer=""
  [[ "$answer" == y || "$answer" == Y || "$answer" == yes ]]
}
# secret <question>: read hidden; says how many characters it got, never what.
secret() {
  local answer
  printf '%s (hidden): ' "$1" >&2
  IFS= read -rs answer || answer=""
  printf '\n  got %s characters\n' "${#answer}" >&2
  printf '%s' "$answer"
}
# show_key <title> <key>: on the terminal itself, so that a log of this program's output never holds a key.
show_key() {
  { printf '\n%s It is shown only now: store it in your password manager.\n    %s\n' "$1" "$2" > /dev/tty; } 2>/dev/null \
    || printf '\n%s It is shown only now: store it in your password manager.\n    %s\n' "$1" "$2" >&2
  ask "Press Enter when it is stored" >/dev/null
}
# pick <title> <file of tab-separated lines> [function]: shows them numbered, returns the chosen line. The function,
# when given, writes what a person reads for one line: names, never ids and paths.
pick() {
  local title="$1" file="$2" shown="${3:-}" n count choice line
  count="$(wc -l < "$file" | tr -d ' ')"
  [[ "$count" -gt 0 ]] || return 1
  if [[ "$count" -eq 1 ]]; then cat "$file"; return 0; fi
  say "$title" >&2
  n=0
  while IFS= read -r line; do n=$((n + 1)); printf '  %2d. %s\n' "$n" "$(if [[ -n "$shown" ]]; then "$shown" "$line"; else printf '%s' "$line" | tr '\t' ' '; fi)" >&2; done < "$file"
  for n in 1 2 3 4 5; do
    choice="$(ask "Which one (1-$count)")"
    if [[ "$choice" =~ ^[1-9][0-9]{0,3}$ && "$choice" -le "$count" ]]; then sed -n "${choice}p" "$file"; return 0; fi
  done
  stop "no choice was made" "five answers were not a number of the list" "start this again"
}
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi; }
lower()  { tr '[:upper:]' '[:lower:]'; }
# encoded <file>: its content as one line of letters and digits, to carry data to the machine inside a script.
encoded() { base64 < "$1" | tr -d '\n'; }
# list <comma-separated text>: one entry a line, trimmed, no empty ones. Read with while, never expanded by the shell.
list() { printf '%s' "$1" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' || true; }

# graph <kql> <query on the answer>: one question to Azure Resource Graph over every subscription of the organisation.
# The query and the subscriptions go in a file: nothing long or quoted on a command line.
graph() {
  local subs
  subs="$(sed 's/.*/"&"/' "$WORK/sub-ids" | paste -sd, -)"
  printf '{"subscriptions":[%s],"options":{"$top":1000},"query":"%s"}' "$subs" "$1" > "$WORK/graph.json"
  az rest --method post --url "$GRAPH" --body @"$WORK/graph.json" --query "$2" -o tsv
}

# on_machine <script file>: runs it on the machine through Azure's agent (no port is open) and prints what it wrote.
# Only the last 4 KB come back: the commands it runs answer in short lines and in pages.
on_machine() {
  local out
  out="$(az vm run-command invoke --subscription "$VM_SUB" -g "$VM_GROUP" -n "$VM_NAME" --command-id RunShellScript \
        --scripts @"$1" --query "value[0].message" -o tsv)" || return 1
  printf '%s\n' "$out" | sed -n '/^\[stdout\]$/,/^\[stderr\]$/p' | sed '1d;$d'
}

# guardians_said <file>: the install's own lines about the guardians, as the machine gave them. Only those lines, and
# only letters, digits and plain punctuation of them: what comes from a machine is shown, never run.
guardians_said() {
  local line
  while IFS= read -r line; do
    say "  $(printf '%s' "$line" | tr -cd 'A-Za-z0-9 .,:()/_-')"
    [[ "$line" != *"NOT INSTALLED"* && "$line" != *"NOT SET UP"* && "$line" != *"NOT STARTED"* ]] || warn "a guardian was not installed or not set up on the machine: the log is in /root/sentinel-install.log"
  done < <(grep -E '^guardian [a-z0-9]+: ' "$1" 2>/dev/null || true)
}

# may <scope> <action>: whether the signed-in person may do this at this scope. Read before it is needed, so that no
# step fails half-way on a permission. A Contributor has roleAssignments/write among the exceptions.
may() {
  local scope="$1" action line allowed=1
  action="$(printf '%s' "$2" | lower)"
  az rest --method get --url "https://management.azure.com${scope}/providers/Microsoft.Authorization/permissions?api-version=2022-04-01" \
     --query "value[].join('|', [join(',', actions), join(',', notActions)])" -o tsv > "$WORK/permissions" 2>/dev/null || return 1
  while IFS= read -r line; do
    if matches "$action" "${line%%|*}" && ! matches "$action" "${line#*|}"; then allowed=0; fi
  done < "$WORK/permissions"
  return $allowed
}
# matches <action> <comma list of patterns>: Azure's own patterns, with * for any text, without case. The list is split
# into an array: a pattern such as * must never be expanded by the shell into the names of the files here.
matches() {
  local action="$1" pattern patterns
  IFS=, read -r -a patterns <<< "$2" || true
  for pattern in ${patterns[@]+"${patterns[@]}"}; do
    pattern="$(printf '%s' "$pattern" | lower)"
    # shellcheck disable=SC2254
    case "$action" in $pattern) return 0 ;; esac
  done
  return 1
}

# plan_role <role> <principal> <scope> <kind: User|ServicePrincipal> <why>: one role to give, for the question below.
: > "$WORK/roles"
plan_role() { printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >> "$WORK/roles"; }

# give <role> <principal> <scope> <kind> <why>: gives the role when the person may and it is not given yet; otherwise
# writes it in the request for the administrator. Only roles that were shown and agreed to come here.
give() {
  local role="$1" who="$2" scope="$3" kind="$4" why="$5"
  if az role assignment list --assignee "$who" --scope "$scope" --role "$role" --query "length(@)" -o tsv 2>/dev/null | grep -qx '[1-9][0-9]*'; then
    say "  already given: $role to $who"
    return 0
  fi
  if may "$scope" "Microsoft.Authorization/roleAssignments/write"; then
    if [[ "$kind" == User ]]; then az role assignment create --assignee "$who" --role "$role" --scope "$scope" --output none
    else az role assignment create --assignee-object-id "$who" --assignee-principal-type ServicePrincipal --role "$role" --scope "$scope" --output none; fi
    say "  given: $role to $who"
  else
    # Single quotes, and every value was checked to hold none: the administrator pastes these lines as they are.
    {
      printf '# %s\n' "$why"
      if [[ "$kind" == User ]]; then printf "az role assignment create --assignee '%s' --role '%s' --scope '%s'\n\n" "$who" "$role" "$scope"
      else printf "az role assignment create --assignee-object-id '%s' --assignee-principal-type ServicePrincipal --role '%s' --scope '%s'\n\n" "$who" "$role" "$scope"; fi
    } >> "$WORK/request"
    say "  not yours to give: $role to $who (written in the request for the administrator)"
  fi
}

# ------------------------------------------------------------------------------------------------- 1. who you are

command -v az >/dev/null 2>&1 || stop "the Azure command line is not installed" "this setup asks Azure through it" "install it (https://aka.ms/azure-cli), run: az login, and start this again"
command -v openssl >/dev/null 2>&1 || stop "openssl is not installed" "the keys are made with it, on this computer" "install openssl and start this again"
[[ -f "$TEMPLATE" ]] || stop "the template of the machine is missing" "$TEMPLATE is not there" "run this from a full copy of the repository"
[[ "$RELEASE" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]] || stop "no release to install" "'$RELEASE' is not a version such as 0.12.1" "start it again with --release <tag>"
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || stop "that is not a repository" "--repo (or SENTINEL_REPO) must be owner/name" "start it again with the right one, or without it"

step "Your sign-in"
az account show --query "[[user.name, tenantId]]" -o tsv > "$WORK/me" 2>/dev/null \
  || stop "you are not signed in to Azure" "az account show gives no account" "run: az login   and start this again"
ME="$(cut -f1 "$WORK/me")"; TENANT="$(cut -f2 "$WORK/me")"
[[ "$TENANT" =~ $GUID_RE ]] || stop "Azure's answer about your sign-in was not understood" "no organisation id came back" "run: az login   and start this again"
az account list --query "[?tenantId=='$TENANT' && state=='Enabled'].[id, name]" -o tsv | awk -F'\t' 'length($1) == 36 && $1 ~ /^[0-9a-fA-F-]+$/' > "$WORK/subs" || true
cut -f1 "$WORK/subs" > "$WORK/sub-ids"
[[ -s "$WORK/subs" ]] || stop "no subscription is visible" "your sign-in sees none in this organisation" "ask for access, or sign in to the right organisation with: az login --tenant <name>"
say "Signed in as $ME. Subscriptions you can read in this organisation: $(wc -l < "$WORK/subs" | tr -d ' ')"
sub_name() { awk -F'\t' -v id="$1" '$1 == id { print $2 }' "$WORK/subs"; }
# pick_many <title> <file> [function]: as pick, for one or more lines: "2" or "1,3". Each line once, in the list's order.
pick_many() {
  local title="$1" file="$2" shown="${3:-}" n count choice line t ok
  count="$(wc -l < "$file" | tr -d ' ')"
  [[ "$count" -gt 0 ]] || return 1
  if [[ "$count" -eq 1 ]]; then cat "$file"; return 0; fi
  say "$title" >&2
  n=0
  while IFS= read -r line; do n=$((n + 1)); printf '  %2d. %s\n' "$n" "$(if [[ -n "$shown" ]]; then "$shown" "$line"; else printf '%s' "$line" | tr '\t' ' '; fi)" >&2; done < "$file"
  for n in 1 2 3 4 5; do
    choice="$(ask "Which ones (one number, or several separated by commas, such as 2,5)")"
    ok=1; : > "$WORK/picked"
    [[ "$choice" =~ ^[1-9][0-9]{0,3}(\ *,\ *[1-9][0-9]{0,3})*$ ]] || ok=0
    if [[ $ok -eq 1 ]]; then
      for t in $(printf '%s' "$choice" | tr ',' ' '); do
        if [[ "$t" -le "$count" ]]; then printf '%s\n' "$t" >> "$WORK/picked"; else ok=0; fi
      done
    fi
    if [[ $ok -eq 1 ]]; then
      sort -nu "$WORK/picked" | while IFS= read -r t; do sed -n "${t}p" "$file"; done
      return 0
    fi
  done
  stop "no choice was made" "five answers were not numbers of the list" "start this again"
}

# What a person reads in a list: the name of a subscription; a workspace with its group and its subscription.
show_sub() { printf '%s' "$1" | cut -f2; }
show_machine() {
  if [[ "$(printf '%s' "$1" | cut -f3)" == new ]]; then printf 'a new machine'; return; fi
  printf '%s   (group %s, subscription %s)' "$(printf '%s' "$1" | cut -f1)" "$(printf '%s' "$1" | cut -f2)" "$(sub_name "$(printf '%s' "$1" | cut -f3)")"
}
show_workspace() {
  printf '%s   (group %s, subscription %s)' "$(printf '%s' "$1" | cut -f1)" "$(printf '%s' "$1" | cut -f2)" "$(sub_name "$(printf '%s' "$1" | cut -f3)")"
}

# ---------------------------------------------------------------------------------- 2. what to watch: a decision

step "The application to watch"
graph "resources | where type =~ 'microsoft.operationalinsights/workspaces' | project name, resourceGroup, subscriptionId, id, cid = tostring(properties.customerId) | order by name asc" \
      "data[].[name, resourceGroup, subscriptionId, cid, id]" > "$WORK/workspaces"
[[ -s "$WORK/workspaces" ]] || stop "no Log Analytics workspace was found" "the logs of the application must be in one (docs/azure/connect.md, step 1)" "send the application's logs to a workspace, then start this again"
say "Workspaces that hold logs: $(wc -l < "$WORK/workspaces" | tr -d ' ')"
say "One workspace is one watch, with its own approved hosts and its own key. Choose those of the application: a workspace Azure made by itself ('DefaultWorkspace-...') is usually empty."
pick_many "Which workspaces hold the logs of the application?" "$WORK/workspaces" show_workspace > "$WORK/chosen"
while IFS=$'\t' read -r WS_NAME _ ws_sub WS_ID WS_SCOPE; do
  [[ "$WS_NAME" =~ ^[A-Za-z0-9._-]{1,63}$ && "$WS_ID" =~ $GUID_RE && "$WS_SCOPE" =~ ^/subscriptions/[0-9a-fA-F-]{36}/resource[Gg]roups/[A-Za-z0-9._()-]+/providers/[A-Za-z.]+/workspaces/[A-Za-z0-9-]+$ ]] \
    || stop "Azure's answer about the workspace was not understood" "its name or its id is not what a workspace's looks like" "start this again; if it repeats, report it"
  say "Watching the workspace $WS_NAME ($(sub_name "$ws_sub"))"
done < "$WORK/chosen"
[[ -s "$WORK/chosen" ]] || stop "no workspace was chosen" "the list of the chosen ones is empty" "start this again"

# ------------------------------------------------------------------------------------------- 3. the machine

step "The machine"
say "Put it in a subscription other than the one you watch, if you can: whoever takes that one must not be able to stop the watch."
# The machines that exist are read from Azure and chosen from a list: a person types a name only for a new one.
# What Azure returned is data: only lines that are a machine's name, a group's name and a subscription's id go on.
graph "resources | where type =~ 'microsoft.compute/virtualmachines' | project name, resourceGroup, subscriptionId | order by name asc" \
      "data[].[name, resourceGroup, subscriptionId]" 2>/dev/null \
  | awk -F'\t' 'NF == 3 && $1 ~ /^[A-Za-z0-9-]+$/ && length($1) <= 63 && $2 ~ /^[A-Za-z0-9._()-]+$/ && length($2) <= 90 && length($3) == 36 && $3 ~ /^[0-9a-fA-F-]+$/' > "$WORK/machines" || : > "$WORK/machines"
VM_SUB=""
if [[ -s "$WORK/machines" ]]; then
  printf -- '-\t-\tnew\n' >> "$WORK/machines"
  VM_LINE="$(pick "On which machine? Choose the one that runs Intrusion Sentinel, or a new one." "$WORK/machines" show_machine)"
  if [[ "$(printf '%s' "$VM_LINE" | cut -f3)" != new ]]; then
    VM_NAME="$(printf '%s' "$VM_LINE" | cut -f1)"; VM_GROUP="$(printf '%s' "$VM_LINE" | cut -f2)"; VM_SUB="$(printf '%s' "$VM_LINE" | cut -f3)"
  fi
fi
if [[ -z "$VM_SUB" ]]; then
  say "A new machine: its resource group is created too, when it does not exist and your sign-in may create it."
  SUB_LINE="$(pick "In which subscription should the machine be?" "$WORK/subs" show_sub)"
  VM_SUB="$(printf '%s' "$SUB_LINE" | cut -f1)"
  VM_GROUP="$(ask "Resource group of the machine" "rg-sentinel")"
  VM_NAME="$(ask "Name of the machine" "sentinel-01")"
fi
[[ "$VM_NAME" =~ ^[A-Za-z0-9-]{1,63}$ && "$VM_GROUP" =~ ^[A-Za-z0-9._()-]{1,90}$ ]] || stop "that name cannot be used" "a machine's name is letters, digits and -" "start again and give another name"
GROUP_SCOPE="/subscriptions/$VM_SUB/resourceGroups/$VM_GROUP"
VM_SCOPE="$GROUP_SCOPE/providers/Microsoft.Compute/virtualMachines/$VM_NAME"

if ! az group show --subscription "$VM_SUB" -n "$VM_GROUP" --output none 2>/dev/null; then
  may "/subscriptions/$VM_SUB" "Microsoft.Resources/subscriptions/resourceGroups/write" \
    || stop "the resource group $VM_GROUP does not exist, and you may not create it" "your sign-in cannot create resource groups in $(sub_name "$VM_SUB")" "ask for the group to be created with you as Contributor, then start this again"
  LOCATION="$(ask "The group does not exist. Azure region to create it in" "westeurope")"
  [[ "$LOCATION" =~ ^[a-z0-9]{3,40}$ ]] || stop "that is not a region" "a region is a name such as westeurope" "start again"
  agree "Create the resource group $VM_GROUP in $LOCATION?" || stop "nothing was created" "you did not say yes" "start again when you are ready"
  az group create --subscription "$VM_SUB" -n "$VM_GROUP" -l "$LOCATION" --output none
fi

if az vm show --subscription "$VM_SUB" -g "$VM_GROUP" -n "$VM_NAME" --output none 2>/dev/null; then
  say "A machine called $VM_NAME exists already in $VM_GROUP: nothing is created."
  agree "Is it the machine of Intrusion Sentinel? The setup will work on it: read its state, and ask before each change" \
    || stop "nothing was touched" "you did not say that $VM_NAME is the machine to set up" "start again and give the right name, or a new one"
else
  may "$GROUP_SCOPE" "Microsoft.Compute/virtualMachines/write" \
    || stop "you may not create a machine in $VM_GROUP" "your sign-in has no right to write there" "ask for the role Contributor on $VM_GROUP, then start this again"
  KEY_FILE="$HOME/.ssh/$VM_NAME"
  if [[ ! -f "$KEY_FILE.pub" ]]; then
    say "A key for the machine's first administrator is made now, in $KEY_FILE. Give it a passphrase: it is your way in if Entra ID does not answer."
    mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
    ssh-keygen -t ed25519 -f "$KEY_FILE" -C "$VM_NAME"
  fi
  MAILS="$(ask "E-mail addresses to warn when the machine stops (comma-separated, empty for none)" "$ME")"
  MAILS_JSON="[$(list "$MAILS" | grep -E "$PERSON_RE" | sed 's/.*/"&"/' | paste -sd, -)]"
  PARAMS=(vmName="$VM_NAME" adminPublicKey="$(cat "$KEY_FILE.pub")" alertEmails="$MAILS_JSON" entraLogin=true)
  say "This is what would be created. Nothing is created yet."
  az deployment group what-if --subscription "$VM_SUB" -g "$VM_GROUP" --template-file "$TEMPLATE" --parameters "${PARAMS[@]}"
  az deployment group what-if --subscription "$VM_SUB" -g "$VM_GROUP" --template-file "$TEMPLATE" --parameters "${PARAMS[@]}" \
     --no-pretty-print --query "changes[?changeType=='Modify' || changeType=='Delete' || changeType=='Deploy'].resourceId" -o tsv > "$WORK/changes"
  if [[ -s "$WORK/changes" ]]; then
    say "These would be CHANGED or DELETED, not created:"
    while IFS= read -r line; do say "  $line"; done < "$WORK/changes"
    agree "Change or delete them?" || stop "nothing was created" "the preview would touch resources that exist, and you did not agree" "choose another name or group, or look at those resources first"
  fi
  agree "Create the machine $VM_NAME as shown?" || stop "nothing was created" "you did not say yes" "start again when you are ready"
  az deployment group create --subscription "$VM_SUB" -g "$VM_GROUP" --template-file "$TEMPLATE" --parameters "${PARAMS[@]}" --output none
  say "Created."
fi
PRINCIPAL="$(az vm show --subscription "$VM_SUB" -g "$VM_GROUP" -n "$VM_NAME" --query "identity.principalId" -o tsv)"
CLIENT_ID=""   # the machine's own identity: no client id to give

say "Reading what is on the machine..."
cat > "$WORK/state.sh" <<'STATE'
test -x /opt/intrusion-sentinel/IntrusionSentinel.Server && cat /opt/intrusion-sentinel/VERSION 2>/dev/null || echo none
test -s /etc/intrusion-sentinel/env && echo key || echo nokey
printf 'client\t%s\n' "$(sed -n 's/^Azure__ManagedIdentityClientId=//p' /etc/intrusion-sentinel/azure.env 2>/dev/null | tail -n 1)"
for f in /etc/intrusion-sentinel/azure.env /etc/intrusion-sentinel/azure.d/*.env; do
  test -s "$f" || continue
  n=-; case "$f" in */azure.d/*) n="$(basename "$f" .env)";; esac
  printf 'watch\t%s\t%s\n' "$n" "$(sed -n 's/^Azure__WorkspaceId=//p' "$f" | tail -n 1 | grep -E '^[0-9a-fA-F-]{36}$' || echo unknown)"
done
STATE
on_machine "$WORK/state.sh" > "$WORK/state" || stop "the machine does not answer" "Azure could not run a command on it" "wait a minute after its creation and start this again"
INSTALLED="$(sed -n 1p "$WORK/state")"; HAS_KEY="$(sed -n 2p "$WORK/state")"
# The watches the machine has: "-" for the first one or the name of a named one, and the workspace each reads.
awk -F'\t' 'BEGIN { OFS = "\t" } NF == 3 && $1 == "watch" && ($2 == "-" || $2 ~ /^[a-z0-9]+$/ && length($2) <= 20) && length($3) == 36 && $3 ~ /^[0-9a-fA-F-]+$/ { $3 = tolower($3); print }' "$WORK/state" > "$WORK/watches" || true
# A settings file on the machine that was not understood (a name or an id written by hand in another form) is a watch
# all the same: with one, no new watch is written, because it could be written over that one.
UNREAD_WATCHES=$(( $(grep -c '^watch' "$WORK/state" || true) - $(wc -l < "$WORK/watches" | tr -d ' ') ))
# A machine set up before may read the logs with an identity made for it, named in its settings by a client id. Then
# that one gets the role on a new workspace and is named in a new watch: the watches of a machine sign in as one identity.
WATCH_CLIENT="$(awk -F'\t' '$1 == "client" && length($2) == 36 && $2 ~ /^[0-9a-fA-F-]+$/ { print tolower($2); exit }' "$WORK/state")"
if [[ -n "$WATCH_CLIENT" ]]; then
  az vm show --subscription "$VM_SUB" -g "$VM_GROUP" -n "$VM_NAME" --query "identity.userAssignedIdentities.*.[clientId, principalId]" -o tsv 2>/dev/null \
    | tr 'A-F' 'a-f' | awk -F'\t' -v c="$WATCH_CLIENT" '$1 == c { print $2; exit }' > "$WORK/watch-principal" || true
  if [[ "$(cat "$WORK/watch-principal")" =~ $GUID_RE ]]; then
    PRINCIPAL="$(cat "$WORK/watch-principal")"; CLIENT_ID="$WATCH_CLIENT"
    say "The watch on the machine reads the logs with an identity made for it: the same one is used for every workspace."
  else
    warn "the settings on the machine name an identity (client id $WATCH_CLIENT) that the machine does not have: the machine's own identity is used for what is new."
  fi
fi

# ---------------------------------------------------------------------------------------------- 4. who may what

step "Who may do what"
say "The machine reads the logs with its own identity: it needs the role '$READER_OF_LOGS' on each workspace it watches."
if [[ "$PRINCIPAL" =~ $GUID_RE ]]; then
  while IFS=$'\t' read -r WS_NAME _ _ WS_ID WS_SCOPE; do
    plan_role "$READER_OF_LOGS" "$PRINCIPAL" "$WS_SCOPE" ServicePrincipal "The machine $VM_NAME reads the logs of the workspace $WS_NAME with its identity"
  done < "$WORK/chosen"
fi
ADMINS="$(ask "Who may sign in to the machine as administrator (e-mail addresses, comma-separated, empty for nobody)" "")"
VIEWERS="$(ask "Who may sign in without administrator rights (comma-separated, empty for nobody)" "")"
while IFS= read -r who; do
  [[ -n "$who" ]] || continue
  [[ "$who" =~ $PERSON_RE || "$who" =~ $GUID_RE ]] || stop "'$who' is not a person's sign-in name" "it must be an e-mail address such as name@example.com" "start again and write the addresses separated by commas"
  plan_role "$ADMIN_LOGIN" "$who" "$VM_SCOPE" User "$who signs in to the machine $VM_NAME as administrator"
  plan_role "Reader" "$who" "$GROUP_SCOPE" User "$who sees the machine in the portal, which Bastion needs"
done <<< "$(list "$ADMINS")"
while IFS= read -r who; do
  [[ -n "$who" ]] || continue
  [[ "$who" =~ $PERSON_RE || "$who" =~ $GUID_RE ]] || stop "'$who' is not a person's sign-in name" "it must be an e-mail address such as name@example.com" "start again and write the addresses separated by commas"
  plan_role "$USER_LOGIN" "$who" "$VM_SCOPE" User "$who signs in to the machine $VM_NAME without administrator rights"
  plan_role "Reader" "$who" "$GROUP_SCOPE" User "$who sees the machine in the portal, which Bastion needs"
done <<< "$(list "$VIEWERS")"
if [[ -s "$WORK/roles" ]]; then
  say "These roles, and no other:"
  awk -F'\t' '{ n = split($3, p, "/"); printf "  %-36s to %-38s on %s%s\n", $1, $2, p[n], (n > 5 ? " (group " p[5] ")" : "") }' "$WORK/roles"
  say "'Reader' is on the whole resource group $VM_GROUP: the people named see every resource in it. Bastion needs it to show the machine."
  if agree "Give them (or, where your sign-in may not, write them in a request for an administrator)?"; then
    while IFS=$'\t' read -r role who scope kind why; do give "$role" "$who" "$scope" "$kind" "$why"; done < "$WORK/roles"
  else
    warn "no role was given or requested. The machine cannot read the logs until it has '$READER_OF_LOGS' on the workspace."
  fi
fi

# ------------------------------------------------------------------------------------ 5. Intrusion Sentinel on it

step "Intrusion Sentinel on the machine"
[[ "$INSTALLED" =~ ^[A-Za-z0-9.\ -]{1,40}$ ]] || INSTALLED="unknown"

if [[ "$INSTALLED" != "$RELEASE" ]]; then
  say "On the machine now: $INSTALLED. To install: release $RELEASE, from github.com/$REPO."
  agree "Install release $RELEASE on $VM_NAME? It takes a few minutes and restarts Intrusion Sentinel's services" \
    || stop "nothing was installed" "you did not say yes" "start again when you are ready, or with --release for another version"
  # Every value in this script was checked above: a version, an owner/name. Nothing else is expanded into it.
  cat > "$WORK/install.sh" <<INSTALL
set -e
cd /root
f=intrusion-sentinel-$RELEASE-linux-x64.tar.gz
curl -fsSLO https://github.com/$REPO/releases/download/v$RELEASE/SHA256SUMS
curl -fsSLO https://github.com/$REPO/releases/download/v$RELEASE/\$f
sha256sum -c SHA256SUMS --ignore-missing | grep -q "\$f: OK" || { echo "CHECKSUM FAILED"; exit 1; }
tar -xzf \$f && cd intrusion-sentinel-$RELEASE-linux-x64
# The default set of guardians, as on any machine. 3: the server is installed and a guardian is not.
rc=0; ./install.sh --no-start > /root/sentinel-install.log 2>&1 || rc=\$?
[ \$rc -eq 0 ] || { [ \$rc -eq 3 ] && tail -n 1 /root/sentinel-install.log | grep -q '^install: ended with code 3, '; } || { echo "INSTALL FAILED: read /root/sentinel-install.log on the machine"; exit 1; }
grep -E '^guardian [a-z0-9]+: ' /root/sentinel-install.log | awk '!seen[\$0]++' | tail -n 12 || true
echo "UNPACKED \$(cat /opt/intrusion-sentinel/VERSION)"
INSTALL
  on_machine "$WORK/install.sh" > "$WORK/installed" || true
  guardians_said "$WORK/installed"
  grep -q "^UNPACKED $RELEASE" "$WORK/installed" \
    || stop "the install on the machine did not finish" "$(tail -1 "$WORK/installed" | tr -cd 'A-Za-z0-9 .:/_-')" "the whole log is on the machine in /root/sentinel-install.log; start this again after looking"
  NEEDS_START=1
else
  say "Release $RELEASE is installed already."
  NEEDS_START=0
fi

if [[ "$HAS_KEY" != key ]]; then
  # Made here; only its fingerprint goes to the machine. Shown after the fingerprint is stored, so that a key is never
  # shown that the machine does not know.
  MAIN_KEY="$(openssl rand -hex 24)"; MAIN_HASH="$(printf '%s' "$MAIN_KEY" | sha256)"
  cat > "$WORK/key.sh" <<KEY
( umask 027; printf 'ApiKeys__Hash=%s\n' "$MAIN_HASH" > /etc/intrusion-sentinel/env ) && chgrp intrusion-sentinel /etc/intrusion-sentinel/env && echo "KEY STORED"
KEY
  on_machine "$WORK/key.sh" | grep -q '^KEY STORED' || stop "the main key could not be stored on the machine" "the machine did not confirm" "start this again: a new key will be made"
  show_key "The MAIN KEY of the machine's MCP server." "$MAIN_KEY"; unset MAIN_KEY
  NEEDS_START=1
fi

if [[ $NEEDS_START -eq 1 ]]; then
  cat > "$WORK/first-start.sh" <<FIRST
d=/root/intrusion-sentinel-$RELEASE-linux-x64
if [ -x "\$d/install.sh" ]; then
  rc=0; cd "\$d" && ./install.sh >> /root/sentinel-install.log 2>&1 || rc=\$?
  [ \$rc -eq 0 ] || { [ \$rc -eq 3 ] && tail -n 1 /root/sentinel-install.log | grep -q '^install: ended with code 3, '; } || { echo "INSTALL FAILED: read /root/sentinel-install.log on the machine"; exit 1; }
else systemctl restart intrusion-sentinel; fi
echo "STARTED \$(cat /opt/intrusion-sentinel/VERSION)"
FIRST
  on_machine "$WORK/first-start.sh" > "$WORK/started" || true
  grep -q "^STARTED" "$WORK/started" || stop "Intrusion Sentinel did not start on the machine" "$(tail -1 "$WORK/started" | tr -cd 'A-Za-z0-9 .:/_-')" "the log is on the machine in /root/sentinel-install.log; start this again after looking"
  say "Installed and started."
fi

# ---------------------------------------------------------------- who may open the page (specification 019)

# On Azure the network security group is the one place where a person says who may open the monitoring page
# (contracts/setup-firewall.md). Azure is only read here. The identifiers it gives are data: each has the form of an
# identifier of its kind before it is an argument. The names of the rules go nowhere.
NETWORK_ID='^/subscriptions/[0-9a-fA-F-]{36}/resource[Gg]roups/[A-Za-z0-9._()-]{1,90}/providers/[Mm]icrosoft\.[Nn]etwork'
CARD_RE="$NETWORK_ID/networkInterfaces/[A-Za-z0-9._-]{1,80}\$"
SUBNET_RE="$NETWORK_ID/virtualNetworks/[A-Za-z0-9._-]{1,80}/subnets/[A-Za-z0-9._-]{1,80}\$"
NSG_RE="$NETWORK_ID/networkSecurityGroups/[A-Za-z0-9._-]{1,80}\$"

# one_id <file> <pattern>: the one identifier of an answer, or nothing for an empty answer. Fails when the answer holds
# more than one, or something that has not the form asked for.
one_id() {
  local ids
  ids="$(tr -d '\r' < "$1" | grep -v '^$' | sort -u || true)"
  [[ -n "$ids" ]] || return 0
  [[ "$ids" != *$'\n'* && "$ids" =~ $2 ]] || return 1
  printf '%s' "$ids"
}

# firewall_rules: the rules of the network security groups in front of the machine, on its card and on its subnet, into
# $WORK/page-rules.tsv: group, priority, direction, access, protocol, sources, destination ports, destinations, source
# ports. Fails when a read fails or an answer is not understood, and says which in PAGE_WHY: half a firewall is never judged.
firewall_rules() {
  local card subnet nsg n=0
  local rules='[securityRules, defaultSecurityRules][].[priority, direction, access, protocol, sourceAddressPrefix || join(`","`, sourceAddressPrefixes || `[]`), destinationPortRange || join(`","`, destinationPortRanges || `[]`), destinationAddressPrefix || join(`","`, destinationAddressPrefixes || `[]`), sourcePortRange || join(`","`, sourcePortRanges || `[]`), name]'
  : > "$WORK/page-rules.tsv"; : > "$WORK/page-nsgs"
  PAGE_WHY="the network card of the machine could not be read from Azure, or the machine has more than one"
  az vm show --subscription "$VM_SUB" -g "$VM_GROUP" -n "$VM_NAME" --query "networkProfile.networkInterfaces[].id" -o tsv > "$WORK/page-answer" 2>/dev/null || return 1
  card="$(one_id "$WORK/page-answer" "$CARD_RE")" || return 1
  [[ -n "$card" ]] || return 1
  PAGE_WHY="the network card of the machine could not be read from Azure"
  az network nic show --ids "$card" --query "networkSecurityGroup.id" -o tsv > "$WORK/page-answer" 2>/dev/null || return 1
  nsg="$(one_id "$WORK/page-answer" "$NSG_RE")" || return 1
  [[ -z "$nsg" ]] || printf '%s\n' "$nsg" >> "$WORK/page-nsgs"
  az network nic show --ids "$card" --query "ipConfigurations[].subnet.id" -o tsv > "$WORK/page-answer" 2>/dev/null || return 1
  subnet="$(one_id "$WORK/page-answer" "$SUBNET_RE")" || return 1
  [[ -n "$subnet" ]] || return 1
  PAGE_WHY="the subnet of the machine could not be read from Azure"
  az network vnet subnet show --ids "$subnet" --query "networkSecurityGroup.id" -o tsv > "$WORK/page-answer" 2>/dev/null || return 1
  nsg="$(one_id "$WORK/page-answer" "$NSG_RE")" || return 1
  [[ -z "$nsg" ]] || printf '%s\n' "$nsg" >> "$WORK/page-nsgs"
  PAGE_WHY="the rules of a network security group could not be read from Azure"
  sort -u "$WORK/page-nsgs" > "$WORK/page-nsgs.once"
  while IFS= read -r nsg <&4; do
    n=$((n + 1))
    az network nsg show --ids "$nsg" --query "$rules" -o tsv > "$WORK/page-answer" 2>/dev/null || return 1
    # Nine fields, the last the name, which is left out. A line with one field is the rest of a name with a line break.
    # A source, a destination, a port or a protocol that is empty or has odd characters becomes "?", which the machine
    # counts as wider, never narrower.
    tr -d '\r' < "$WORK/page-answer" | awk -F'\t' -v g="$n" 'BEGIN { OFS = "\t" }
        NF < 2 { next }
        NF != 9 || $1 !~ /^[0-9]+$/ || length($1) > 5 || $2 !~ /^(Inbound|Outbound)$/ || $3 !~ /^(Allow|Deny)$/ { bad = 1; next }
        { print g, $1, $2, $3, ($4 ~ /^(Tcp|Udp|Icmp|Esp|Ah|\*)$/ ? $4 : "?"), ($5 ~ /^[A-Za-z0-9.:\/*,_-]+$/ ? $5 : "?"), ($6 ~ /^[0-9*,-]+$/ ? $6 : "?"), ($7 ~ /^[A-Za-z0-9.:\/*,_-]+$/ ? $7 : "?"), ($8 ~ /^[0-9*,-]+$/ ? $8 : "?"); good++ }
        END { exit (bad || !good) }' >> "$WORK/page-rules.tsv" || return 1
  done 4< "$WORK/page-nsgs.once"
  return 0
}

# machine_said <key> <pattern> <file>: the value of the one line "key<TAB>value" of an answer of the machine, only when
# all of it is what the pattern says.
machine_said() { awk -F'\t' -v k="$1" '$1 == k && NF == 2 { n++; v = $2 } END { if (n == 1) print v }' "$3" | grep -E "^($2)\$" || true; }

# page_left <why> <what stays>: the firewall could not be judged, so nothing on the machine changes; nothing more, when
# PAGE_CHANGED says that this run had nginx take a change.
page_left() {
  say "Who may open the page: the firewall of Azure could not be read or judged, so nothing ${PAGE_CHANGED:+more }changes: $2."
  say "  why: $1."
  say "  what to do: start this setup again."
}

# page_words <file>: the three fixed words of `xrc-page lock state` in an answer of the machine, into PAGE_STATE,
# PAGE_CHOICE and PAGE_BY. Fails, with no PAGE_STATE, when one of the three is not there or is not one of its words.
page_words() {
  PAGE_STATE="$(machine_said state 'pending|cloud|open|off|list|none' "$1")"
  PAGE_CHOICE="$(machine_said choice 'cloud|list|none|unreadable' "$1")"
  PAGE_BY="$(machine_said by 'setup|person|-' "$1")"
  [[ -n "$PAGE_STATE" && -n "$PAGE_CHOICE" && -n "$PAGE_BY" ]] || { PAGE_STATE=""; return 1; }
}

# page_command <arguments of "xrc-page lock"> <name of the script>: runs it on the machine and asks the state in the same
# script. The result is judged from the state words and from PAGE_REASON, never from a sentence.
page_command() {
  printf '/usr/local/sbin/xrc-page lock %s 2>&1\n/usr/local/sbin/xrc-page lock state 2>/dev/null\n' "$1" > "$WORK/page-$2.sh"
  on_machine "$WORK/page-$2.sh" > "$WORK/page-locked" || : > "$WORK/page-locked"
  page_words "$WORK/page-locked" || true
  PAGE_REASON="$(machine_said reason 'refused|unconfirmed|azure|another|container|person|password|write|site' "$WORK/page-locked")"
}

# page_stays <state>: which lock goes on deciding. Never asked for "pending" or "open", where none can be named.
page_stays() {
  if [[ "$1" == cloud ]]; then printf 'the firewall of Azure goes on deciding, as before'; else printf "the machine's own list goes on deciding"; fi
}

# page_pending [what else is known]: nginx has not taken a change: which lock answers is not known, and none is named.
page_pending() {
  say "Who may open the page: nginx on the machine has not taken the last change, so it is not known which lock answers now. ${1:-Nothing else was changed.}"
  case "$PAGE_REASON" in
    refused) say "  why: nginx refuses its configuration on the machine: starting this setup again does not help until that is corrected." ;;
    write) say "  why: a file could not be written or removed on the machine: start this setup again." ;;
    *) say "  why: nginx did not confirm the reload on the machine: start this setup again." ;;
  esac
}

page_not_closed() {
  say "Who may open the page: the machine did not close the page: it may still answer every address."
  say "  what to do: start this setup again."
}

# page_give_back: tells the machine to let its own list decide again, in the form that never rewrites a person's choice
# of the list. Fails, after saying why, when the state afterwards is not the list.
page_give_back() {
  page_command "machine --for-setup" unlock
  case "$PAGE_STATE" in
    list) return 0 ;;
    pending) page_pending "The choice recorded on the machine is now its own list, no longer the firewall of Azure." ;;
    *) warn "the machine did not confirm that its own list decides again: the firewall of Azure may still decide. Start this setup again."
       say "Who may open the page: the firewall of Azure should NOT decide, and the machine did not confirm the change." ;;
  esac
  return 1
}

# page_access: asks no question. Reads the machine and Azure, and sets which of the two decides.
page_access() {
  local port signin state by before extra verdict groups sources network read_at stays headline why todo entra shown source more unread n=0
  PAGE_CHANGED=""; PAGE_REASON=""
  step "Who may open the page"
  cat > "$WORK/page-state.sh" <<'PAGE'
site=/etc/nginx/sites-available/sentinel-dashboard
test -d /etc/nginx/sites-available || site=/etc/nginx/conf.d/sentinel-dashboard.conf
if test -f /etc/nginx/sites-enabled/sentinel-dashboard && ! test -L /etc/nginx/sites-enabled/sentinel-dashboard; then site=/etc/nginx/sites-enabled/sentinel-dashboard; fi
if ! test -d /etc/nginx/sentinel-dashboard || ! test -f "$site"; then printf 'page\tno\n'; exit 0; fi
printf 'page\tyes\n'
printf 'port\t%s\n' "$(sed -n 's/^[[:space:]]*listen[[:space:]][[:space:]]*\([0-9]\{1,5\}\)[[:space:]][[:space:]]*ssl.*;.*$/\1/p' "$site" | head -n 1)"
if grep -qx 'Page__SignIn=entra' /etc/intrusion-sentinel/page.env 2>/dev/null; then printf 'signin\tentra\n'; else printf 'signin\tpassword\n'; fi
/usr/local/sbin/xrc-page lock state 2>/dev/null
first="$(bash -c '. /usr/local/lib/intrusion-sentinel/page-network.sh && printf %s "$DASHBOARD_FIRST_ALLOW"' 2>/dev/null)"
# A site that includes allow.conf in no form is of an older version, with no entry of the machine's list to count: the
# step still goes on, and the machine says what is old there. An include written by hand is not that.
if ! grep -qE '^[^#]*include[[:space:]]+[^#;]*[/]nginx/sentinel-dashboard/allow' "$site" 2>/dev/null; then
  printf 'extra\t0\n'
elif test -n "$first" && test -f /etc/nginx/sentinel-dashboard/allow.conf; then
  printf 'extra\t%s\n' "$(sed -n 's/^allow \([^;]*\);$/\1/p' /etc/nginx/sentinel-dashboard/allow.conf | awk -v first="127.0.0.1 ::1 $first" 'BEGIN { n = split(first, a, " "); for (i = 1; i <= n; i++) usual[a[i]] = 1 } !($0 in usual) { c++ } END { print c + 0 }')"
fi
PAGE
  on_machine "$WORK/page-state.sh" > "$WORK/page-state" || : > "$WORK/page-state"
  case "$(machine_said page 'yes|no' "$WORK/page-state")" in
    no) say "Who may open the page: the monitoring page is not installed on this machine: there is nothing to set."; return 0 ;;
    yes) ;;
    *) page_left "what the machine says of the page was not understood, or it did not answer" "what decided before goes on deciding"; return 0 ;;
  esac
  port="$(machine_said port '[1-9][0-9]{0,4}' "$WORK/page-state")"
  signin="$(machine_said signin 'entra|password' "$WORK/page-state")"
  extra="$(machine_said extra '[0-9]{1,5}' "$WORK/page-state")"
  if ! page_words "$WORK/page-state"; then
    page_left "what the machine says of the page was not understood" "what decided before goes on deciding"; return 0
  fi
  # A change that nginx has not taken, or a page that answers everyone, comes before anything else, also when Azure cannot
  # be read afterwards. `lock verify` never rewrites the record: a choice stays whose it was.
  before="$PAGE_STATE"
  if [[ "$before" == pending || "$before" == open ]]; then
    page_command verify verify
    # An answer with no state confirms nothing.
    [[ -n "$PAGE_STATE" ]] || PAGE_STATE="$before"
    case "$PAGE_STATE" in
      pending) page_pending; return 0 ;;
      open) page_not_closed; return 0 ;;
    esac
    PAGE_CHANGED=1
    if [[ "$before" == pending ]]; then
      say "Who may open the page: a change that nginx had not taken is in force now."
    elif [[ "$PAGE_STATE" == list || "$PAGE_STATE" == none ]]; then
      say "Who may open the page: the page could answer every address, with nothing that decided it. It is closed now: the machine's own list decides again."
    fi
  fi
  state="$PAGE_STATE"; by="$PAGE_BY"
  if [[ -z "$port" || -z "$signin" || -z "$extra" ]] || [[ "$port" -gt 65535 ]]; then
    stays="what decided before goes on deciding"
    [[ -z "$PAGE_CHANGED" ]] || stays="$(page_stays "$state")"
    page_left "what the machine says of the page was not understood" "$stays"; return 0
  fi
  if [[ "$state" == list && "$by" == person ]]; then
    say "Who may open the page: the machine's own list decides, as a person chose on the machine (two locks). It is kept."
    return 0
  fi
  stays="$(page_stays "$state")"

  PAGE_WHY=""
  firewall_rules || { page_left "$PAGE_WHY" "$stays"; return 0; }
  read_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  # The rules travel encoded; the port is digits, checked above.
  printf 'f="$(umask 077; mktemp /run/sentinel-rules.XXXXXX)"; printf %%s "%s" | base64 -d > "$f"\n/opt/intrusion-sentinel/IntrusionSentinel.Server page firewall --rules "$f" --port %s; rm -f "$f"\n' \
         "$(encoded "$WORK/page-rules.tsv")" "$port" > "$WORK/page-rules.sh"
  on_machine "$WORK/page-rules.sh" > "$WORK/page-verdict" || : > "$WORK/page-verdict"
  verdict="$(machine_said verdict 'none|closed|some|wide|everyone' "$WORK/page-verdict")"
  groups="$(machine_said groups '[0-2]' "$WORK/page-verdict")"
  sources="$(machine_said sources '[0-9]{1,4}' "$WORK/page-verdict")"
  network="$(machine_said network 'yes|no' "$WORK/page-verdict")"
  more="$(machine_said more 'yes|no' "$WORK/page-verdict")"
  # Not there, or another word: read as "no".
  unread="$(machine_said unread 'yes|no' "$WORK/page-verdict")"
  if [[ -z "$verdict" || -z "$groups" || -z "$sources" || -z "$network" ]]; then
    page_left "the machine's answer about the rules was not understood, or it did not answer" "$stays"; return 0
  fi

  why=""
  if [[ "$verdict" == none ]]; then
    why="no network security group stands in front of the machine: nothing in Azure refuses anyone."
    todo="put a network security group on the machine's subnet or network card. Then start this setup again."
  elif [[ "$verdict" == everyone && "$signin" == password ]]; then
    why="port $port is open to everyone in the network security group, and people sign in with a password kept on the machine."
    todo="narrow the rule for port $port in Azure to your addresses, or turn the Microsoft Entra ID sign-in on. Then start this setup again."
  fi
  if [[ -n "$why" ]]; then
    headline="Who may open the page: the firewall of Azure does NOT decide, and the machine's own list goes on deciding."
    # Chosen and not in force is taken back too: left there, a later start could put it in force.
    if [[ "$state" == cloud || "$state" == off ]]; then
      if ! page_give_back; then
        if [[ "$PAGE_STATE" == pending ]]; then say "  why the choice was changed: $why"; else say "  why: $why"; fi
        say "  what to do: $todo"
        return 0
      fi
      [[ "$state" != cloud ]] || headline="Who may open the page: the firewall of Azure NO LONGER decides: the machine's own list decides from now."
    fi
    say "$headline"
    say "  why: $why"
    say "  what to do: $todo"
    return 0
  fi

  # Sent also after a pending change was taken: the machine keeps what was read in this run.
  # Every value is a fixed word, digits, a time, or the identifier built from names checked above.
  page_command "$(printf 'azure --machine "%s" --verdict %s --groups %s --sources %s --network %s --read-at %s' \
                    "$VM_SCOPE" "$verdict" "$groups" "$sources" "$network" "$read_at")" lock
  if [[ "$PAGE_STATE" != cloud || -n "$PAGE_REASON" ]]; then
    case "$PAGE_STATE" in
      pending) page_pending ;;
      open) page_not_closed ;;
      # With no state, the one read before the change says nothing of what answers after it.
      "") say "Who may open the page: the machine did not answer after the change was sent, so it is not known which lock answers now."
          say "  what to do: start this setup again." ;;
      *) if [[ "$PAGE_REASON" == person ]]; then
           say "Who may open the page: the machine's own list decides, as a person chose on the machine (two locks). It is kept."
         else
           todo="start this setup again."
           case "$PAGE_REASON" in
             azure) why="the machine does not answer as a machine of Azure" ;;
             another) why="the machine does not answer as the machine $VM_NAME" ;;
             container) why="Intrusion Sentinel runs in a container there, and the machine's own list decides" ;;
             refused) why="nginx refuses its configuration on the machine"
                      todo="correct the configuration of nginx on the machine, then start this setup again." ;;
             write) why="a file could not be written on the machine" ;;
             password) why="people sign in with a password on the machine, and the port is open to everyone" ;;
             site) why="the page's site on the machine is of an older version"
                   # The one command this step names: only the installer renews the site.
                   todo="on the machine, run the installer of the package, sudo ./install.sh, without --no-dashboard, then start this setup again." ;;
             *) why="the machine did not confirm the change" ;;
           esac
           say "Who may open the page: the firewall of Azure was not set to decide; $(page_stays "$PAGE_STATE")."
           say "  why: $why."
           say "  what to do: $todo"
         fi ;;
    esac
    # The machine may not have kept this reading, so a port open to everyone is said here.
    entra="keep the Microsoft Entra ID sign-in on"; [[ "$PAGE_REASON" != password ]] || entra="turn the Microsoft Entra ID sign-in on"
    [[ "$verdict" != everyone || ( "$PAGE_STATE" == list && "$PAGE_REASON" == person ) ]] || warn "port $port is open to everyone in the network security group: $entra, or narrow the rule."
    return 0
  fi

  if [[ "$state" != cloud && "$extra" -gt 0 ]]; then
    say "Who may open the page: from now on the firewall of Azure decides. The machine's list ($extra $([[ "$extra" -eq 1 ]] && printf entry || printf entries) beyond the default) no longer decides; it is kept. The rule in Azure is enough."
  else
    say "Who may open the page: the firewall of Azure decides. Nothing is configured on the machine."
  fi
  say "  The rule is written in Azure: portal -> $VM_NAME -> Networking -> inbound rule, TCP, destination port $port, from your addresses."

  # A source is shown only as an address, a network or a tag of Azure; at most the 20 the machine gives, and "and more"
  # when the machine says that it has others.
  shown=""
  while IFS= read -r source; do
    n=$((n + 1))
    [[ "$source" =~ ^[A-Za-z0-9.:/]{1,60}$ ]] || source="(a source that cannot be shown)"
    shown="$shown${shown:+, }$source"
  done < <(awk -F'\t' '$1 == "source" { print $2 }' "$WORK/page-verdict" | head -n 20)
  if [[ $n -eq 0 ]]; then shown="a rule that could not be read"
  else
    [[ "$more" != yes && "$sources" -le "$n" ]] || shown="$shown, and more"
    [[ "$unread" != yes ]] || shown="$shown and a rule that could not be read"
  fi
  case "$verdict" in
    closed) say "  Read now: port $port closed to the internet. To let an office in, write the rule above." ;;
    some) say "  Read now: port $port open to $sources address(es) or network(s): $shown" ;;
  esac
  [[ "$network" != yes ]] || say "  The machine's own virtual network also reaches the sign-in, as Azure's default rule lets it."
  case "$verdict" in
    wide) warn "port $port is open to a wide range ($shown): look at the rule again." ;;
    everyone) warn "port $port is OPEN TO EVERYONE in the network security group: the whole internet reaches the sign-in. Only the Microsoft Entra ID sign-in stands before the page." ;;
  esac
  return 0
}

page_access

# hosts_of <"-" or the name of a watch>: reads what that watch's application called, places each host, and approves
# only after a yes. Sets HOSTS_DONE. The name is "-" or lower-case letters and digits: checked where it was made.
hosts_of() {
local inst_opt="" file_opt=""
[[ "$1" == "-" || "$1" =~ ^[a-z0-9]{1,20}$ ]] || stop "the name of the watch cannot be used" "it is not lower-case letters and digits" "report it"
if [[ "$1" != "-" ]]; then inst_opt=" --instance $1"; file_opt=" --env-file /etc/intrusion-sentinel/azure.d/$1.env"; fi
printf '/opt/intrusion-sentinel/IntrusionSentinel.Server azure check%s 2>&1 | grep -E "^((ok|FAILED|EMPTY) +app-insights|REFUSED )" | head -3\n' "$file_opt" > "$WORK/read.sh"
on_machine "$WORK/read.sh" > "$WORK/read" || true
HOSTS_DONE=0
if grep -Eq '^(FAILED|REFUSED)' "$WORK/read"; then
  warn "the machine cannot read the workspace yet: $(sed -n -e 's/^FAILED *//p' -e 's/^REFUSED *//p' "$WORK/read" | head -1 | tr -cd 'A-Za-z0-9 .:/_()-')"
  warn "a role given a moment ago needs some minutes; a role in the request needs the administrator. Start this again afterwards: it goes on from here."
else
  say "Reading the host names of your resources in $(wc -l < "$WORK/subs" | tr -d ' ') subscription(s)..."
  # One kind of resource, one property: the one where Azure itself writes the host name. A property that holds free
  # text on some kind of resource is not read. The custom names of a web app are read too, and shown apart.
  graph "resources | extend h = case(type =~ 'microsoft.web/sites', array_concat(pack_array(properties.defaultHostName), properties.hostNames), type =~ 'microsoft.keyvault/vaults', pack_array(properties.vaultUri), type =~ 'microsoft.documentdb/databaseaccounts', pack_array(properties.documentEndpoint), type =~ 'microsoft.storage/storageaccounts', pack_array(properties.primaryEndpoints.blob, properties.primaryEndpoints.queue, properties.primaryEndpoints.table, properties.primaryEndpoints.file, properties.primaryEndpoints.web, properties.primaryEndpoints.dfs), type =~ 'microsoft.search/searchservices', pack_array(properties.endpoint), type =~ 'microsoft.cognitiveservices/accounts', pack_array(properties.endpoint), type =~ 'microsoft.app/containerapps', pack_array(properties.configuration.ingress.fqdn), type =~ 'microsoft.apimanagement/service', pack_array(properties.gatewayUrl), type =~ 'microsoft.signalrservice/signalr', pack_array(properties.hostName), type =~ 'microsoft.appconfiguration/configurationstores', pack_array(properties.endpoint), type =~ 'microsoft.servicebus/namespaces', pack_array(properties.serviceBusEndpoint), type =~ 'microsoft.sql/servers', pack_array(properties.fullyQualifiedDomainName), type =~ 'microsoft.cache/redis', pack_array(properties.hostName), dynamic([])) | mv-expand h | where isnotempty(h) | project host = tostring(h), name, type, resourceGroup, subscriptionId, created = tostring(systemData.createdAt)" \
        "data[].[host, name, type, resourceGroup, subscriptionId, created]" > "$WORK/inventory.raw" || : > "$WORK/inventory.raw"
  # The other names Azure itself gives to a resource (specification 016), each from the one property where Azure writes
  # it: the name of each region of a database account; its graph interface, which has no property and is the account's
  # own name before a fixed ending, only on an account made for it; each endpoint of an AI account; and where an
  # Application Insights resource sends its telemetry, a host of the platform that every organisation shares. A question
  # that fails adds nothing: those hosts stay NOT PLACED. An address is taken only when the host is all of it up to a
  # slash, a port or the end: a value with a name and an at sign before the host, or with an odd character, gives nothing.
  local more
  for more in \
    "resources | where type =~ 'microsoft.documentdb/databaseaccounts' | mv-expand l = properties.locations | extend h = tostring(l.documentEndpoint)" \
    "resources | where type =~ 'microsoft.documentdb/databaseaccounts' | mv-expand c = properties.capabilities | where tostring(c.name) =~ 'EnableGremlin' | extend h = strcat(tolower(name), '.gremlin.cosmos.azure.com')" \
    "resources | where type =~ 'microsoft.documentdb/databaseaccounts' | mv-expand c = properties.capabilities | where tostring(c.name) =~ 'EnableGremlin' | extend h = strcat(tolower(name), '.gremlin.cosmosdb.azure.com')" \
    "resources | where type =~ 'microsoft.cognitiveservices/accounts' | mv-expand e = properties.endpoints | extend h = extract('(https://[A-Za-z0-9.-]+)(:[0-9]+)?[^A-Za-z0-9._%@:-]', 1, tostring(e))" \
    "resources | where type =~ 'microsoft.insights/components' | extend h = extract('IngestionEndpoint=(https://[A-Za-z0-9.-]+)(:[0-9]+)?([/;]|\$)', 1, tostring(properties.ConnectionString))"; do
    graph "$more | where isnotempty(h) | project host = h, name, type, resourceGroup, subscriptionId, created = tostring(systemData.createdAt)" \
          "data[].[host, name, type, resourceGroup, subscriptionId, created]" >> "$WORK/inventory.raw" 2>/dev/null || true
  done
  # What Azure returned is data written by whoever may create a resource: only lines that are what they should be go on.
  # Six fields; the first a host name or an address of one; no control character anywhere. The subscription's name in
  # place of its id, cleaned, for the person who reads the proposal.
  awk -F'\t' 'BEGIN { OFS = "\t" }
              NR == FNR { n = $2; gsub(/[^A-Za-z0-9 ._()-]/, "?", n); name[$1] = n; next }
              { ok = (NF == 6 && $1 ~ /^(https?:\/\/)?[A-Za-z0-9.-]+(:[0-9]+)?(\/[A-Za-z0-9._~\/-]*)?$/)
                for (i = 1; i <= NF; i++) if ($i ~ /[[:cntrl:]]/) ok = 0
                if (!ok) next
                for (i = 2; i <= 6; i++) gsub(/[^A-Za-z0-9 ._\/():-]/, "?", $i)
                if ($5 in name) $5 = name[$5]
                print }' \
      "$WORK/subs" "$WORK/inventory.raw" | awk '!seen[$0]++' > "$WORK/inventory"
  [[ -s "$WORK/inventory" ]] || warn "Azure gave no host name for your resources: every host will be shown as NOT PLACED. Nothing is approved by itself; you can still name the ones you know."
  say "Host names found: $(wc -l < "$WORK/inventory" | tr -d ' ')"
  : > "$WORK/proposal"
  local page=1 pages=1
  while [[ $page -le $pages && $page -le 50 ]]; do
    # The list travels encoded: letters and digits only, so that no name in it can be a line of this script.
    printf 'f="$(umask 077; mktemp /run/sentinel-inventory.XXXXXX)"; printf %%s "%s" | base64 -d > "$f"\n/opt/intrusion-sentinel/IntrusionSentinel.Server azure hosts propose --inventory "$f" --page %s%s; rm -f "$f"\n' \
           "$(encoded "$WORK/inventory")" "$page" "$inst_opt" > "$WORK/propose.sh"
    on_machine "$WORK/propose.sh" > "$WORK/page" || stop "the proposal of the hosts did not come" "the machine did not answer" "start this again"
    sed -n '1s|^page [0-9]*/\([0-9]*\) total [0-9]*$|\1|p' "$WORK/page" > "$WORK/pages"
    [[ -s "$WORK/pages" ]] || stop "the proposal of the hosts came incomplete" "its first line is missing, so some hosts may be missing too" "start this again; nothing was approved"
    pages="$(cat "$WORK/pages")"
    # Eleven fields, the sixth a host name or an address: anything else is not a line of the proposal.
    sed 1d "$WORK/page" | awk -F'\t' 'NF == 11 && $6 ~ /^[A-Za-z0-9._:?-]+$/' >> "$WORK/proposal"
    page=$((page + 1))
  done
  # group, proposed, new, approved, calls, host, resource, type, resource group, subscription, created
  show() { awk -F'\t' -v g="$1" '$1 == g { printf "  %-10s %8s calls  %s%s%s\n", ($4 == "approved" ? "[approved]" : ""), $5, $6, ($7 != "-" ? "   <- " $7 " (" $9 ", " $10 ")" : ""), ($3 == "new" ? "   NEW: created " $11 ", look twice" : "") }' "$WORK/proposal"; }
  count() { awk -F'\t' -v g="$1" '$1 == g' "$WORK/proposal" | wc -l | tr -d ' '; }
  if [[ ! -s "$WORK/proposal" ]]; then
    warn "the application called no host in the last day (is it new?). Nothing is approved. Start this again after a day."
  else
    say "YOURS: exactly the host name Azure gave to one of your resources ($(count yours))"; show yours
    say "MICROSOFT'S PLATFORM: its sign-in and management hosts, and where your resources send their telemetry. They serve every organisation, an attacker's too: approving them means their calls are not reported ($(count platform))"; show platform
    if [[ "$(count named)" -gt 0 ]]; then
      say "NAMES SOMEONE CHOSE on your resources, such as a custom domain. Whoever may change the resource may add one: not proposed ($(count named))"; show named
    fi
    say "NOT PLACED: in no subscription you can read. Perhaps in one you cannot see, perhaps not yours ($(count not-placed))"; show not-placed
    if [[ "$(count internal)" -gt 0 ]]; then
      say "INTERNAL ADDRESSES: never proposed. Approving one switches its watch off, and an attacker reaches the cloud's metadata this way ($(count internal))"; show internal
    fi
    awk -F'\t' '$2 == "yes" && $4 != "approved" { print $6 }' "$WORK/proposal" | sort -u > "$WORK/approve"
    say "A name alone proves nothing, and a resource can be in your subscription because an attacker put it there: read the list."
    if agree "Approve the $(wc -l < "$WORK/approve" | tr -d ' ') host(s) under YOURS and MICROSOFT'S PLATFORM that are not approved yet? What is approved already stays"; then
      EXTRA="$(ask "Any other host of the list that you know is yours (exact names, comma-separated, empty for none)" "")"
      list "$EXTRA" >> "$WORK/approve"
      # Host names and nothing else, whatever came from the machine or from the keyboard.
      grep -E '^[A-Za-z0-9.-]+$' "$WORK/approve" | sort -u > "$WORK/approve.clean" || true
      if [[ -s "$WORK/approve.clean" ]]; then
        printf 'printf %%s "%s" | base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure hosts add%s\n' "$(encoded "$WORK/approve.clean")" "$inst_opt" > "$WORK/set.sh"
        on_machine "$WORK/set.sh" > "$WORK/set" || true
        grep -q '^approved' "$WORK/set" || stop "the approved hosts were not written" "$(head -1 "$WORK/set" | tr -cd 'A-Za-z0-9 .:/_()-')" "start this again"
        say "Approved now: $(cut -f2 "$WORK/set" | head -1) host(s) in all. The others will be reported by the watch."
      else
        say "Nothing new to approve."
      fi
      HOSTS_DONE=1
    else
      warn "no host was approved now. The watch needs at least one to start. Start this again when you have looked at the list."
      [[ "$(awk -F'\t' '$4 == "approved"' "$WORK/proposal" | wc -l | tr -d ' ')" -gt 0 ]] && HOSTS_DONE=1
    fi
  fi
fi
return 0
}

# sources_of <"-" or the name of a watch>: for each kind of log that never reached this workspace, asks whether to leave
# it out of this watch (specification 016). Only an explicit yes leaves one out: it is then not read, not a fault of the
# check, and the report goes on saying that it is not watched there. The application's own telemetry is never asked
# about: without it there is no watch.
sources_of() {
local inst_opt="" file_opt="" source gone=""
[[ "$1" == "-" || "$1" =~ ^[a-z0-9]{1,20}$ ]] || return 0
if [[ "$1" != "-" ]]; then inst_opt=" --instance $1"; file_opt=" --env-file /etc/intrusion-sentinel/azure.d/$1.env"; fi
printf '/opt/intrusion-sentinel/IntrusionSentinel.Server azure check%s 2>&1 | grep -E "^MISSING " | head -4\n' "$file_opt" > "$WORK/sources.sh"
on_machine "$WORK/sources.sh" > "$WORK/sources" || true
# Only the names of the fixed list: what comes back from the machine is never a word of a command.
for source in defender sql-audit waf; do
  grep -q "^MISSING $source: " "$WORK/sources" || continue
  if agree "The logs of '$source' never reached this workspace. Leave them out of this watch (nobody then watches them here, and the watch counts as healthy without them; say no if they will be sent later)"; then
    gone="$gone $source"
  else
    say "  $source: kept. Until its logs arrive the check reports it; 'sudo xrc-check --request' on the machine says what to ask, and of whom."
  fi
done
[[ -n "$gone" ]] || return 0
printf '/opt/intrusion-sentinel/IntrusionSentinel.Server azure sources off%s%s\n' "$gone" "$inst_opt" > "$WORK/sources-set.sh"
on_machine "$WORK/sources-set.sh" > "$WORK/sources-set" || true
if grep -q '^sources' "$WORK/sources-set"; then
  say "Left out of this watch, so not watched in this workspace:$gone. To take one back, on the machine: azure sources on <source>"
else
  warn "the sources were not changed: $(head -1 "$WORK/sources-set" | tr -cd 'A-Za-z0-9 .:/_()-')"
fi
return 0
}

# not_placed: what the machine could not place, and why, from its answer in $WORK/regions.
not_placed() {
  sed -n -e 's/^unplaced	/  in no region found: /p' -e 's/^twice	/  in two regions, so not placed: /p' -e 's/^note	/  /p' "$WORK/regions" | tr -cd 'A-Za-z0-9 .:,?/_()\n-'
}

# regions_of <"-" or the name of a watch>: in which Azure regions the application is, for the lines on the page's map
# (specification 017). Reads where the resources are with the sign-in of this person. The machine gets their names and
# regions to place the components its log names, and writes in its settings only what a person said yes to. The watch works without: whatever goes wrong here is said.
regions_of() {
  local inst_opt=""
  [[ "$1" == "-" || "$1" =~ ^[a-z0-9]{1,20}$ ]] || return 0
  [[ "$1" == "-" ]] || inst_opt=" --instance $1"
  printf '/opt/intrusion-sentinel/IntrusionSentinel.Server azure regions list%s | cut -c1-60\n' "$inst_opt" > "$WORK/regions-list.sh"
  if ! on_machine "$WORK/regions-list.sh" > "$WORK/regions-list"; then
    warn "the machine did not say which regions the application has: nothing is proposed for the map."
    return 0
  fi
  if grep -Eq '^[A-Za-z0-9]{1,40}(:|$)' "$WORK/regions-list" && ! grep -q '^usage:' "$WORK/regions-list"; then
    say "The regions of the application are set already, for the lines on the map: they are kept. To change them, on the machine: azure regions set <region>"
    return 0
  fi
  if [[ ! -f "$WORK/places" ]]; then
    graph "resources | where type in~ ('microsoft.web/sites', 'microsoft.app/containerapps', 'microsoft.sql/servers') | project location, name" \
          "data[].[location, name]" > "$WORK/places.raw" || { rm -f "$WORK/places.raw"
      warn "the regions of your resources could not be read from Azure: none is proposed for the map. A person can name one on the machine: azure regions set <region>."
      return 0; }
    [[ "$(wc -l < "$WORK/places.raw" | tr -d ' ')" -lt 1000 ]] || warn "Azure returned 1000 resources, its most in one answer: there may be more, whose region is not proposed."
    # A name is written by whoever may create a resource: two fields, a region and a name, each of its own characters.
    awk -F'\t' 'NF == 2 && length($1) <= 40 && length($2) <= 100 && $1 ~ /^[a-z0-9]+$/ && $2 ~ /^[A-Za-z0-9._-]+$/' "$WORK/places.raw" | sort -u > "$WORK/places" || true
  fi
  if [[ ! -s "$WORK/places" ]]; then
    say "Azure shows you no web app, container app or database server: no region is proposed for the map. A person can name one on the machine: azure regions set <region>."
    return 0
  fi
  printf 'f="$(umask 077; mktemp /run/sentinel-places.XXXXXX)"; printf %%s "%s" | base64 -d > "$f"\n/opt/intrusion-sentinel/IntrusionSentinel.Server azure regions propose --inventory "$f"%s; rm -f "$f"\n' \
         "$(encoded "$WORK/places")" "$inst_opt" > "$WORK/regions-propose.sh"
  if ! on_machine "$WORK/regions-propose.sh" > "$WORK/regions.raw"; then
    warn "the machine did not answer: no region is proposed for the map. A person can name one on the machine: azure regions set <region>."
    return 0
  fi
  # Azure puts an empty line after what the machine wrote.
  grep -v '^[[:space:]]*$' "$WORK/regions.raw" > "$WORK/regions" || true
  # Only lines that are what they should be: a region, and names of the same characters as above.
  sed -n 's/^region	//p' "$WORK/regions" | grep -E '^[a-z0-9]{1,40}(:[A-Za-z0-9._,-]+)?$' | head -10 > "$WORK/regions-new" || true
  # A line with no mark of its own is an error the machine said: it is the reason, whatever else was written.
  [[ -s "$WORK/regions" ]] || echo "the machine gave no answer" > "$WORK/regions"
  grep -Ev '^(region|unplaced|twice|note)	' "$WORK/regions" > "$WORK/regions-why" || true
  if [[ ! -s "$WORK/regions-new" && -s "$WORK/regions-why" ]]; then
    warn "no region is proposed for the map: $(head -1 "$WORK/regions-why" | tr -cd 'A-Za-z0-9 .,:/_()-' | cut -c1-200). The watch works without; a person can name one on the machine: azure regions set <region>."
    return 0
  fi
  if [[ ! -s "$WORK/regions-new" ]]; then
    say "No region was found for the components in this watch's log: the map shows its attempts without lines. A person can name one on the machine: azure regions set <region>."
    not_placed
    return 0
  fi
  say "WHERE THE APPLICATION IS. On the page's map a faint line joins each attempt to the region of what was tried. Everyone who sees the map sees these regions, never the names of the components."
  sed -e 's/:/: /' -e 's/,/, /g' -e 's/^/  /' "$WORK/regions-new"
  not_placed
  [[ "$(wc -l < "$WORK/regions-new" | tr -d ' ')" -ne 1 ]] || say "  With one region every attempt has a line to it, whatever component was tried: those not placed too."
  if ! agree "Show these regions on the map?"; then
    say "No region is set: the map shows the attempts without lines. To set them later, on the machine: azure regions set <region>"
    return 0
  fi
  printf 'printf %%s "%s" | base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure regions set%s\n' "$(encoded "$WORK/regions-new")" "$inst_opt" > "$WORK/regions-set.sh"
  on_machine "$WORK/regions-set.sh" > "$WORK/regions-set" || true
  if grep -q '^regions	[0-9]' "$WORK/regions-set"; then
    say "The regions are set. To change them, on the machine: azure regions set <region>"
  else
    warn "the regions were not set: $(head -1 "$WORK/regions-set" | tr -cd 'A-Za-z0-9 .:/_()-'). The watch works without them."
  fi
  return 0
}

# origins_of <"-" or the name of a watch>: where the organisation's own database logins come from (specs/014). Reads
# the addresses its resources leave from, shows each with its resource, and gives the machine only what a person said
# yes to. A login from an approved origin is not reported as a new origin; it stays in the report. Two groups, asked
# apart, because they are not the same promise: a public address of the subscription is the organisation's alone, while
# its resource exists; an outgoing address of a web app or a container app is Azure's, and other customers on the same
# servers leave from it. Origins are not needed for the watch to start: whatever goes wrong here is said, and the setup
# goes on.
origins_of() {
local inst_opt="" since
[[ "$1" == "-" || "$1" =~ ^[a-z0-9]{1,20}$ ]] || stop "the name of the watch cannot be used" "it is not lower-case letters and digits" "report it"
[[ "$1" == "-" ]] || inst_opt=" --instance $1"
if [[ ! -f "$WORK/origins" ]]; then
  say "Reading the addresses your resources leave from..."
  # One property for each kind of resource: the one where Azure itself writes the address.
  if ! graph "resources | extend a = case(type =~ 'microsoft.network/publicipaddresses', pack_array(properties.ipAddress), type =~ 'microsoft.web/sites', split(tostring(properties.possibleOutboundIpAddresses), ','), type =~ 'microsoft.app/containerapps', properties.outboundIpAddresses, dynamic([])) | mv-expand a | extend address = trim(' ', tostring(a)) | where isnotempty(address) | project address, name, type = tolower(type), resourceGroup, subscriptionId, created = tostring(systemData.createdAt) | order by type asc, name asc" \
        "data[].[address, name, type, resourceGroup, subscriptionId, created]" > "$WORK/origins.raw"; then
    warn "the addresses your resources leave from could not be read from Azure: no origin is proposed. A person can name one on the machine: azure origins add <address>."
    return 0
  fi
  [[ "$(wc -l < "$WORK/origins.raw" | tr -d ' ')" -lt 1000 ]] || warn "Azure returned 1000 addresses, its most in one answer: there may be more, which are not shown here."
  # A resource made in the last 30 days is marked: an attacker who may create one would make it now.
  since="$(date -u -v-30d +%Y-%m-%d 2>/dev/null || date -u -d '30 days ago' +%Y-%m-%d 2>/dev/null || echo 9999-99-99)"
  # What Azure returned is data written by whoever may create a resource: six fields, the first an address in numbers
  # and nothing else, no control character anywhere. An address is checked piece by piece, as the machine will read
  # it: one the machine would refuse must not get that far. The subscription's name in place of its id, cleaned.
  awk -F'\t' -v since="$since" 'BEGIN { OFS = "\t" }
              function v4(a,    p, n, i) { n = split(a, p, "."); if (n != 4) return 0
                for (i = 1; i <= 4; i++) if (p[i] !~ /^[0-9]+$/ || length(p[i]) > 3 || p[i] + 0 > 255 || (length(p[i]) > 1 && substr(p[i], 1, 1) == "0")) return 0
                return (p[1] + p[2] + p[3] + p[4] > 0) }
              function v6(a,    p) { return (a ~ /^[0-9A-Fa-f:]+$/ && length(a) <= 39 && split(a, p, ":") >= 3 && a ~ /[1-9A-Fa-f]/) }
              NR == FNR { n = $2; gsub(/[^A-Za-z0-9 ._()-]/, "?", n); name[$1] = n; next }
              { ok = (NF == 6 && (v4($1) || v6($1)))
                for (i = 1; i <= NF; i++) if ($i ~ /[[:cntrl:]]/) ok = 0
                if (!ok) next
                for (i = 2; i <= 5; i++) gsub(/[^A-Za-z0-9 ._\/():-]/, "?", $i)
                if ($5 in name) $5 = name[$5]
                day = substr($6, 1, 10); if (day !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) day = "-"
                print ($3 == "microsoft.network/publicipaddresses" ? "own" : "shared"), $1, $2, $3, $4, $5, day, (day != "-" && day >= since ? "new" : "-") }' \
      "$WORK/subs" "$WORK/origins.raw" > "$WORK/origins"
fi
if [[ ! -s "$WORK/origins" ]]; then
  say "No outgoing address was found for your resources: nothing to propose as an origin of your own database logins. A person can name one on the machine: azure origins add <address>."
  return 0
fi
printf '/opt/intrusion-sentinel/IntrusionSentinel.Server azure origins list%s\n' "$inst_opt" > "$WORK/origins-list.sh"
on_machine "$WORK/origins-list.sh" | grep -E '^[0-9A-Fa-f.:/]+$' > "$WORK/origins-approved" || true
# Not yet approved, as an exact address. One inside an approved network is asked again and written once: harmless.
awk -F'\t' 'NR == FNR { done[$1] = 1; next } !($2 in done)' "$WORK/origins-approved" "$WORK/origins" > "$WORK/origins-new"
if [[ ! -s "$WORK/origins-new" ]]; then
  say "The addresses your resources leave from are approved already as origins of your database logins."
  return 0
fi
# group, address, resource, type, resource group, subscription, created, new
shown() { awk -F'\t' -v g="$1" '$1 == g { key = $3 " (" $5 ", " $6 ")"; if (!(key in seen)) { seen[key] = 1; order[++n] = key; mark[key] = ($8 == "new" ? "   NEW: created " $7 ", look twice" : "") }
                                           if (!((key, $2) in had)) { had[key, $2] = 1; list[key] = list[key] (list[key] == "" ? "" : ", ") $2 } }
                               END { for (i = 1; i <= n; i++) printf "  %s: %s%s\n", order[i], list[order[i]], mark[order[i]] }' "$WORK/origins-new"; }
# Addresses, not rows: two resources can leave from the same one.
counted() { awk -F'\t' -v g="$1" '$1 == g { print $2 }' "$WORK/origins-new" | sort -u | wc -l | tr -d ' '; }
: > "$WORK/origins-approve"
say "WHERE YOUR OWN DATABASE LOGINS COME FROM. A login from an approved address is not reported as a new origin; it stays in the report."
if [[ "$(counted own)" -gt 0 ]]; then
  say "YOURS ALONE, WHILE THE RESOURCE EXISTS: public addresses of your subscriptions, such as a NAT gateway, a firewall or a machine ($(counted own))"; shown own
  say "A resource can be in your subscription because an attacker put it there: read the list, and look twice at what is NEW. When you delete one of these resources its address goes back to Azure: remove the origin then (azure origins remove <address>)."
  if agree "Approve these $(counted own) address(es) as origins of your own database logins?"; then
    awk -F'\t' '$1 == "own" { print $2 }' "$WORK/origins-new" >> "$WORK/origins-approve"
  else
    say "None of them is approved. To approve only some, on the machine: azure origins add <address>."
  fi
fi
if [[ "$(counted shared)" -gt 0 ]]; then
  say "SHARED WITH OTHER CUSTOMERS OF AZURE: the addresses Azure gives to your web apps and container apps to go out ($(counted shared))"; shown shared
  say "Other customers on the same servers leave from these addresses too: approving them also silences a login of theirs to your database. Approve them only if the false alarms of your own application are worse than that."
  if agree "Approve these $(counted shared) shared address(es) too?"; then
    awk -F'\t' '$1 == "shared" { print $2 }' "$WORK/origins-new" >> "$WORK/origins-approve"
  fi
fi
# Addresses and nothing else, whatever came from Azure.
grep -E '^[0-9A-Fa-f.:]+$' "$WORK/origins-approve" | sort -u > "$WORK/origins-approve.clean" || true
if [[ -s "$WORK/origins-approve.clean" ]]; then
  printf 'printf %%s "%s" | base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure origins add%s\n' "$(encoded "$WORK/origins-approve.clean")" "$inst_opt" > "$WORK/origins-set.sh"
  on_machine "$WORK/origins-set.sh" > "$WORK/origins-set" || true
  # Only the number of the machine's own line is shown. A refusal does not stop the setup: the watch works without origins.
  if grep -q '^origins	[0-9]' "$WORK/origins-set"; then
    say "Approved now: $(sed -n 's/^origins	\([0-9][0-9]*\)	.*/\1/p' "$WORK/origins-set" | head -1) origin(s) in all. A login from anywhere else is reported as before."
  else
    warn "the origins were not written on the machine: $(head -1 "$WORK/origins-set" | tr -cd 'A-Za-z0-9 .:/_()-'). Nothing was approved; a person can name them on the machine: azure origins add <address>."
  fi
else
  say "No origin was approved. A login from an address your application never used is reported, as before."
fi
return 0
}

# instance_name <workspace name>: a short name for a named watch, lower-case letters and digits, not one in use.
instance_name() {
  local base n=1 name
  base="$(printf '%s' "$1" | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9' | cut -c1-18)"; [[ -n "$base" ]] || base="watch"
  name="$base"
  while awk -F'\t' -v n="$name" '$2 == n { found = 1 } END { exit !found }' "$WORK/watches"; do n=$((n + 1)); name="$base$n"; done
  printf '%s' "$name"
}

: > "$WORK/units"
while IFS=$'\t' read -r WS_NAME _ _ WS_ID WS_SCOPE <&3; do
  step "The watch of $WS_NAME"
  ws_id="$(printf '%s' "$WS_ID" | tr 'A-F' 'a-f')"
  INSTANCE="$(awk -F'\t' -v id="$ws_id" '$3 == id { print $2; exit }' "$WORK/watches")"
  if [[ -z "$INSTANCE" ]]; then
    # The first watch of a machine has no name; each one after it is a named one, on a port of its own.
    [[ "$UNREAD_WATCHES" -eq 0 ]] \
      || stop "a watch on the machine was not understood, so no new one is written" "$UNREAD_WATCHES settings file(s) in /etc/intrusion-sentinel (azure.env, azure.d) have a name or a workspace id this setup cannot read" "look at them on the machine: a watch's file is named in lower-case letters and digits and holds one line Azure__WorkspaceId=<id>"
    if ! agree "The machine does not watch $WS_NAME yet. Set up a new watch of it on $VM_NAME?"; then
      warn "$WS_NAME is not watched: you did not say yes."
      continue
    fi
    if awk -F'\t' '$2 == "-" { found = 1 } END { exit !found }' "$WORK/watches"; then INSTANCE="$(instance_name "$WS_NAME")"; else INSTANCE="-"; fi
    if [[ "$INSTANCE" == "-" ]]; then env_file=/etc/intrusion-sentinel/azure.env; inst_arg=""; else env_file="/etc/intrusion-sentinel/azure.d/$INSTANCE.env"; inst_arg=" --instance $INSTANCE"; fi
    [[ "$INSTANCE" == "-" || "$INSTANCE" =~ ^[a-z0-9]{1,20}$ ]] || stop "the name of the new watch cannot be used" "it is not lower-case letters and digits" "report it"
    WATCH_NAME="$(ask "How should the messages call this application" "$WS_NAME")"
    [[ "$WATCH_NAME" =~ ^[A-Za-z0-9\ ._-]{1,60}$ ]] || stop "that name cannot be used" "it may hold letters, digits, spaces and . _ - (1 to 60)" "start again and give another name"
    AZ_KEY="$(openssl rand -hex 24)"; AZ_HASH="$(printf '%s' "$AZ_KEY" | sha256)"
    # The name was checked above (letters, digits, spaces and . _ -); the id is Azure's, checked to be one; the name of
    # the watch is lower-case letters and digits.
    client_arg=""; [[ "$CLIENT_ID" =~ $GUID_RE ]] && client_arg=" --client-id $CLIENT_ID"
    cat > "$WORK/init.sh" <<INIT
install -d -m 0750 -g intrusion-sentinel /etc/intrusion-sentinel/azure.d
install -m 0640 -g intrusion-sentinel /dev/null $env_file.new && mv -n $env_file.new $env_file; rm -f $env_file.new
/opt/intrusion-sentinel/IntrusionSentinel.Server azure init --workspace "$WS_ID" --name "$WATCH_NAME" --key-hash "$AZ_HASH"$client_arg$inst_arg
INIT
    on_machine "$WORK/init.sh" | grep -q $'^written\t.*\tnew\t' || stop "the settings of the watch of $WS_NAME were not written" "the machine refused them, or a file was there already" "start this again; if it repeats, read $env_file on the machine"
    printf 'watch\t%s\t%s\n' "$INSTANCE" "$ws_id" >> "$WORK/watches"
    show_key "The KEY of the watch of Azure ('$WATCH_NAME')." "$AZ_KEY"; unset AZ_KEY
    say "The watch is set$([[ "$INSTANCE" != "-" ]] && printf ', with the name %s' "$INSTANCE")."
  else
    say "This watch is set already$([[ "$INSTANCE" != "-" ]] && printf ' (its name: %s)' "$INSTANCE"): its settings and its key are kept."
  fi
  say "The hosts this application may call:"
  hosts_of "$INSTANCE"
  if [[ $HOSTS_DONE -eq 1 ]]; then
    if [[ "$INSTANCE" == "-" ]]; then echo intrusion-sentinel-azure; else echo "intrusion-sentinel-azure@$INSTANCE"; fi >> "$WORK/units"
    origins_of "$INSTANCE"
    sources_of "$INSTANCE"
    regions_of "$INSTANCE"
  fi
done 3< "$WORK/chosen"

# ------------------------------------------------------------------------------------------- 7. the alert channel

step "Where the alerts go"
say "In Microsoft Teams: the channel -> More options (...) -> Workflows -> 'Send webhook alerts to a channel' -> copy the address."
TEAMS="$(secret "Paste the address of the Teams workflow, or Enter to leave the channel as it is")"
if [[ -n "$TEAMS" ]]; then
  [[ "$TEAMS" =~ $TEAMS_RE ]] \
    || stop "that is not the address of a Teams workflow" "its host must end with logic.azure.com or api.powerplatform.com" "copy the whole address the workflow gives, and start this again"
  # In a file only you can read, given to Azure as a protected parameter: never on a command line, never in what Azure keeps.
  ( umask 077; printf 'TEAMS_WORKFLOW_URL=%s' "$TEAMS" > "$WORK/protected" ); unset TEAMS
  printf 'xrc-alerts from-env >/dev/null 2>&1 && echo CHANNEL SET || echo CHANNEL REFUSED\n' > "$WORK/alerts.sh"
  ALERTS_COMMAND=1
  az vm run-command create --subscription "$VM_SUB" -g "$VM_GROUP" --vm-name "$VM_NAME" --name sentinel-alerts \
     --script @"$WORK/alerts.sh" --protected-parameters @"$WORK/protected" --output none || warn "Azure did not run the command that sets the channel"
  rm -f "$WORK/protected"
  if az vm run-command show --subscription "$VM_SUB" -g "$VM_GROUP" --vm-name "$VM_NAME" --name sentinel-alerts --expand instanceView \
        --query "instanceView.output" -o tsv 2>/dev/null | grep -q '^CHANNEL SET'; then
    say "The Teams channel is set. A test message is sent at the end."
  else
    warn "the machine did not confirm the channel: the check below says whether the alerts are on."
  fi
  az vm run-command delete --subscription "$VM_SUB" -g "$VM_GROUP" --vm-name "$VM_NAME" --name sentinel-alerts --yes --output none 2>/dev/null || true
  ALERTS_COMMAND=0
fi

# ----------------------------------------------------------------------------------------- 8. start, and the check

step "Starting, and checking that the setup is whole"
SEND_TEST=0
agree "Send a test message to the alert channel at the end, if one is set?" && SEND_TEST=1
cat > "$WORK/start.sh" <<START
for u in $(paste -sd' ' "$WORK/units"); do systemctl enable --now "\$u" >/dev/null 2>&1; done
systemctl try-restart intrusion-sentinel-azure 'intrusion-sentinel-azure@*' >/dev/null 2>&1; systemctl restart intrusion-sentinel; sleep 8
/usr/local/sbin/xrc-check 2>&1 | tail -40
if [ "$SEND_TEST" != 1 ]; then
  echo "TEST MESSAGE: not sent, you did not ask for it. On the machine: sudo xrc-alerts test"
elif grep -Eqs '^Alerts__(Telegram__BotToken|Teams__WorkflowUrl)=.' /etc/intrusion-sentinel/alerts.env; then
  if /usr/local/sbin/xrc-alerts test >/dev/null 2>&1; then echo "TEST MESSAGE: sent to the alert channel. Look for it there."; else echo "TEST MESSAGE: NOT SENT. On the machine: sudo xrc-alerts test   says why."; fi
else
  echo "TEST MESSAGE: none, no alert channel is set."
fi
START
on_machine "$WORK/start.sh" || warn "the machine did not answer the check"

step "Done"
if [[ -s "$WORK/request" ]]; then
  ( umask 077
    { printf '# Intrusion Sentinel: what an administrator of Azure has to give. Asked by %s.\n# Each line gives one role, on one resource, to one identity. Read them, then run them in Azure Cloud Shell.\n\n' "$ME"; cat "$WORK/request"; } > "$REQUEST" )
  say "Some roles are not yours to give. One request for whoever may is in:"
  say "    $REQUEST"
  say "Send it. When it is done, start this setup again: it finishes what is left."
fi
say "A terminal on the machine, if you ever need one: Azure portal -> $VM_NAME -> Connect -> Bastion -> Developer -> Microsoft Entra ID."
say "To see at any time whether the setup is whole: start this again, or on the machine: sudo xrc-check"
