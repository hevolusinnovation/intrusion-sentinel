# Who may open the monitoring page: the list kept on the machine, and the two nginx files written from it. A library:
# sourced by install.sh on the line before dashboard.sh, and by xrc-page from /usr/local/lib/intrusion-sentinel/.
# Sourcing it defines functions and two fixed values, and does nothing else: it reads no file and runs no command.
# Everything it reads (the kept file, a list given by a person) is data: checked against a pattern, never run.

# Who may open the page, and its port: a file a person can read and change, and no update forgets. Read as data, never
# run as a script. Older versions kept the list only in the nginx site: the first run copies it from there.
PAGE_NETWORK=/etc/intrusion-sentinel/page-network.env
# The list of a first install: the machine itself, then the private ranges.
DASHBOARD_FIRST_ALLOW="127.0.0.1 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7"

# One run at a time changes the list, the installer's or xrc-page allow's: they share the names of the files of before.
# page_network_lock <seconds to wait>: held on descriptor 9 until it is closed or the run ends. The file is root's only:
# who could open it could hold the lock. 1: another run holds it. 2: the file cannot be opened.
page_network_lock() {
  local mask
  mask="$(umask)"; umask 077
  { exec 9>/etc/intrusion-sentinel/page-network.lock; } 2>/dev/null || { umask "$mask"; return 2; }
  umask "$mask"
  flock -w "$1" 9 || return 1
}

valid_ipv4() {
  local o='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
  [[ "$1" =~ ^$o\.$o\.$o\.$o$ ]]
}
# Eight groups of 1-4 hex digits, or fewer around a single "::"; the last two may be an IPv4 address (::ffff:1.2.3.4).
valid_ipv6() {
  local a="$1" groups=() n=8 g i
  [[ "$a" == *:* && "$a" != *:::* ]] || return 1
  # A colon alone at either end is not an address (2001:db8::1: or :1::2): nginx would refuse it later.
  [[ "$a" != *[!:]: && "$a" != :[!:]* ]] || return 1
  [[ "${a//::/}" == "${a/::/}" ]] || return 1
  if [[ "$a" == *.* ]]; then valid_ipv4 "${a##*:}" || return 1; a="${a%:*}:0:0"; fi
  [[ "$a" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
  if [[ "$a" == *::* ]]; then
    [[ "$a" == ::* ]] && a="0$a"
    [[ "$a" == *:: ]] && a="${a}0"
    IFS=: read -ra groups <<< "${a/::/:}"
    (( ${#groups[@]} <= 7 )) || return 1
  else
    IFS=: read -ra groups <<< "$a"
    (( ${#groups[@]} == n )) || return 1
  fi
  for i in "${!groups[@]}"; do g="${groups[$i]}"; [[ "$g" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1; done
}

dashboard_network_read() { sed -nE "s/^[[:space:]]*(export[[:space:]]+)?$1=[\"']?([^\"'#]*)[\"']?[[:space:]]*(#.*)?\$/\\2/p" "$PAGE_NETWORK" 2>/dev/null | tail -n 1 | tr -d '\r' | sed 's/[[:space:]]*$//' || true; }
# One list, one space between its words: commas, tabs and new lines are separators too.
dashboard_words() { printf '%s' "$1" | tr ',\n\t\r' '    ' | tr -s ' ' | sed 's/^ //; s/ $//'; }

# The number of the first line of the file that is not a comment nor one of its two settings, whole on one line. It
# takes only what dashboard_network_read reads: no quote and no # inside the value, and each setting once (of two lines
# one would be ignored, and it may be the one a person just wrote).
dashboard_network_bad_line() {
  local line n=0 re seen=""
  re='^[[:space:]]*(export[[:space:]]+)?DASHBOARD_(ALLOW|PORT)=("[^"'"'"'#]*"|'"'[^\"'#]*'"'|[^"'"'"'#]*)[[:space:]]*(#.*)?$'
  [[ -f "$PAGE_NETWORK" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1)); line="${line%$'\r'}"
    if [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]]; then continue; fi
    [[ "$line" =~ $re ]] || { echo "$n"; return 0; }
    [[ "$seen" != *"${BASH_REMATCH[2]}"* ]] || { echo "$n"; return 0; }
    seen="$seen ${BASH_REMATCH[2]}"
  done < "$PAGE_NETWORK"
}

# dashboard_network_save <addresses> <port>: written whole or not at all, so a full disk never leaves half a list.
dashboard_network_save() {
  local new
  new="$(mktemp "$PAGE_NETWORK.XXXXXX")" || return 1
  if printf '%s\n' "# Who may open the monitoring page, and its port. To change who may: sudo xrc-page allow (add, remove, list)." \
      "# Kept by every update. By hand: edit this file, then run sudo ./install.sh from the package's folder." \
      "DASHBOARD_ALLOW=\"$1\"" "DASHBOARD_PORT=$2" > "$new" && chmod 0640 "$new" && mv -f "$new" "$PAGE_NETWORK"; then return 0; fi
  rm -f "$new"; return 1
}

# An address or a network that nginx takes, or the word all.
dashboard_network_valid() {
  local addr="${1%%/*}" max
  [[ "$1" != all ]] || return 0
  if valid_ipv4 "$addr"; then max=32; elif valid_ipv6 "$addr"; then max=128; else return 1; fi
  [[ "$1" != */* ]] || { [[ "${1#*/}" =~ ^(0|[1-9][0-9]{0,2})$ ]] && (( ${1#*/} <= max )); }
}

# What is newly given, to xrc-page allow or as DASHBOARD_ALLOW: 0 it may be; 1 not an address or a network; 2 it lets
# everyone in (the word all, an IPv4 prefix shorter than 8, an IPv6 prefix shorter than 16). The entries of the first
# list are accepted as they are (fc00::/7). What is already kept is not checked here.
page_network_entry() {
  local least=8
  [[ "$1" != all ]] || return 2
  dashboard_network_valid "$1" || return 1
  [[ " $DASHBOARD_FIRST_ALLOW " != *" $1 "* ]] || return 0
  [[ "${1%%/*}" != *:* ]] || least=16
  [[ "$1" != */* ]] || (( ${1#*/} >= least )) || return 2
}

# The two files nginx reads beside the page's site, written from the list that is about to be in force:
#   allow.conf   who is let in: the machine itself, first and once, whatever the list holds, then each other entry
#   listed.conf  the same entries for the table that tells the list's refusal from another one: without the machine
#                itself (the table has it) and without the word all (with it the list refuses nobody)
# The list is an argument, not read from the kept file: the kept file is written only after nginx accepted the list, and
# the caller runs nginx -t. The files of before are kept aside, beside them, until the caller says how it went:
# page_network_restore puts them back, page_network_commit forgets them.

# page_network_render <entries>: nothing is written unless every entry is an address, a network or the word all. Each
# file is written whole, under another name, then moved into place. 2: a file was moved and the ones of before could not
# be put back; 1: any other failure.
page_network_render() {
  local dir=/etc/nginx/sentinel-dashboard a f list=() words allow="" listed="" allow_text listed_text
  # A list that cannot be read is not an empty one.
  words="$(dashboard_words "$1")" || return 1
  read -ra list <<< "$words" || return 1
  for a in ${list[@]+"${list[@]}"}; do
    dashboard_network_valid "$a" || { echo "page-network: '${a//[^[:print:]]/?}' is not an address or a network: nothing written" >&2; return 1; }
  done
  # Each text is whole before it is written, with one command: its failure is the failure of the write.
  allow_text="# Written from $PAGE_NETWORK, where the list is kept: a change made here is lost. To change who may open the page: sudo xrc-page allow
# The machine itself is let in always.
allow 127.0.0.1;
allow ::1;"
  listed_text="# Written with allow.conf, from the same list ($PAGE_NETWORK): a change made here is lost."
  for a in ${list[@]+"${list[@]}"}; do
    [[ "$a" != 127.0.0.1 && "$a" != ::1 ]] || continue
    allow_text+=$'\n'"allow $a;"
    [[ "$a" == all ]] || listed_text+=$'\n'"$a 1;"
  done
  allow="$(mktemp "$dir/allow.conf.XXXXXX")" || return 1
  listed="$(mktemp "$dir/listed.conf.XXXXXX")" || { rm -f "$allow"; return 1; }
  if ! { printf '%s\n' "$allow_text" > "$allow" && printf '%s\n' "$listed_text" > "$listed" && chmod 0640 "$allow" "$listed"; }; then
    rm -f "$allow" "$listed"; return 1
  fi
  # The files of before are set aside once: a second render before the caller decided keeps the first ones.
  if [[ -z "${PAGE_NETWORK_PENDING:-}" ]]; then
    for f in allow.conf listed.conf; do
      if [[ -f "$dir/$f" ]]; then
        cp -p "$dir/$f" "$dir/$f.before" || { rm -f "$allow" "$listed" "$dir/allow.conf.before" "$dir/listed.conf.before"; return 1; }
      else
        rm -f "$dir/$f.before" || { rm -f "$allow" "$listed" "$dir/allow.conf.before"; return 1; }
      fi
    done
    PAGE_NETWORK_PENDING=1
  fi
  if mv -f "$allow" "$dir/allow.conf" && mv -f "$listed" "$dir/listed.conf"; then return 0; fi
  rm -f "$allow" "$listed"
  page_network_restore || return 2
  return 1
}

# Back to the two files of before the render, byte for byte. A file that was not there is not there afterwards.
page_network_restore() {
  local dir=/etc/nginx/sentinel-dashboard f failed=0
  [[ -n "${PAGE_NETWORK_PENDING:-}" ]] || return 0
  for f in allow.conf listed.conf; do
    if [[ -f "$dir/$f.before" ]]; then mv -f "$dir/$f.before" "$dir/$f" || failed=1
    else rm -f "$dir/$f" || failed=1
    fi
  done
  PAGE_NETWORK_PENDING=""
  return "$failed"
}

# The new files stay: the ones of before are forgotten, and nothing is left beside the two.
page_network_commit() {
  local dir=/etc/nginx/sentinel-dashboard
  [[ -n "${PAGE_NETWORK_PENDING:-}" ]] || return 0
  PAGE_NETWORK_PENDING=""
  rm -f "$dir/allow.conf.before" "$dir/listed.conf.before"
}
