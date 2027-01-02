# The monitoring page, published by nginx on its own port (8471), over HTTPS, to the internal network only. Nobody sees
# anything of it before signing in: who signs in sees the map, an administrator also the other tabs (the SOC advice, the
# host status). The server decides who reads what; this site only carries the requests to it.
# Sourced by install.sh, as root, after page-network.sh (the list's functions, PAGE_NETWORK, DASHBOARD_FIRST_ALLOW).
# Idempotent: the certificate and the page's key are made once and kept; the nginx site is rewritten on every run, with
# the port in PAGE_NETWORK, and the list in PAGE_NETWORK is written beside it (allow.conf, listed.conf). A run keeps both.
#   DASHBOARD_PORT      the port (default 8471): not 80 or 443, so the customer's sites are not touched
#   DASHBOARD_ALLOW     who may open it (default: loopback and the private ranges); space-separated addresses or networks.
#                       Given, it replaces the whole list; not given, the list in PAGE_NETWORK is kept; default: the
#                       first list again
#   DASHBOARD_USER      the first administrator of the page (default admin)
#   DASHBOARD_PASSWORD  its password, at least 10 characters. Given (the environment, or the container's .env): it is the
#                       one in use, set again on every run, so changing it there changes it. Not given: generated on the
#                       first install and printed once.
# More accounts, viewers, and the sign-in with Microsoft Entra ID: sudo xrc-page.
# The page reads the package's API through this site, which adds a key of its own (Id "dashboard"): the browser never
# sees a key, and the key the AI agent uses is not shared with the page. For the server that key means "a person at a
# browser": a request with it is answered only to who signed in.

DASHBOARD_SITE=sentinel-dashboard

dashboard_site_file() {
  if [[ -d /etc/nginx/sites-available ]]; then echo "/etc/nginx/sites-available/$DASHBOARD_SITE"; else echo "/etc/nginx/conf.d/$DASHBOARD_SITE.conf"; fi
}
# The site nginx has now: a file of its own in sites-enabled, where an editor replaced the link, is the one in use.
dashboard_site_now() {
  local on=/etc/nginx/sites-enabled/$DASHBOARD_SITE
  if [[ -f "$on" && ! -L "$on" ]]; then echo "$on"; else dashboard_site_file; fi
}
# What holds for the whole page: the lines before the first location, up to "deny all": what follows it lets nobody in.
# An address let in to one path only stays out. A site of this version has no "allow" line of its own (the list is in
# allow.conf): only a site of before it gives addresses here. With a file as argument, the same lines of that file.
dashboard_site_head() { sed -e '/^[[:space:]]*location[[:space:]]/,$d' -e '/^[[:space:]]*deny[[:space:]][[:space:]]*all[[:space:]]*;/q' "${1:-$(dashboard_site_now)}" 2>/dev/null || true; }
# The addresses of the site, also of one changed by hand (other spaces, a comment after the address).
dashboard_site_allow() {
  dashboard_site_head "${1:-}" | sed -nE 's/^[[:space:]]*allow[[:space:]]+(all|[0-9A-Fa-f.:]+(\/[0-9]{1,3})?)[[:space:]]*;[[:space:]]*(#.*)?$/\1/p' | tr '\n' ' ' | sed 's/ $//' || true
}
# How many "allow" lines there are, and how many "deny" lines other than "deny all".
dashboard_site_lines() { dashboard_site_head "${1:-}" | grep -cE '^[[:space:]]*allow[[:space:]]' || true; }
dashboard_site_deny() { dashboard_site_head "${1:-}" | grep -E '^[[:space:]]*deny[[:space:]]' | grep -cvE '^[[:space:]]*deny[[:space:]]+all[[:space:]]*;' || true; }
dashboard_site_port() { dashboard_site_head | sed -nE 's/^[[:space:]]*listen[[:space:]]+([0-9]{1,5})[[:space:]]+ssl.*;.*$/\1/p' | head -n 1 || true; }

# From here: what was given, or the file, or the site of an older version, or the default. The file is read and checked
# by the functions of page-network.sh, and the default is its DASHBOARD_FIRST_ALLOW.
DASHBOARD_OLD_ALLOW="$(dashboard_site_allow)"
DASHBOARD_OLD_PORT="$(dashboard_site_port)"
DASHBOARD_SAVED_ALLOW="$(dashboard_words "$(dashboard_network_read DASHBOARD_ALLOW)")"
DASHBOARD_ALLOW="$(dashboard_words "${DASHBOARD_ALLOW:-}")"
DASHBOARD_FROM=given
if [[ "$DASHBOARD_ALLOW" == default ]]; then
  DASHBOARD_ALLOW=""
elif [[ -z "$DASHBOARD_ALLOW" ]]; then
  if [[ -n "$DASHBOARD_SAVED_ALLOW" ]]; then DASHBOARD_ALLOW="$DASHBOARD_SAVED_ALLOW"; DASHBOARD_FROM=file
  else DASHBOARD_ALLOW="$DASHBOARD_OLD_ALLOW"; DASHBOARD_FROM=site; fi
fi
DASHBOARD_SAVED_PORT="$(dashboard_network_read DASHBOARD_PORT)"
DASHBOARD_PORT="${DASHBOARD_PORT:-$DASHBOARD_SAVED_PORT}"
DASHBOARD_PORT="${DASHBOARD_PORT:-$DASHBOARD_OLD_PORT}"
DASHBOARD_PORT="${DASHBOARD_PORT:-8471}"
DASHBOARD_ALLOW="${DASHBOARD_ALLOW:-$DASHBOARD_FIRST_ALLOW}"
DASHBOARD_USER="${DASHBOARD_USER:-admin}"
DASHBOARD_DIR=/etc/nginx/sentinel-dashboard
DASHBOARD_ENV=/etc/intrusion-sentinel/dashboard.env
DASHBOARD_LOG=/var/log/nginx/sentinel-dashboard.log
DASHBOARD_OLD_LINES="$(dashboard_site_lines)"
DASHBOARD_OLD_DENY="$(dashboard_site_deny)"
# The list nginx has now, beside the site (allow.conf), read before this run replaces it. Only to say what is taken out
# of it: never a source of the list.
DASHBOARD_LISTED_ALLOW="$(dashboard_site_allow "$DASHBOARD_DIR/allow.conf")"
DASHBOARD_LISTED_LINES="$(dashboard_site_lines "$DASHBOARD_DIR/allow.conf")"
DASHBOARD_LISTED_DENY="$(dashboard_site_deny "$DASHBOARD_DIR/allow.conf")"
PAGE_USERS=/etc/intrusion-sentinel/page-users
NGINX_MARKER=/etc/nginx/.sentinel-installed

# Before anything changes: a word that is not an address would make nginx refuse the whole site, and a line of the file
# that cannot be read would bring back who was taken out of it.
dashboard_network_check() {
  local a where="DASHBOARD_ALLOW" list bad status docker="In a container: give DASHBOARD_ALLOW in server.env, which writes the file again, and start it."
  bad="$(dashboard_network_bad_line)"
  if [[ -n "$bad" && "$DASHBOARD_FROM" != given ]]; then
    echo "$PAGE_NETWORK: line $bad cannot be read. Write each setting once, on one line, with no spaces around the = and no quotes or # inside the list: DASHBOARD_ALLOW=\"address address\". $docker" >&2; return 1
  elif [[ -n "$bad" ]]; then
    echo "WARNING: $PAGE_NETWORK: line $bad cannot be read; the file is written again with the DASHBOARD_ALLOW given and the port $DASHBOARD_PORT" >&2
  fi
  case "$DASHBOARD_FROM" in file) where="$PAGE_NETWORK" ;; site) where="$(dashboard_site_now) (the page's nginx site)" ;; esac
  read -ra list <<< "$DASHBOARD_ALLOW"
  for a in "${list[@]}"; do
    # "Everyone" is refused only when newly given: what is kept stays in force, and is said.
    status=0
    if [[ "$DASHBOARD_FROM" == given ]]; then page_network_entry "$a" || status=$?
    else dashboard_network_valid "$a" || status=1
    fi
    [[ $status -ne 2 ]] || { echo "DASHBOARD_ALLOW: '$a' would let the whole internet in: it is no longer accepted. Give the addresses that may open the page. On a machine of Azure the guided setup makes the network security group the one place." >&2; return 1; }
    [[ $status -eq 0 ]] || { echo "$where: '${a//[^[:print:]]/?}' is not an address or a network" >&2; [[ "$DASHBOARD_FROM" != file ]] || echo "$docker" >&2; return 1; }
  done
  if [[ ! "$DASHBOARD_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( DASHBOARD_PORT > 65535 )); then
    echo "DASHBOARD_PORT (given, or in $PAGE_NETWORK): '${DASHBOARD_PORT//[^[:print:]]/?}' is not a number from 1 to 65535. In a container: give DASHBOARD_PORT in server.env, and start it" >&2; return 1
  fi
}

# Under the lock: with no list given, the kept file as it is now. sudo xrc-page allow may have written it since the
# start of this run, and this run must not write the list of before over it.
dashboard_network_reread() {
  local kept
  [[ "$DASHBOARD_FROM" != given ]] || return 0
  # allow.conf too: what xrc-page allow took out while this run waited is not taken out by this run.
  DASHBOARD_LISTED_ALLOW="$(dashboard_site_allow "$DASHBOARD_DIR/allow.conf")"
  DASHBOARD_LISTED_LINES="$(dashboard_site_lines "$DASHBOARD_DIR/allow.conf")"
  DASHBOARD_LISTED_DENY="$(dashboard_site_deny "$DASHBOARD_DIR/allow.conf")"
  kept="$(dashboard_words "$(dashboard_network_read DASHBOARD_ALLOW)")"
  [[ "$kept" != "$DASHBOARD_SAVED_ALLOW" ]] || return 0
  DASHBOARD_SAVED_ALLOW="$kept"
  [[ -z "$kept" ]] || { DASHBOARD_ALLOW="$kept"; DASHBOARD_FROM=file; }
  dashboard_network_check
}

# What a person should know of the list this run used.
dashboard_network_say() {
  local a list old from lost=0 left="" least
  read -ra list <<< "$DASHBOARD_ALLOW"
  if [[ "$(dashboard_words "$(dashboard_network_read DASHBOARD_ALLOW)")" == "$DASHBOARD_ALLOW" ]]; then
    if [[ "$DASHBOARD_FROM" == given ]]; then
      echo "dashboard: who may open it: ${list[*]} (replaced: the list given takes the place of the kept one, in $PAGE_NETWORK)"
    else
      echo "dashboard: who may open it: ${list[*]} (kept in $PAGE_NETWORK)"
    fi
  else
    echo "dashboard: who may open it: ${list[*]} (only until the next update)"
  fi
  for a in "${list[@]}"; do
    least=8; if [[ "$a" == *:* ]]; then least=7; fi
    if [[ "$a" == all ]] || { [[ "$a" == */* ]] && (( ${a#*/} < least )); }; then
      echo "WARNING: the monitoring page answers every address, or nearly ($a): strangers can reach its sign-in" >&2; break
    fi
  done
  [[ "$DASHBOARD_FROM" != given ]] || return 0
  # A list given cannot hold "all": here it is one that was kept.
  [[ " ${list[*]} " != *" all "* ]] || echo "dashboard: the kept list lets everyone in (\"all\"). It is kept as it was; sudo xrc-check says it first."
  # An address nginx had, from its site or from allow.conf, and not in the list of this run, is taken out by it: said,
  # never silent. The first list, as the container's image has it, was nobody's choice, and the machine itself is let in
  # always: nothing to say of them.
  for from in "$DASHBOARD_OLD_ALLOW" "$DASHBOARD_LISTED_ALLOW"; do
    [[ "$from" != "$DASHBOARD_FIRST_ALLOW" ]] || continue
    read -ra old <<< "$from"
    for a in ${old[@]+"${old[@]}"}; do
      [[ "$a" == 127.0.0.1 || "$a" == ::1 || " ${list[*]} $left " == *" $a "* ]] || left="$left $a"
    done
  done
  if [[ -n "$left" ]]; then echo "WARNING: taken out of what nginx had for the page (its site, or allow.conf), because $PAGE_NETWORK does not have them:$left" >&2; fi
  read -ra old <<< "$DASHBOARD_OLD_ALLOW"
  lost=$((DASHBOARD_OLD_LINES - ${#old[@]}))
  if [[ $lost -gt 0 ]]; then echo "WARNING: $lost 'allow' line(s) of the page's old nginx site could not be read and are not kept: check $PAGE_NETWORK" >&2; fi
  if [[ "$DASHBOARD_OLD_DENY" -gt 0 ]]; then echo "WARNING: $DASHBOARD_OLD_DENY 'deny' line(s) written by hand in the page's nginx site are not kept: only the addresses let in are" >&2; fi
  read -ra old <<< "$DASHBOARD_LISTED_ALLOW"
  lost=$((DASHBOARD_LISTED_LINES - ${#old[@]}))
  if [[ $lost -gt 0 ]]; then echo "WARNING: $lost 'allow' line(s) of $DASHBOARD_DIR/allow.conf could not be read and are not kept: check $PAGE_NETWORK" >&2; fi
  if [[ "$DASHBOARD_LISTED_DENY" -gt 0 ]]; then echo "WARNING: $DASHBOARD_LISTED_DENY 'deny' line(s) written by hand in $DASHBOARD_DIR/allow.conf are not kept: only the addresses let in are" >&2; fi
}

# The list could not be saved: what the next update will do with the file as it stays.
dashboard_network_unsaved() {
  local bad next="" word words=() kept port what="list" give="DASHBOARD_ALLOW"
  bad="$(dashboard_network_bad_line)"
  kept="$(dashboard_words "$(dashboard_network_read DASHBOARD_ALLOW)")"
  port="$(dashboard_network_read DASHBOARD_PORT)"
  # The next update takes the port of the file: another one than this run's must be given again too.
  if [[ -n "$port" && "$port" != "$DASHBOARD_PORT" ]]; then what="list and the port"; give="DASHBOARD_ALLOW and DASHBOARD_PORT"; fi
  if [[ -n "$bad" ]]; then next="stops on line $bad of the file, which cannot be read"
  else
    # As dashboard_network_check will read them: the words of the list, then the port.
    read -ra words <<< "$kept"
    for word in ${words[@]+"${words[@]}"}; do
      dashboard_network_valid "$word" || { next="stops on '${word//[^[:print:]]/?}' in the file, which is not an address or a network"; break; }
    done
    if [[ -z "$next" && -n "$port" ]] && { [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); }; then
      next="stops on the port '${port//[^[:print:]]/?}' of the file, which is not a number from 1 to 65535"
    fi
    if [[ -z "$next" ]]; then
      if [[ -n "$kept" ]]; then next="has the list kept in the file"; else next="has the initial list (the machine itself and the private ranges)"; fi
      [[ "$what" == list ]] || next="$next, on port $port"
    fi
  fi
  echo "WARNING: $PAGE_NETWORK could not be written: the next update $next. If that is not the $what of this run, give $give again once the file can be written" >&2
}

dashboard_nginx() {
  if command -v nginx >/dev/null; then return 0; fi
  echo "installing nginx (it serves only the toolkit's own sites)"
  # Not started by the package: its default site takes port 80, which may belong to another web server.
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
  apt_install nginx || { rm -f /usr/sbin/policy-rc.d; return 1; }
  rm -f /usr/sbin/policy-rc.d /etc/nginx/sites-enabled/default
  touch "$NGINX_MARKER"
}

# Whether this nginx has the ModSecurity module: loaded from modules-enabled (the Debian and Ubuntu package) or built in.
nginx_has_modsecurity() {
  compgen -G '/etc/nginx/modules-enabled/*modsecurity*' >/dev/null && return 0
  nginx -V 2>&1 | grep -qi 'modsecurity'
}

# The program just installed keeps the accounts (… page …): it hashes the passwords and writes the file whole.
page_accounts() { "${APP_DIR:-/opt/intrusion-sentinel}/IntrusionSentinel.Server" page "$@" --file "$PAGE_USERS"; }

# The page's accounts. A password given in the environment is the first administrator's, set again on every run. With
# no account yet: the one an older version kept for nginx becomes an administrator with the same password (the upgrade);
# on a new install one is made, with a password printed once.
dashboard_accounts() {
  if [[ ! "$DASHBOARD_USER" =~ ^[A-Za-z0-9._@-]+$ ]]; then
    echo "dashboard: DASHBOARD_USER may hold only letters, digits and . _ @ -" >&2; return 1
  fi
  local names; names="$(page_accounts list 2>/dev/null | awk -F'\t' 'NF > 1 { print $1 }')"
  if [[ -n "${DASHBOARD_PASSWORD:-}" ]]; then
    local how=(add "$DASHBOARD_USER" --admin)
    if grep -qixF -- "$DASHBOARD_USER" <<< "$names"; then how=(password "$DASHBOARD_USER"); fi
    if printf '%s\n' "$DASHBOARD_PASSWORD" | page_accounts "${how[@]}" >/dev/null 2>&1; then
      names="$DASHBOARD_USER"
    else
      echo "dashboard: DASHBOARD_PASSWORD was not accepted (at least 10 characters, on one line): the accounts are left as they were" >&2
    fi
  fi
  if [[ -z "$names" ]]; then
    if [[ -f "$DASHBOARD_DIR/htpasswd" ]] && page_accounts adopt --htpasswd "$DASHBOARD_DIR/htpasswd" >/dev/null 2>&1; then
      DASHBOARD_ADOPTED="$(page_accounts list | awk -F'\t' 'NR == 1 { print $1 }')"
    else
      local made
      made="$(page_accounts add "$DASHBOARD_USER" --admin --generate)" || { echo "dashboard: the page's first account could not be made" >&2; return 1; }
      DASHBOARD_NEW_PASSWORD="$(sed -n 's/^password: //p' <<< "$made")"
    fi
  fi
  # nginx no longer asks for a password: the file it read is not kept.
  rm -f "$DASHBOARD_DIR/htpasswd"
  [[ -f "$PAGE_USERS" ]] && chgrp "$USER_NAME" "$PAGE_USERS" && chmod 0640 "$PAGE_USERS"
}

# Wrong passwords at the page's sign-in, in fail2ban: the server slows them down by itself, and here the address that
# goes on is banned, in the log the toolkit already reads. Only where fail2ban is installed. Its configuration is tested
# before the reload: a jail that fail2ban refuses is removed, and fail2ban is left as it was.
dashboard_jail() {
  command -v fail2ban-client >/dev/null && [[ -d /etc/fail2ban/jail.d ]] || return 0
  # fail2ban does not start a jail whose log is missing.
  [[ -f "$DASHBOARD_LOG" ]] || { install -d /var/log/nginx; install -m 0640 -o www-data -g adm /dev/null "$DASHBOARD_LOG" 2>/dev/null || : > "$DASHBOARD_LOG"; }
  cat > /etc/fail2ban/filter.d/sentinel-page.conf <<'FILTER'
# Written by intrusion-sentinel: a sign-in to the monitoring page that was refused (wrong name or password, or too many).
# On this site only the sign-in takes a POST, so any refused POST is one, however its address is spelled. The address at
# the start of the line is the one nginx saw: nothing a client writes later in the line can put another one there.
[Definition]
failregex = ^<HOST> \S+ .* \[[^\]]+\] "POST \S+ HTTP/[0-9.]+" (?:401|429)\s
ignoreregex =
FILTER
  cat > /etc/fail2ban/jail.d/sentinel-page.conf <<JAIL
# Written by intrusion-sentinel: bans an address that keeps trying passwords at the monitoring page.
[sentinel-page]
enabled = true
filter = sentinel-page
port = $DASHBOARD_PORT
logpath = $DASHBOARD_LOG
backend = auto
maxretry = 10
findtime = 600
bantime = 3600
JAIL
  if ! fail2ban-client -t >/dev/null 2>&1; then
    rm -f /etc/fail2ban/filter.d/sentinel-page.conf /etc/fail2ban/jail.d/sentinel-page.conf
    echo "dashboard: fail2ban refuses the page's jail: removed it, fail2ban unchanged. The server still slows wrong passwords down." >&2
    return 0
  fi
  if systemctl is-active --quiet fail2ban; then fail2ban-client reload >/dev/null 2>&1 || true; fi
}

dashboard_setup() {
  dashboard_nginx || return 1
  install -d -m 0750 "$DASHBOARD_DIR"

  # A self-signed certificate for the host's names and addresses: the browser warns once, the password travels encrypted.
  if [[ ! -f "$DASHBOARD_DIR/tls.crt" ]]; then
    local san="DNS:$(hostname),DNS:localhost" ip
    for ip in $(hostname -I 2>/dev/null) 127.0.0.1; do san="$san,IP:$ip"; done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 -subj "/CN=$(hostname)" \
      -addext "subjectAltName=$san" -keyout "$DASHBOARD_DIR/tls.key" -out "$DASHBOARD_DIR/tls.crt" >/dev/null 2>&1
    chmod 0600 "$DASHBOARD_DIR/tls.key"
  fi

  dashboard_accounts || return 1
  chgrp www-data "$DASHBOARD_DIR" 2>/dev/null
  chmod 0750 "$DASHBOARD_DIR"

  # The page's key: in clear for nginx only (root), its hash for the service.
  if [[ ! -f "$DASHBOARD_DIR/key.conf" || ! -f "$DASHBOARD_ENV" ]]; then
    local key; key="$(openssl rand -hex 24)"
    ( umask 077 && printf 'proxy_set_header X-API-Key "%s";\n' "$key" > "$DASHBOARD_DIR/key.conf" )
    ( umask 027 && printf 'ApiKeys__Keys__0__Id=dashboard\nApiKeys__Keys__0__Hash=%s\n' "$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)" > "$DASHBOARD_ENV" )
    chgrp "$USER_NAME" "$DASHBOARD_ENV"
  fi

  # From here to the kept file, one run at a time: xrc-page allow takes the same lock. A failure ends the install, and
  # the lock with it.
  local locked=0
  page_network_lock 600 || locked=$?
  [[ $locked -ne 2 ]] || { echo "dashboard: the lock file /etc/intrusion-sentinel/page-network.lock cannot be opened: the page is left as it was" >&2; return 1; }
  [[ $locked -eq 0 ]] || { echo "dashboard: another run is changing the page's list: the page is left as it was" >&2; return 1; }
  dashboard_network_reread || return 1
  # The list an older version kept only in the site goes to the file before the site is touched.
  # Not over a file with a line that cannot be read: if nginx then refuses, the next run must stop on that line.
  if [[ -z "$DASHBOARD_SAVED_ALLOW" && -n "$DASHBOARD_OLD_ALLOW" && -z "$(dashboard_network_bad_line)" ]]; then
    dashboard_network_save "$DASHBOARD_OLD_ALLOW" "${DASHBOARD_SAVED_PORT:-${DASHBOARD_OLD_PORT:-8471}}" || { echo "dashboard: $PAGE_NETWORK could not be written: the page is left as it was" >&2; return 1; }
  fi
  # The list this run puts in force, in the two files the site includes. The ones of before are kept aside until nginx
  # has said what it thinks of the whole.
  local rendered=0
  page_network_render "$DASHBOARD_ALLOW" || rendered=$?
  [[ $rendered -ne 2 ]] || { echo "dashboard: the page's list could not be written, and the files of before could not be put back in $DASHBOARD_DIR: allow.conf may hold the new list, which a reload of nginx would apply. Run install.sh again" >&2; return 1; }
  [[ $rendered -eq 0 ]] || { echo "dashboard: the page's list could not be written in $DASHBOARD_DIR: the page is left as it was" >&2; return 1; }
  # "modsecurity off" is a directive of the ModSecurity module: without the module nginx does not know it and refuses the
  # whole configuration. Written only when the module is there (installed by --with modsecurity, before this runs).
  local waf=""
  if nginx_has_modsecurity; then waf="    modsecurity off;"; fi
  local site
  site="$(dashboard_site_file)"
  # An older version's site left the map open to anyone: said once, at the upgrade that closes it.
  if [[ -f "$site" ]] && grep -q 'auth_basic' "$site"; then DASHBOARD_CLOSED=1; fi
  cat > "$site" <<SITE
# Written by intrusion-sentinel (install.sh): the monitoring page, read-only, internal network only. Nothing of it is
# seen before signing in: the server answers each request by who the person is (nobody, a viewer, an administrator).
# The addresses of the list, for the refusal below: a 403 to one of them is not the list's.
geo \$sentinel_page_listed {
    default 0;
    127.0.0.1 1;
    ::1 1;
    include $DASHBOARD_DIR/listed.conf;
}
server {
    listen $DASHBOARD_PORT ssl;
    listen [::]:$DASHBOARD_PORT ssl;
    server_name _;
    ssl_certificate     $DASHBOARD_DIR/tls.crt;
    ssl_certificate_key $DASHBOARD_DIR/tls.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    # The page's own log: its requests every few seconds are not the sites' traffic the package reads. fail2ban reads
    # in it the sign-ins that were refused (the jail sentinel-page).
    access_log $DASHBOARD_LOG;

    # Who may open the page. Where the cloud firewall decides, a file in /run says so: no file, no line, and a boot
    # takes it away. Then the list: the machine itself and who is in $PAGE_NETWORK.
    set \$sentinel_page_open 0;
    include /run/sentinel-page/cloud*.conf;
    include $DASHBOARD_DIR/allow.conf;
    deny all;

    # An address the list refuses is told which lock is closed, in a fixed text: nothing of the request is repeated but
    # the address of the connection. Any other 403 of nginx stays plain.
    error_page 403 /_sentinel_refused;
    location = /_sentinel_refused {
        internal;
        default_type text/plain;
        charset utf-8;
        if (\$sentinel_page_open) { return 403 "Forbidden\n"; }
        if (\$sentinel_page_listed) { return 403 "Forbidden\n"; }
        return 403 "A monitoring page is on this port. This address is not let in.
The lock that is closed: the list kept on the machine itself.
The address the machine saw: \$remote_addr
An administrator of the machine lets it in with: sudo xrc-page allow add \$remote_addr

Su questa porta c'è una pagina di monitoraggio. Questo indirizzo non può entrare.
La serratura chiusa: l'elenco tenuto sulla macchina stessa.
L'indirizzo visto dalla macchina: \$remote_addr
Un amministratore della macchina lo fa entrare con: sudo xrc-page allow add \$remote_addr
";
    }

    # The WAF watches the customer's sites, not the package's own page and API: otherwise its polling and the AI agent's
    # calls would be inspected by the CRS and fill the audit log the package itself reads. Empty without the WAF.
$waf

    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header Content-Security-Policy "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'" always;

    # The page itself: static files, with no data in them.
    location = / { proxy_pass http://127.0.0.1:8470; }
    location = /index.html { proxy_pass http://127.0.0.1:8470; }
    location = /sentinel-logo.svg { proxy_pass http://127.0.0.1:8470; }
    location /vendor/ { proxy_pass http://127.0.0.1:8470; }
    # The sign-in and the sign-out. With the page's key: the server lets a person sign in only through this site.
    location /auth/ {
        limit_except GET POST { deny all; }
        client_max_body_size 64k;
        include $DASHBOARD_DIR/key.conf;
        # The browser's address, for the server's count of wrong passwords and its log. Set here, in each place that
        # passes a request on (nginx does not inherit it where another header is set), so what a browser sends under
        # that name is never believed.
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_pass http://127.0.0.1:8470;
    }
    # What the page reads, and this installation's name and logo. GET only, and never /mcp. With the page's key the
    # server asks for a session: without one it answers 401, to a viewer only the map's routes, in the public view.
    location ~ ^/(api/|brand\$|logo\$) {
        limit_except GET { deny all; }
        include $DASHBOARD_DIR/key.conf;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_pass http://127.0.0.1:8470;
    }
    # Any other path. try_files runs after the list's check, so a refused address reads the refusal here too.
    location / { try_files /_sentinel_none =404; }
}
SITE
  [[ -d /etc/nginx/sites-enabled ]] && ln -sf "$site" /etc/nginx/sites-enabled/$DASHBOARD_SITE
  # The reason is read before the site is removed: after, nginx -t passes and would say that all is well.
  local why
  if ! why="$(nginx -t 2>&1)"; then
    rm -f "$site" /etc/nginx/sites-enabled/$DASHBOARD_SITE
    # The list nginx had before is the one beside the site again.
    page_network_restore || echo "dashboard: the page's list of before could not be put back in $DASHBOARD_DIR" >&2
    echo "dashboard: nginx -t fails with the page's site: removed it, nginx unchanged. nginx said:" >&2
    printf '%s\n' "$why" | tail -3 >&2
    if [[ "$DASHBOARD_FROM" == given ]]; then echo "dashboard: the list just given is NOT kept: give it again once nginx accepts its configuration" >&2; fi
    if [[ -f "$PAGE_NETWORK" ]]; then echo "dashboard: who may open the page is still in $PAGE_NETWORK: if nginx names an address or the port above, correct it where it was given or there, then run install.sh again" >&2; fi
    return 1
  fi
  page_network_commit || echo "WARNING: $DASHBOARD_DIR: the page's list of before this run could not be removed (allow.conf.before, listed.conf.before)" >&2
  # Only now: a list nginx refused is never the one kept. A file that already says the same is left as a person wrote it.
  if [[ -n "$(dashboard_network_bad_line)" || "$(dashboard_words "$(dashboard_network_read DASHBOARD_ALLOW)")" != "$DASHBOARD_ALLOW" || "$(dashboard_network_read DASHBOARD_PORT)" != "$DASHBOARD_PORT" ]]; then
    dashboard_network_save "$DASHBOARD_ALLOW" "$DASHBOARD_PORT" || dashboard_network_unsaved
  fi
  exec 9>&-
  dashboard_jail
  echo "dashboard: https://$(hostname -I 2>/dev/null | awk '{print $1}'):$DASHBOARD_PORT (everyone signs in; accounts: sudo xrc-page list)"
  dashboard_network_say
}

dashboard_start() {
  systemctl enable nginx >/dev/null 2>&1 || true
  if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl start nginx; fi
}
