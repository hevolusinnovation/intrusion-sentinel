# Contract: the answer to an address that the machine's list refuses

Status 403, `Content-Type: text/plain; charset=utf-8`, with the site's headers (`X-Content-Type-Options: nosniff`).
The same for every path and every method, also a path the site does not serve. The one exception is a direct request for
the refusal's own location, `/_sentinel_refused`: it is `internal`, and answers 404. The body, whole, with the address of
the connection in two places:

```text
A monitoring page is on this port. This address is not let in.
The lock that is closed: the list kept on the machine itself.
The address the machine saw: 203.0.113.50
An administrator of the machine lets it in with: sudo xrc-page allow add 203.0.113.50

Su questa porta c'è una pagina di monitoraggio. Questo indirizzo non può entrare.
La serratura chiusa: l'elenco tenuto sulla macchina stessa.
L'indirizzo visto dalla macchina: 203.0.113.50
Un amministratore della macchina lo fa entrare con: sudo xrc-page allow add 203.0.113.50
```

## Rules

- The only variable is nginx's `$remote_addr`: the address of the connection. No `$host`, `$request_uri`, `$uri`,
  `$args`, `$http_…`, and nothing of a forwarded address.
- No title, logo, name of the organisation, version, host name, account, data or link.
- It is given only when the address is not in the list and the cloud firewall does not decide. A refused method, to
  an address that is let in, keeps nginx's plain 403: it is not the list that refuses then.
- Where the cloud firewall decides the list refuses nobody, so this text is never given. An address the firewall of
  Azure refuses gets no answer at all: the browser waits and gives up. The guide says: a timeout is the rule in
  Azure; this text is the machine's list.

## In the site

```nginx
# before "server {", in the same file
geo $sentinel_page_listed {
    default 0;
    127.0.0.1 1;
    ::1 1;
    include /etc/nginx/sentinel-dashboard/listed.conf;
}

# inside "server {"
    set $sentinel_page_open 0;
    include /run/sentinel-page/cloud*.conf;     # when there: allow all; set $sentinel_page_open 1;
    include /etc/nginx/sentinel-dashboard/allow.conf;
    deny all;
    error_page 403 /_sentinel_refused;
    location = /_sentinel_refused {
        internal;
        default_type text/plain;
        charset utf-8;
        if ($sentinel_page_open) { return 403 "Forbidden\n"; }
        if ($sentinel_page_listed) { return 403 "Forbidden\n"; }
        return 403 "<the text above, with $remote_addr>";
    }
    # every other path: not "return", which runs before allow and deny
    location / { try_files /_sentinel_none =404; }
```

`listed.conf` holds the entries of the list without `127.0.0.1`, `::1` and the word `all`, and always exists where
the site exists ([data-model.md](../data-model.md), "The two nginx files"). The `geo` block is inside the text
between `<<SITE` and `SITE` of `dashboard.sh`, which the existing tests of the site read. Not verified here: that
`geo` takes every form the fix accepts in the list, such as `::ffff:192.0.2.9` and a `/128` (task T039).

The 403 of the service itself (a viewer who asks for an administrator's route) is not touched: nginx replaces only
its own.
