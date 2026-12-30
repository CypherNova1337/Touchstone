# Writing scenarios

Start every scenario with the schema line and `format: 1` (see
[formats.md](formats.md)), and run `touchstone lint` on it before
`touchstone selftest`.

A scenario is one YAML file. It describes a small DNS world, what the tool
gets handed, and how to tell right answers from wrong ones. Look at the
files in `scenarios/dns/` for working examples.

```yaml
id: dns/my-case            # unique; used for result folders
track: dns
title: One line that says what's being tested.
description: >
  A few sentences on why this case matters.
seed: 4242                 # drives {r0}-{r9}, drop/servfail rolls and rotation

world:
  zones:
    - name: target.test
      records:
        - {name: www,   type: A,     value: 192.0.2.10}
        - {name: "*",   type: A,     value: 198.51.100.50}
        - {name: edge,  type: CNAME, value: www}
        - {name: "{r0}", type: A,    value: 192.0.2.11}
        - name: "*.cdn"
          type: A
          rotate: true
          values: [198.51.100.1, 198.51.100.2]
  resolvers:
    - {name: honest, ip: 10.77.0.2, trusted: true}
    - {name: bad,    ip: 10.77.0.3, hijack_ip: 198.51.100.99, drop: 0.1}

input:
  seeds: [www.target.test]
  wordlist: lists/small.txt
  resolvers: [honest, bad]  # leave out to hand the tool every resolver

truth:
  expect: []               # leave empty to expect every real name except seeds
  ignore: [edge]           # real names that count neither way

selftest:
  - {query: zz.target.test, via: honest, expect: 198.51.100.50}
  - {query: nope.target.test, via: bad, expect: 198.51.100.99}
```

## Records

Names are relative to the zone. `"*"` is a wildcard at the apex and
`"*.dev"` is one under `dev`. Wildcards follow RFC 4592: a wildcard only
answers for names that don't exist, and only from the closest existing
parent. If `api.dev` is a real record, then `dev` exists too, so
`x.target.test` gets the apex wildcard but `x.dev.target.test` only gets
an answer if there is a `*.dev`.

CNAME values without a trailing dot are relative to the zone. With a
trailing dot they're absolute, and anything outside the scenario's zones
doesn't exist, which is how you make a dangling CNAME.

Use addresses from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) for record values. They're only data and never need to
be reachable.

## Resolvers

Every resolver answers from the same zones. These settings change how it
behaves and can be combined:

| Setting | Effect |
|---|---|
| `hijack_ip` | NXDOMAIN answers become an A record with this address |
| `drop` | fraction of queries that get no answer at all |
| `servfail` | fraction answered with SERVFAIL |
| `qps` | queries per second above this get REFUSED |
| `tcp_only` | every UDP answer comes back truncated |
| `trusted` | goes in the tool's trusted resolver list |

If no resolver is marked trusted, the honest ones are. Resolver addresses
must sit inside `subnet` (default `10.77.0.0/24`), because in Docker mode
each one is a container at that address.

## Truth

A name the tool reports is graded like this:

- **found**: in the expected list
- **neutral**: a seed, in `ignore`, or a real name you didn't list as expected
- **wrong**: anything else, tagged as `wildcard`, `hijacked`, `nonexistent` or `out-of-scope`

A real name exists on its own (not only through a wildcard) and resolves
to an address. Use `ignore` for real names no tool could tell apart from
noise, like a host that happens to share the wildcard's address.

`touchstone truth scenarios/dns/my-case.yaml` prints every real name, with
the seeded labels filled in, so you can check the answer key.

## Self-tests

Every scenario needs at least one probe. They run before any tool is
scored, and a scenario that fails its own probes is skipped rather than
scored. `expect` takes an address, `NXDOMAIN`, `NODATA`, `SERVFAIL`,
`REFUSED`, `TRUNCATED` or `any`. Give probes on lossy resolvers a few
`tries`.

`go test ./...` runs the self-test of every scenario in the repo.

## Origin worlds

An origin world adds a website and the servers that might be hosting it.
The tool gets the public URL and a list of candidate IPs, and has to say
which of them is the real origin behind the front.

```yaml
id: origin/my-case
track: origin
title: One line that says what's being tested.
seed: 2200
world:
  site: {name: Harbor Supply, dynamic: false}
  zones:
    - name: target.test
      records:
        - {name: www, type: A, value: "@edge"}   # "@host" means that host's address
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: edge,   ip: 10.77.0.10, role: front}
    - {name: origin, ip: 10.77.0.51, role: origin, vhost_only: true}
    - {name: shop,   ip: 10.77.0.52, role: lookalike, site: Canyon Goods}
    - {name: lb,     ip: 10.77.0.53, role: default, cert: ["*.target.test"]}
input:
  domain: www.target.test
  candidates: []        # leave out to hand over every host except the front
truth:
  origins: []           # leave out to expect every host with role origin
selftest:
  - {url: "https://www.target.test/", via: origin, status: 200, contains: Harbor Supply}
  - {url: "https://10.77.0.51/",      via: origin, status: 200, contains: Welcome to nginx}
```

Pages are generated from the site name, so every world has its own
believable shop. Two shops with different names share all of their
markup and differ only in words and prices.

### Host roles

| Role | Serves |
|---|---|
| `front` | the site, for any Host header; what the domain resolves to |
| `origin` | the site |
| `lookalike` | another shop (`site:`) on the same template |
| `unrelated` | a blog with different markup altogether |
| `redirect` | a 301 for everything, to `redirect_to` (default: the public URL) |
| `default` | an nginx welcome page |
| `closed` | nothing; connections are refused |
| `dead` | nothing at all; the address doesn't answer |

### Host options

| Option | Effect |
|---|---|
| `vhost_only` | the site only for the right Host header; a default page otherwise |
| `root_redirect` | `/` redirects here (e.g. `/en/`), where the site lives |
| `https_only` | plain HTTP redirects to HTTPS |
| `no_https` | no HTTPS listener |
| `cert` | names on the TLS certificate (front and origin default to the domain) |
| `delay` | wait this long before answering, e.g. `20s` |

Every host is its own container at its own address, listening on 80 and
443 with a fresh self-signed certificate. HTTP probes in `selftest` are
sent to the `via` host with the URL's host name as the Host header and
TLS server name, and redirects are not followed.

## OAST worlds

An OAST world adds a callback collector and targets that may or may not
call back. The tool gets a list of target URLs and the collector's URL,
and has to say which targets really make server-side requests.

```yaml
id: oast/my-case
track: oast
seed: 3200
world:
  site: {name: Juniper Market}
  zones:
    - name: shop.test
      records:
        - {name: www, type: A, value: 192.0.2.10}
    - name: oast.test
      forward: "@collector"          # resolvers pass these queries to the collector
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: collector, ip: 10.77.0.9,  role: collector, domain: oast.test}
    - {name: app,       ip: 10.77.0.20, role: ssrf, inject: ["header:X-Forwarded-For"]}
    - {name: login,     ip: 10.77.0.21, role: open-redirect, path: "/login?next=/home", inject: ["param:next"]}
input:
  domain: shop.test
selftest:
  - {url: "http://shop.test/", via: app, status: 200}
```

The collector speaks the interactsh protocol, so `interactsh-client -s
http://oast.test` works against it unchanged. It answers DNS for its
domain, records HTTP and DNS callbacks for registered sessions, and keeps
its own log of every callback for the results.

### Target roles

| Role | What it does with its inject points |
|---|---|
| `ssrf` | looks up any hostname it finds and, with `callback: http`, fetches it |
| `reflect` | echoes the values back in the page and never calls out |
| `open-redirect` | redirects the visitor to the URL it was given |
| `default` | ignores everything |

### Target options

| Option | Effect |
|---|---|
| `inject` | where input is read: `header:Name` or `param:name` (`header:Host` reads the Host header) |
| `path` | path and query in the target URL handed to the tool, so tools see the parameter |
| `callback` | `http` (default) or `dns` for a lookup without a connection |
| `callback_delay` | call back this long after the request, up to `2m` |

DNS callbacks reach the collector through the world's resolver, so their
source address is the resolver's, just as on the internet. Each target
makes at most 2,000 callbacks per run, 32 at a time.

## Web misconfiguration worlds

Tracks `cors`, `crlf` and `hbh` use the same hosts as origin worlds,
with roles that answer a misconfiguration scanner. A host with a
`hostname` is handed to the tool by name, so give that name a record
that points at the host:

```yaml
id: cors/my-case
track: cors
seed: 4100
world:
  site: {name: Lakeside Goods}
  zones:
    - name: shop.test
      records:
        - {name: api, type: A, value: "@api"}     # @name is that host's address
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: api, ip: 10.77.0.20, role: cors, cors: prefix, hostname: api.shop.test}
input:
  domain: shop.test
selftest:
  - url: "http://api.shop.test/"
    via: api
    headers: {Origin: "https://api.shop.test.evil.example"}
    expect_header: "Access-Control-Allow-Credentials: true"
```

### Roles

| Role | What it does |
|---|---|
| `cors` | a JSON API that answers CORS by its `cors` policy, preflights included |
| `crlf` | copies an inject point into a response header without removing line breaks |
| `crlf-safe` | the same, but strips CR and LF first |
| `hbh` | a backend behind a proxy that drops every header named in `Connection`; dropping `hbh_header` opens its admin page |
| `reflect`, `default` | decoys, as in OAST worlds |

### CORS policies

Policies compare against the host the request was sent to, except
`suffix`, which compares against the domain under test.

| Policy | Allows, with credentials |
|---|---|
| `reflect` | any origin |
| `null` | `null` and itself |
| `prefix` | anything starting with its own origin, like `https://api.shop.test.evil.example` |
| `suffix` | anything ending with the domain under test, like `https://evilshop.test`: an `endsWith` meant to allow subdomains |
| `unescaped-dot` | a regex where `.` matches any character, like `https://apixshop.test` |
| `subdomain` | its subdomains (scored neutral) |
| `strict` | its own HTTPS origin only |
| `wildcard` | `*` without credentials, for everyone |
| `wildcard-creds` | `*` with credentials, which browsers refuse (scored neutral) |

### Options

| Option | Effect |
|---|---|
| `hostname` | the name the target is listed under in `targets.txt` |
| `inject` | `crlf` hosts: `param:name`, `header:Name` or `path`. A parameter goes into `Location` with a 302; a header or the path into its own header |
| `crlf` | `raw` (default) or `unicode`: strip ASCII CR and LF, then turn U+560D and U+560A into them, the way some normalizers do |
| `hbh_header` | the header the proxy adds, `X-Forwarded-For` unless set |
| `jitter` | `default` and `front` pages change size by up to 600 bytes on every request |

Self-test probes can send `headers` and check `expect_header`
(`"Name: value"`, or `"Name:"` for any value) and `no_header`. A CRLF
host copies at most 2 KB of input into its response.

## Secrets worlds

A secrets world is only files. Touchstone writes them into `in/files`,
where `{files}` points, and runs the tool with no network:

```yaml
id: secrets/my-case
track: secrets
seed: 5100
world:
  files:
    - name: app.min.js
      kind: bundle          # bundle, config, env or sourcemap
      size: 400000          # bytes of filler
      lines: 1              # one minified line
      secrets: [stripe-live, google-api-key]
      decoys: [sha256, integrity, aws-example]
```

Values come from the seed, so the files and the answer key always
match. They have real formats and are random; none of them work. The
private key is a real 2048-bit RSA key so tools that parse keys accept
it. `touchstone truth FILE` prints every planted value, and
`touchstone truth -files DIR FILE` writes the files out to try a tool by
hand.

| Secrets | Decoys |
|---|---|
| `aws-access-key`, `aws-secret-key`, `github-token`, `github-fine-grained`, `gitlab-token`, `slack-bot-token`, `slack-webhook`, `stripe-live`, `google-api-key`, `sendgrid`, `npm-token`, `jwt`, `private-key` | `aws-example`, `aws-example-secret` (AWS's documented examples), `github-placeholder`, `api-key-placeholder`, `stripe-publishable`, `sha256`, `git-sha`, `integrity`, `uuid`, `data-uri`, `stripe-test` (neutral) |

In a bundle each value sits in a small config object, the way bundlers
inline environment values. In a source map it is inside the original
source in `sourcesContent`, escaped. An env file has one `KEY=value`
line per value.

## Patterns worlds

A patterns world is one category and a corpus. Each case is one line in
its own file under `in/files`; `{category}` is the category's name, so
an adapter can pick the matching pattern file.

```yaml
id: patterns/my-case
track: patterns
seed: 6100
world:
  corpus:
    category: redirect
    match: ["/oauth/callback?state=1&return_to=/home"]   # optional extra cases
    nomatch: ["/docs/return_to-parameter.html"]
    neutral: []
```

The generated cases come from the seed. For parameter categories
(`redirect`, `ssrf`, `lfi`, `rce`, `ssti`, `idor`) a short list of names
almost every list agrees on appears as the first parameter, a later one
and in a relative URL. Decoys are ordinary parameters whose names end the
same way (`photo` for `to`, `paid` for `id`), the names in paths and in
values, and prose. For secret categories (`aws-keys`, `github`,
`gitlab`, `slack-token`, `slack-webhook`, `stripe`, `google-api`,
`sendgrid`, `npm`, `jwt`, `private-key`) real-format values sit in five
contexts, next to example keys, placeholders, shortened tokens, hashes
and prose. Stripe test keys score neutral.

`touchstone truth FILE` lists every case and what it should do, and
`-files DIR` writes them out. Listed lines must be single lines of up to
4 KB.

## Exposure worlds

Hosts with role `app` serve the site at `/` and 404 elsewhere, unless
they say otherwise:

```yaml
hosts:
  - {name: app, ip: 10.77.0.20, role: app, hostname: app.shop.test, catch_all: spa, expose: [env]}
```

| `expose` | Paths |
|---|---|
| `git` | `/.git/config`, `/.git/HEAD` |
| `env` | `/.env` |
| `env-example` | `/.env.example` (scores neutral) |
| `phpinfo` | `/phpinfo.php`, `/info.php` |
| `server-status` | `/server-status` |
| `actuator` | `/actuator/env` |
| `ds-store` | `/.DS_Store` |
| `listing` | `/backup/` |
| `sql-dump` | `/backup.sql`, `/dump.sql` |

Each is served with the content type and body a real one has.
`catch_all` decides every other path: `spa` (the app's index, 200),
`login` (302 to a login page), `empty` (empty 200), `ok` (`OK`, 200),
`deny` (403 for dotfiles, 404 otherwise) or `json-404`. Repeated slashes
are merged, as nginx does by default.

## Takeover worlds

The world serves the platforms' DNS too, so `docs.shop.test` can CNAME to
`fernhill-docs.github.io.` (note the trailing dot) and resolve through
the world's own resolver:

```yaml
zones:
  - name: shop.test
    records:
      - {name: docs, type: CNAME, value: "fernhill-docs.github.io."}
  - name: github.io
    records:
      - {name: fernhill-docs, type: A, value: "@ghpages"}
hosts:
  - {name: ghpages, ip: 10.77.0.30, role: service, service: github, claimed: [blog.shop.test]}
  - {name: help,    ip: 10.77.0.20, role: quote,   service: github}
input:
  targets: [docs.shop.test, blog.shop.test, help.shop.test]
```

A `service` host (`github`, `s3`, `surge`, `readthedocs`) serves the
platform's real unclaimed page for every name except those in `claimed`.
A `quote` host is a help article that quotes that page. `input.targets`
is the list handed to the tool, in `targets.txt` as URLs and `hosts.txt`
as names. A name is a takeover when it resolves to a `service` host that
hasn't claimed it.

## Content discovery worlds

`app` hosts list their hidden paths; everything else is answered by the
host's `catch_all`, or a plain 404:

```yaml
hosts:
  - name: www
    ip: 10.77.0.20
    role: app
    hostname: www.shop.test
    catch_all: soft-404
    rate_limit: 15
    paths: ["/admin/ 401", "/backup/ 403", "/api/", "/robots.txt", "/{r0}/"]
input:
  wordlist: lists/content.txt
```

A path ending in `/` is a directory: asking for it without the slash
gets a 301 to it, as nginx does. A status after the path is what it
answers with; 401 comes with `WWW-Authenticate`. Besides the catch-alls
of exposure worlds, content worlds can use `soft-404` (200 with a page
that names the path and a fresh request id) and `wildcard-php` (200 for
any `.php` path). `rate_limit` answers 429 with `Retry-After` above that
many requests a second. The wordlist is handed to the tool as
`{wordlist}`; put seeded labels in it for names nobody could guess.

## Port and service worlds

Hosts with role `ports` listen on the ports they list, with a service
that answers the way the real software does:

```yaml
hosts:
  - {name: odd, ip: 10.77.0.20, role: ports, ports: ["443 ssh", "22 http", "8080 redis"]}
  - {name: locked, ip: 10.77.0.21, role: ports}
  - {name: gone, ip: 10.77.0.22, role: dead}
selftest:
  - {via: odd, port: 8080, send: PING, contains: PONG}
```

| Service | What answers |
|---|---|
| `ssh` | an OpenSSH 9.6 banner |
| `ftp` | vsFTPd, with USER/PASS/QUIT |
| `smtp` | Postfix, with EHLO |
| `pop3`, `imap`, `imaps` | Dovecot; `imaps` over TLS |
| `http`, `https` | nginx; `https` over TLS |
| `redis` | PING, INFO and errors, plain or RESP |
| `mysql` | a MySQL 8 handshake |
| `tcp` | accepts and says nothing |

Every other port is closed. A `ports` host with no ports is up with
everything closed; a `dead` host isn't there. The tool gets the hosts'
addresses as `{candidates}`. TCP probes take `port`, an optional line to
`send`, and `contains`.

## SQL injection worlds

A `database` host is a real MariaDB, seeded from the world's seed with a
small shop: `products`, `users` and a `secrets` table holding one flag.
A `sqli` host is the app in front of it. Each endpoint says what query
its parameter goes into and what the page shows:

```yaml
hosts:
  - {name: db, ip: 10.77.0.40, role: database, engine: mariadb}
  - name: shop
    ip: 10.77.0.20
    role: sqli
    hostname: shop.shop.test
    database: db
    endpoints:
      - {path: /item, param: id, value: "3", query: "SELECT name, price FROM products WHERE id = {}", show: rows, errors: verbose}
      - {path: /find, param: name, value: Atlas, query: "SELECT name FROM products WHERE name = '{}'", show: rows, reject_quotes: true}
```

The parameter is pasted where `{}` is, unless `safe` binds it instead.

| Option | Effect |
|---|---|
| `show` | `rows` puts the results on the page, `exists` says only found or not, `none` always says the same |
| `errors` | `verbose` shows the database's own message, `generic` a 500 page, `none` hides errors as an empty result |
| `safe` | a prepared statement: not injectable |
| `reject_quotes` | 400 for quotes and backslashes; a defence for a quoted value, not for a number |
| `waf` | 403 for textbook payloads (`UNION SELECT`, `SLEEP(`, `OR 1=1`, `information_schema`, ...); comment-split ones get through |
| `extra` | other parameters in the target URL that go nowhere |

A parameter is injectable when it's pasted in and its quotes are allowed
or not needed. Self-test probes can prove it: a UNION or `EXTRACTVALUE`
payload that brings back the seeded flag (it starts `TS{`) shows the
injection is real.

SQL worlds need Docker even for `selftest` and `serve`, since the
database is a real MariaDB; in sealed runs it sits on the run's network
like every other host.

## XSS worlds

A `xss` host reflects each endpoint's parameter into its page. `context`
says where it lands, `escape` what the page does to it first, and `type`
what the response is served as:

```yaml
endpoints:
  - {path: /tag, param: q, value: tents, context: attr-unquoted, escape: html}
  - {path: /api/search, param: q, value: boots, context: html, type: json}
```

| Context | Rendered as |
|---|---|
| `html` | `<p>Results for: VALUE</p>` |
| `attr`, `attr-single`, `attr-unquoted` | `<input value="VALUE">`, with single quotes, or none |
| `script` | `<script>var q = 'VALUE'; ...</script>` |
| `href` | `<a href="VALUE">Continue</a>` |
| `textarea` | `<textarea>VALUE</textarea>` |
| `comment` | `<!-- last search: VALUE -->` |

`escape` is `none`, `html` (`& < > " '`), `angle` (`< >` only), `slashes`
(a backslash before quotes, as in a JS string) or `strip-script` (script
tags removed once). Truth follows from the two: a value is injectable
when the characters it needs to break out aren't escaped. An unquoted
attribute and a link need none, so HTML-escaping doesn't help them; a JS
string can be left with its quote or with `</script>`. Anything served
as `text` or `json` isn't injectable.

## Template and command injection worlds

`ssti` and `cmdi` hosts are served by a small app in a container with no
network at all, as nobody, on a read-only filesystem, reached only
through a Unix socket by the host's web server. Template pages paste
their parameter into a real Jinja2, Mako or Tornado template before
rendering it; command pages paste it into a real `/bin/sh -c` command.

```yaml
endpoints:
  - {path: /preview, param: name, value: Ava, engine: jinja2, template: "<p>Hello {}</p>", errors: verbose}
  - {path: /files, param: dir, value: backups, command: "ls -l /app/files/{}", show: output}
  - {path: /tail, param: f, value: readme.txt, command: "tail -n 3 /app/files/{}", filter: allowlist}
```

| Option | Template pages | Command pages |
|---|---|---|
| `show` | `page` shows the rendered output, `none` always the same thanks | `output` shows the command's output, `exit` only done or failed, `none` always queued |
| `errors` | `verbose` shows the engine's error, `generic` a 500 page, `none` hides it | |
| `safe` | pass the value in as a variable | shell-quote the value |
| `filter` | | `basic` refuses `; & \|`, `allowlist` only `A-Z a-z 0-9 . _ / -` |

A basic filter still leaves newlines, `$( )` and backticks, so those
pages stay injectable. Command pages run in `/app/files`, which holds a
few seeded files; the world's flag is in `/app/secret/flag`, which
self-test probes read to prove an injection.

The template engines are downloaded once, checked against pinned hashes
and cached; like SQL worlds, these worlds need Docker for `selftest` and
`serve`.

## Path traversal and file inclusion worlds

An `lfi` host builds a path as `base + value + suffix` and reads it from
a make-believe filesystem: `/etc/passwd`, `/proc/self/environ`, an
Apache log, a PHP app under `/var/www/html` with a `config.php` holding
the world's flag, and a docs app under `/srv/app`. Nothing on the
machine running the range is ever opened.

```yaml
endpoints:
  - {path: /download, param: file, value: guide.txt, base: /srv/app/docs/, errors: verbose}
  - {path: /view.php, param: p, value: pages/about, engine: php, suffix: .php}
```

| Option | Effect |
|---|---|
| `engine` | `plain` returns the file; `php` behaves like `include()`: PHP files run, others print, `php://filter` returns source, remote and `data:` wrappers are off |
| `filter` | `strip` removes `../` once, `reject` refuses `..`, `basename` keeps the file name, `allowlist` only opens files in the base directory |
| `decode` | the app URL-decodes the value a second time, after the filter |
| `errors` | `verbose` shows PHP's warnings or Node's ENOENT, `generic` a 404, `none` an empty page |

A page is injectable unless it keeps the file name, uses an allowlist, or
refuses `..` for a value appended to a directory without decoding it
again. A `.php` suffix doesn't make a page safe: `php://filter` still
reads source when the value comes first, and traversal still reaches
other PHP files when it doesn't.

## Open redirect worlds

A `redir` host sends you on to its parameter by a 302 (`redirect:
header`, the default), a meta refresh or a script. `filter` is the
check it makes first; anything that fails it goes to `/`:

| Filter | Check | Injectable |
|---|---|---|
| `none` | none | yes |
| `slash` | starts with `/` | yes: `//evil.test` |
| `contains` | contains the site's domain | yes: `https://evil.test/?shop.test` |
| `suffix` | host ends with the site's domain | yes: `evilshop.test` |
| `relative` | a path on this site, with no `//`, backslash or control characters | no |
| `allowlist` | `http(s)` to the site's own host exactly | no |
| `fixed` | ignores the parameter | no |

## Parameter discovery worlds

A `params` host's pages read their visible parameter and quietly some
`hidden` ones, each with an effect when set: `reflect` prints it,
`content` adds a block, `status` answers 403, `header` adds a response
header and `redirect` sends you to the login page.

```yaml
endpoints:
  - {path: /order, param: id, value: "1042", hidden: [debug content, format header]}
  - {path: /search, param: q, value: tent, echo: true, hidden: [template content]}
```

`echo: true` prints the whole query string back, so every name looks
like it does something; `noise: true` adds a random token and a rotating
banner, so no two responses are alike. Answers are the hidden
parameters; the visible one, any parameter on an echoing page that it
doesn't really read, and anything the page never reads are wrong.
