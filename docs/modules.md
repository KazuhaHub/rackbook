# Expiry tracking and modules (decision 17)

Rackbook tracks when things expire: certificates, client secrets, API tokens,
domains, support contracts. Records are entered by hand, as always, or kept
up to date by **modules**: small programs that run next to Rackbook, read
another system and write what they find into one collection.

The Rackbook server stays small and generic. It knows which field holds an
expiry date and can list what is about to expire. It contains no code for any
upstream system and sends no mail. That lives in modules.

Since v0.5.0 an administrator also sees and manages the modules in the
console (page **模块**): when each one last ran, whether it failed, pause and
"run now", and the settings that are safe to change from a browser (section 7).

This release ships three modules in the same release archives and image:

| module | does |
|---|---|
| `rackbook-entra` | reads application secrets and certificates from Microsoft Entra ID into a collection |
| `rackbook-notify` | sends reminders at 30, 14 and 7 days and on the day of expiry, by e-mail and/or webhook, for every collection |
| `rackbook-certs` | reads certificates from files and TLS addresses and keeps the dates, serial number, fingerprint and issuer of their records up to date (section 8) |

## 1. Expiry in the core

### 1.1 Schema marks

A collection opts in through annotations on its JSON Schema properties
(top-level properties only):

```json
"expires": {"type": ["string", "null"], "title": "到期",
            "pattern": "^(\\d{4}-\\d{2}-\\d{2}|待补)$",
            "x-rackbook": {"expires": true}},
"revoked": {"type": ["string", "null"], "title": "已吊销",
            "pattern": "^\\d{4}-\\d{2}-\\d{2}$",
            "x-rackbook": {"revoked": true}},
"source":  {"type": ["string", "null"], "title": "来源"}
```

- **`x-rackbook: {expires: true}`** marks the expiry date. A value of
  `YYYY-MM-DD` or an RFC 3339 time (read as a UTC date) is a date. An empty,
  null or missing value means the record never expires. Any other value (for
  example `待补`, "to be filled in") means the date is unknown; such records
  are listed separately so they get filled in.
- **`x-rackbook: {revoked: true}`** marks a field that retires a record. Any
  non-empty value (a date, `true`) takes the record out of the expiry list. It
  is optional; without it no record is retired.
- **`source`** (a plain field, by convention) names the module that maintains
  the record. Empty, missing or `manual` means the record was entered by hand.

One collection has at most one `expires` and one `revoked` field. A collection
without an `expires` mark is never listed. Nothing else changes for existing
ledgers: the marks are additive and v0.2 configs and schemas stay valid.

### 1.2 What is listed

For a window of N days (default 30, at most 3650), relative to today's date in
UTC:

| status | when |
|---|---|
| `expired` | the date is before today |
| `expiring` | the date is today or within N days |
| `unknown` | the value is not a date (`待补`); only with `unknown=true` |

Revoked records and records without a date are never listed. Items are sorted
by `daysLeft` (most overdue first); unknown items come last.

### 1.3 API

`GET /api/expiring?days=30[&collection=<name>…][&unknown=true]`
needs read access (any role, a `read` token).

```json
{
  "today": "2026-11-18",
  "days": 30,
  "items": [
    {"collection": "credentials", "id": "tls-www", "label": "tls-www",
     "expires": "2026-11-10", "daysLeft": -8, "status": "expired", "source": ""},
    {"collection": "credentials", "id": "entra-rackbook-1a2b3c4d", "label": "entra-rackbook-1a2b3c4d",
     "expires": "2026-12-01", "daysLeft": 13, "status": "expiring", "source": "entra"}
  ]
}
```

`/api/meta` gains, per collection, `expiryField` and `revokedField` (the marked
fields, or empty), and a top-level `modules` list (section 2.3, without token
names).

### 1.4 MCP

A new tool family `expiry` (scope `rackbook:read`, see
[mcp-surface.md](mcp-surface.md)):

- `expiry_list(days?, collections?, include_unknown?, cursor?, limit?)`
  returns `{today, days, items, next_cursor}` with the same items as the API.
  `limit` defaults to 50, at most 500. Annotations: `readOnlyHint: true`,
  `openWorldHint: false`. It declares an `outputSchema` and returns
  `structuredContent`.

### 1.5 Console

- **到期** in the navigation: expired, expiring within 30 / 60 / 90 / 365
  days, and (in its own section) unknown dates, each linking to the record.
- The home page lists the records that are expired or expiring within 30 days
  among what needs attention.
- A record shows its source (手动 or the module name). Editing a record that a
  module maintains shows which fields the module owns and that changes to
  them are overwritten on the next sync.

## 2. Module contract

### 2.1 What a module is

- A **separate executable**. The `rackbook` binary never imports module code,
  and modules never import Rackbook's internal packages; a test enforces both.
- It talks to Rackbook **only through the public HTTP API**
  (`/api/meta`, `/api/c/<collection>`, `/api/expiring`) with a Rackbook API
  token (`Authorization: Bearer rbk_…`). It never touches Git or the data
  repository, so every write goes through the same validation, secret scan,
  history and never-force rules as a person's.
- Its own credentials (for the upstream system, for SMTP) come from files,
  normally systemd credentials in `$CREDENTIALS_DIRECTORY`, never from the
  command line or the config file.

### 2.2 Writing rules

A module that writes keeps to these rules; for modules listed in `modules:`
(2.3) the server enforces the ones marked **(enforced)**.

1. **Tag every record** with `source: <module name>`. **(enforced)**
2. **Upsert idempotently.** Each run reads the collection, matches its own
   records by a stable upstream id (Entra: the key id in `kid`), creates what
   is new, updates only what changed (with the record hash, so a concurrent
   edit is a conflict, never an overwrite) and does nothing when nothing
   changed. Two runs in a row write nothing the second time.
3. **Never overwrite or delete manual records.** A module only updates records
   whose `source` is its own name. **(enforced)** If a manual record already
   covers an upstream item, the module leaves that item alone (Entra: a manual
   record with the same `kid`, or naming the same app in `ids` with the same
   expiry date).
4. **Never delete.** An upstream item that has gone is marked revoked: the
   field marked `revoked` is set to today's date. **(enforced: modules cannot
   delete)**
5. **Change only its own fields** after creating a record. Fields it fills
   only on create (owner, location, notes) belong to people from then on.
   **(enforced: on update, every field not in `fields` must stay as it is)**
6. `--dry-run` shows the planned changes and writes nothing (it ignores the
   schedule); `--once` does one cycle and exits (for the hourly systemd timer,
   section 5); `--force` syncs now even if nothing is due or the module is
   paused in the console. Without `--once` the program repeats: every hour when
   the server supplies settings (section 7), else every `interval`.

### 2.3 The allow list: `modules:` in rackbook.yml

```yaml
modules:
  entra:                       # the module's name = the source value it writes
    type: entra                # entra, notify or certs: which settings the console edits (section 7)
    token: entra-sync          # the Rackbook API token it uses
    collection: credentials    # the one collection it may write
    fields: [kind, self_signed, purpose, expires, not_before, kid, ids, revoked]
    direct_push: true          # create/update go straight to the branch, no daily PR
    settings:                  # edited in the console, see section 7
      sync_at: ["03:00"]
  notify:
    type: notify
    token: notify-read         # a read token: this module writes nothing,
                               # so it has no collection and no fields
```

- A write made with a listed token is a module write. It may only create or
  update records in `collection`, every record it writes must carry
  `source: <name>`, an update must target a record that already carries that
  source, and an update may change only `fields` (plus `source`). Deletes are
  refused.
- **`direct_push: true`** lets the module's creates and updates skip the pull
  request that token writes get by default (decision 5), so a nightly sync does
  not open a PR a day. (A `certs` module with a host credential, 8.1, has no
  creator: `direct_push` alone decides.) Without it, merge the module's PR before its next run:
  the module reads the tracked branch, so it proposes the same change again
  until the PR is merged. As for a token's `write_mode: push`, it counts only
  while the token's creator is an admin. Without it, every module write is a
  PR. Deletes would always be PRs, but modules cannot delete at all.
- The token itself is created on the 令牌 page as usual: scope `write`,
  collections `[credentials]`, actions `[create, update]`. A token listed here
  is still bounded by its creator's role (decision 5).
- `collection` and `fields` go together: give both, or neither for a module
  that only reads (such a module can write nothing). A module named `entra` or
  `notify` without a `type` is read as that type, so entries from before
  v0.5.0 keep working. An unknown `type`, an unknown key under `settings`, or
  a value that does not check out is a config error that names the key.
- Module names are 1–32 characters of `a-z 0-9 . _ -` and not `manual`. Each
  token and each name appears once.
- Commits by a module carry the trailer `Source: <name>` next to the usual
  `Edited-via: rackbook (token:<token>)`.

`rackbook-notify` only reads, so it needs a `read` token. It needs an entry
here only to use the console (a read-only entry as above); without one it keeps
working from its local config.

## 3. `rackbook-entra`

Reads `applications` and `servicePrincipals` from Microsoft Graph
(`passwordCredentials` and `keyCredentials`, following `@odata.nextLink`)
and keeps one record per credential.

### 3.1 Entra setup (done once, by an administrator)

1. Register an application, for example "Rackbook Entra sync", single tenant.
2. API permissions: Microsoft Graph, **application** permission
   `Application.Read.All`, then **Grant admin consent**. Nothing else.
3. Certificate credential (no client secret):
   - RSA, 2048 bits or more;
   - upload the certificate (`.cer`/`.pem`, public part only) under
     Certificates & secrets;
   - the module reads one PEM file holding the private key (PKCS#8 or PKCS#1)
     and the certificate. The certificate is needed for its thumbprint, which
     goes into the token request (`x5t`, `x5t#S256`).

   ```sh
   openssl req -x509 -newkey rsa:3072 -sha256 -days 730 -nodes \
     -subj "/CN=rackbook-entra" -keyout entra.key -out entra.crt
   cat entra.key entra.crt > entra.pem && chmod 600 entra.pem   # for the module
   # upload entra.crt to the app registration; keep entra.pem off Git
   ```
4. Note the tenant id and the application (client) id for the config.

The module signs a short-lived client assertion (RS256, 5 minutes) with the
key and exchanges it for a Graph token; nothing long-lived is sent anywhere.

### 3.2 Config (`/etc/rackbook/entra.yml`)

This is the local file on the host that runs the module. Since v0.5.0 some of
it can be set in the console instead (section 7); the comments below say which.
A field that the console sets wins over the same field here.

```yaml
rackbook:
  url: https://rackbook.example.org
  token_file: rackbook-token        # file name in $CREDENTIALS_DIRECTORY (or an absolute path)
  collection: credentials
  source: entra                     # must match the name under modules: in rackbook.yml
entra:
  tenant_id: 00000000-0000-0000-0000-000000000000
  client_id: 00000000-0000-0000-0000-000000000000
  certificate_file: entra.pem       # private key + certificate, in $CREDENTIALS_DIRECTORY
  service_principals: true          # console: also read service principals (default true)
  exclude_app_ids: []               # console: application (client) ids or service principal object ids
interval: 24h                       # without --once, and only when the server has no console settings
record:
  name_prefix: entra-               # console. Record name: <prefix><app slug>-<first 8 of the key id>
  purpose: 'Entra application "{app}": {type} "{name}"'   # console
  type_labels: {password: client secret, certificate: certificate}
  password: {kind: api_token}       # extra fields for client secrets (module-owned)
  certificate: {kind: client_cert, self_signed: true}
  defaults:                         # console. Filled on create only, then left to people
    used_by: [all]
    stored_at: Entra ID
    owner: ops
    rotation: create a new secret in Entra, deploy it, delete the old one
    renewed_by: manual
```

Fields the module maintains (list them under `fields:` in rackbook.yml):
`kind` and the other per-type fields, `purpose`, `expires`, `not_before`,
`kid` (the Entra key id), `ids` (`entra_app_id=<uuid>`,
`entra_tenant_id=<uuid>`) and `revoked`. It also sets `source` and, on create,
`name` and the `defaults`. Annotate `ids` with
`"x-rackbook": {"public": "uuid"}` in the schema: without it Rackbook's secret
scan holds `<label>=<uuid>` values as possible secrets, and a module never
confirms "not a secret".

### 3.3 Rules

- **Mirrored credentials are kept once.** The same key id can appear on an
  application and on its service principal, and a certificate can appear in
  both `keyCredentials` and `passwordCredentials`. Credentials are keyed by
  (app id, key id); the application's copy wins over the service principal's,
  and the certificate entry over the password entry.
- **Excluded apps** (`exclude_app_ids`, matched on the application id or the
  service principal object id) are skipped, for platform-managed apps whose
  credentials the tenant cannot rotate. The list is the union of `entra.yml`'s
  and the console's (7.7). Their existing records are left as they
  are: not updated, not revoked.
- **A rotated credential is retired.** An expired credential is treated as
  gone (marked revoked) when the same owner has a newer, unexpired credential
  of the same type and family; the family is the display name without a
  trailing `[tag]` such as `[2025]`.
- Credentials without an end date are skipped and logged.
- **Turning `service_principals` off retires records.** A credential that is
  no longer read counts as gone, so the next run marks its record revoked.
  Adding an app to `exclude_app_ids` does not: it freezes the app's records.
  The console asks before saving either change and lists the records
  (section 7.5); `--dry-run` shows exactly what the next run would do. A failed
  Graph call aborts the run without marking anything.
- `fields` in rackbook.yml must list every field the module maintains,
  including the per-type ones (`self_signed` in the example above); otherwise
  the server refuses the module's updates of that record.
- Graph throttling (429, 503, 504) is retried with `Retry-After`; paging links
  are followed only on the Graph host.

### 3.4 Command line

```
rackbook-entra --config /etc/rackbook/entra.yml [--once] [--dry-run] [--force]
```

## 4. `rackbook-notify`

Reads `/api/expiring` and sends one digest per run with the records that
crossed a reminder threshold since the last run: 30, 14 and 7 days before,
and on expiry (configurable). A state file remembers which thresholds fired
for each record, so each one fires once; a record whose date changes (it was
renewed) starts over.

```yaml
rackbook:
  url: https://rackbook.example.org
  token_file: rackbook-token        # a read token
  module: notify                    # its name under modules: in rackbook.yml (default notify)
collections: []                     # console. Empty = every collection with an expiry field
thresholds: [30, 14, 7, 0]          # console. 0 = on the day of expiry and after
state_file: notify-state.json       # relative to $STATE_DIRECTORY
language: en-US                     # console. zh-CN, zh-TW or en-US (en and zh still work); default en-US
interval: 6h                        # without --once, and only when the server has no console settings
smtp:                               # optional
  host: smtp.example.org
  port: 587                         # STARTTLS is required
  username: rackbook@example.org
  password_file: smtp-password      # in $CREDENTIALS_DIRECTORY
  from: Rackbook <rackbook@example.org>
  to: [ops@example.org]             # console: "recipients". Needed here only without the console
  helo: notify.example.org          # optional; default: this host's name
webhook:                            # optional
  url_file: webhook-url             # in $CREDENTIALS_DIRECTORY (webhook URLs are secrets)
```

- `helo` is the name the module gives the mail server in `EHLO`. It
  defaults to the host's fully qualified name (else `localhost`); some relays,
  such as smtp-relay.gmail.com, offer no STARTTLS to a client that calls
  itself `localhost`, and the module never sends without STARTTLS.
- The state is saved only after every configured channel accepted the
  message; a failed send is retried on the next run.
- The webhook receives `POST` JSON
  `{"text": "<the digest as text>", "items": [<expiring items>]}`.
- When another module's last run failed, the digest says so (once per failed
  run), so a broken Entra sync is not silent. This needs the module to be
  listed under `modules:` with `type: notify` (section 7.6).
- `--dry-run` prints the digest and saves nothing (it ignores the schedule);
  `--once` does one cycle and exits; `--force` sends now even if nothing is due
  or the module is paused in the console.

## 5. Running with systemd

The modules work as a oneshot service plus a timer (the units of
`rackbook-certs` are in 8.6). `LoadCredential` puts
the secrets in `$CREDENTIALS_DIRECTORY` (readable only by the service), and
`StateDirectory` gives `rackbook-notify` its state directory.

**Since v0.5.0 the timer runs every hour**, not once a day. The module asks the
server what to do each time and acts only when a send or sync time has passed
(section 7.2), so changing the time in the console needs no change on the
host. `OnCalendar=hourly` is the whole requirement. (With an old daily timer
and the console's times, the module would only get a chance to run once a day.)

```ini
# /etc/systemd/system/rackbook-entra.service
[Unit]
Description=Rackbook: sync Entra ID credentials
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/rackbook-entra --config /etc/rackbook/entra.yml --once
LoadCredential=rackbook-token:/etc/rackbook/credentials/entra-rackbook-token
LoadCredential=entra.pem:/etc/rackbook/credentials/entra.pem
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

# /etc/systemd/system/rackbook-entra.timer
[Timer]
OnCalendar=hourly
RandomizedDelaySec=5m
Persistent=true

[Install]
WantedBy=timers.target
```

```ini
# /etc/systemd/system/rackbook-notify.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/rackbook-notify --config /etc/rackbook/notify.yml --once
LoadCredential=rackbook-token:/etc/rackbook/credentials/notify-rackbook-token
LoadCredential=smtp-password:/etc/rackbook/credentials/smtp-password
StateDirectory=rackbook-notify
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

# /etc/systemd/system/rackbook-notify.timer
[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
```

In Docker, the image contains the modules:
`docker run --entrypoint rackbook-entra -v …:/run/credentials -e CREDENTIALS_DIRECTORY=/run/credentials ghcr.io/kazuhahub/rackbook:0.5 --config /etc/rackbook/entra.yml --once`
(run it every hour from cron or your scheduler).

## 6. Writing another module

Copy the shape of `rackbook-entra`: read the collection, compute the wanted
records, then create, update or mark revoked through the API, following 2.2.
`modules/rbclient` is a small Go client for the endpoints a module needs. Add
the module under `cmd/`, list its token under `modules:`, and nothing in the
server changes. A module that is listed shows up in the console at once, with
its runs, if it reports them (`rbclient.ReportRun`); a new settings type for it
means adding a struct to `modsettings` (the server rejects settings it does
not know).

## 7. The modules panel (v0.5.0)

An administrator sees every module under **模块** in the console, edits the
settings that are safe to edit from a browser, pauses a module, and asks for a
run right now. This section explains how each piece works. None of it makes
Rackbook connect to a host: **Rackbook never calls a module.** The modules call
Rackbook.

### 7.1 Settings live in `rackbook.yml`

The editable settings are stored in the data repository, under
`modules.<name>.settings`:

```yaml
modules:
  notify:
    type: notify
    token: notify-read
    settings:
      send_at: ["08:00"]
      timezone: Asia/Shanghai
      thresholds: [30, 14, 7, 0]
      recipients: [ops@example.org, sec@example.org]
      language: zh-CN
```

- Saving in the console is **one Git commit** (author = the administrator, the
  message names the module and the keys that changed, for example
  `modules(notify): change recipients, thresholds`). Only the settings lines
  change; the rest of the file, comments included, stays as it was. With
  `write.mode: pr` the save opens a pull request, as every console write does,
  and the settings apply once it is merged.
- A save carries the **version** of the settings you started from (a hash).
  If someone else saved meanwhile, you get a conflict (`409`) and the console
  offers to load their version first, exactly like the data type editor.
- Everything is checked on the server: addresses, `HH:MM` times, time zones
  (a name from the IANA database such as `Asia/Shanghai`), thresholds between 0
  and 3650, collection names, application ids (UUIDs). A value that fails is
  refused with the reason and nothing is written. Settings go through the
  secret scan like every other write.
- You can also edit `settings:` in the file by hand. The same checks run when
  the server loads it; an unknown key is a config error that names the key.
- The settings are defined once, in the Go package `modsettings`, which the
  server and the module programs share.

What the console edits, and what it does not:

| | in the console (`settings:`) | stays on the module's host or elsewhere |
|---|---|---|
| both | `paused` | install and uninstall, the systemd timer |
| `rackbook-notify` | `send_at` (daily times) and `timezone`, `thresholds`, `recipients`, `language`, `collections` | SMTP host, port, user, password and `from`; the webhook URL; `helo`; the state file |
| `rackbook-entra` | `sync_at` and `timezone`, `service_principals`, `exclude_app_ids`, `name_prefix`, `purpose`, `defaults` | tenant id, client id and the certificate; `type_labels` and the per-type fields |
| `rackbook-certs` | `sync_at` and `timezone`, `certificates` (which records to check, and where) | the allow list of files and the private ranges that may be checked (8.2) |
| the token | | its scope, collection, `fields` and `direct_push` (the `modules:` entry and the 令牌 page) |

An empty `name_prefix` box means "use the default" (`entra-`), except that a
prefix that is explicitly empty (no prefix) stays so when you save other
settings.

Secrets never go through the console: certificates, the SMTP password and the
webhook URL stay in files on the module's host (`$CREDENTIALS_DIRECTORY`).

### 7.2 How a module decides to run

The timer starts the module every hour (section 5). Each time it:

1. asks `GET /api/modules/<name>/settings` with its own token. The answer holds
   its settings, when it last succeeded, and whether a "run now" is waiting;
2. if the module is **paused**, it reports a `skipped` run and exits;
3. otherwise it runs if a "run now" request is waiting, or if a daily time
   (`send_at` / `sync_at`, in the module's time zone) has passed since its last
   *successful* run, counted from when that run **started** (a run that starts
   just before a daily time and ends after it does not use up that time's
   successor). A module that never ran is due at once. A run that failed
   does not count, so it is tried again at the next hourly check;
4. after a run it reports the result (`POST /api/modules/<name>/runs`).

Defaults when a setting is empty: `send_at` 08:00, `sync_at` 03:00, time zone
UTC. `rackbook-certs` adds rules of its own (8.3). The rule is one small function (`modsettings.Decide`) with its own tests.

A module that checks and finds nothing due says nothing and exits. A paused
module's repeated `skipped` runs are merged into one entry, so they do not
push the real history out.

### 7.3 Run history, and the state directory

Each run is reported with its start and end time, a result (`ok`, `failed` or
`skipped`), counts (`created`, `updated`, `revoked` for entra; `sent` for
notify; `checked`, `updated`, `problems` for certs), a short error text and,
when it answers one, the id of the "run now" request. A `certs` module also
reports what it found for every certificate ([api.md](api.md#modules-panel)).

The times are checked against the server's clock. A run whose `finished` is
ahead of the server (a module host with a fast clock) is accepted and its times
are stored exactly as reported (the module compares its own clock with its own
times, so they stay consistent), and the server logs it when the difference is
more than 10 minutes; only more than 24 hours ahead is refused. Otherwise one
fast clock would block every report. The times the console shows (last run,
last success, next run, "due") are the ones the module host reported, compared
with the server's clock, so module hosts should run NTP.

The server keeps the **last 30 runs per module** in `<state-dir>/modules.json`,
the same `--state-dir` that keeps `token-use.json` (written to a temporary file
and renamed, so a crash cannot leave half a file; it holds no secrets).
Without `--state-dir` the history and the waiting requests live in memory and
are lost when the server restarts; the page says so. Only the module's own
token may report its runs. The last certificate checks are kept apart, in
`<state-dir>/module-certs.json`, so `modules.json` stays small; a run that
carries none (a failed one, say) leaves them in place, and each check keeps the
time since which it has been in its state. The server also remembers when each
module last succeeded, after that run has left the last 30. A module that is
not paused and whose last successful run started more than 48 hours ago is
**stale**.

A module whose last run failed is red in the list and in the sidebar, and its
error is shown on its page. `rackbook-notify` also puts failed runs of the
other modules into its digest (7.6).

### 7.4 Run now

The button stores one pending request (an id) in the state file. The module
sees it at its next hourly check, runs, and reports the run with that id, which
clears the request. Asking again while one waits does not queue a second: the
waiting request gets a new id, so a run that was already in progress cannot
clear it, and the module runs once more.
A paused module cannot be asked; resume it first. It takes up to an hour,
because nothing connects to the module; the page says "waiting".

The settings form keeps what you typed. Saving sends the version the edit
started from, not the latest one the page refreshed to in the background (every
30 s). If the settings are saved elsewhere meanwhile, the page keeps your edits
and says so; saving then gets `409` and offers to load the latest settings.

### 7.5 Changes that ask first

Two entra settings can change records that already exist:

- **adding an app to `exclude_app_ids`**: the module stops touching that app's
  records (frozen: kept as they are, not revoked);
- **turning `service_principals` off**: credentials that are only found on
  service principals are no longer read, so the next sync marks their records
  revoked.

Before saving such a change the console calls
`POST /api/modules/<name>/preview` and shows the records in a confirmation
dialog. The preview uses the same rules as `cmd/rackbook-entra/sync.go`,
computed from the ledger's records with `source` equal to the module's name.
The ledger does not record whether a credential came from the application or
from a service principal, so for the second change the dialog lists every
active record of the module as "may be revoked"; `rackbook-entra --dry-run`
gives the exact list. The server also refuses an unconfirmed risky change
(`422 confirm_required`), so a script cannot skip the question.

### 7.6 Recipients, and module problems in the digest

When a successful fetch of the settings shows a recipient list that differs
from the one the module remembers (in its local state file, `recipients`), it
remembers the new list at once and sends **one** notice ("收件人已变更" /
"Recipients changed") to the old and the new addresses together, so a wrong or
malicious change is seen by the people it removed. Each address is tried on its
own: one the mail server rejects (a deleted mailbox, say, answered with 550) is
logged and skipped, and the others still get the notice. There is no retry; if
no address accepted it, the failure shows in the module's log. This happens at
the next hourly check, whether or not a digest is due. The first time the module
only remembers the list.

The module compares only with recipients it got while it could reach the
console. If the settings cannot be fetched (console down, network, older
server), it does **not** announce anything and does not treat the local
`smtp.to` as a change. The run still goes ahead with the local config, as
section 7.7 says, but the digest goes to the **last recipients the module
received** (kept in the same state file), not to a possibly older list in the
local file; with none remembered, it uses `smtp.to`. When the console is
reachable again, only a real difference to the remembered list is announced.

For the failed-run lines the notify module reads `GET /api/modules/status` with
its own token. Only a module of `type: notify` and administrators may read it.
Each failed run is reported once.

The same answer adds two more sections to the digest:

- **certificates that need attention**, from a `certs` module's checks: the
  record, what is wrong and a link to the module's page. A problem is listed
  once a check at least 20 hours after the one that first found it still finds
  it (the next daily check, not a "run now" soon after). A single failed check
  sends nothing, even if the module is then paused, stops, or its later runs
  fail before checking. It is listed again only if its state changes and the
  new one is confirmed the same way;
- **modules that have stopped** (stale, 7.3), once per last successful run.

### 7.7 Migrating from local config

Nothing has to change on upgrade, and a module keeps working if the server is
older than v0.5.0 or unreachable (it logs a warning and uses its local config).
To move a setting into the console, set it there and delete it from the local
file:

- a field **set in the console wins**; if the local file also has it with a
  different value, the module logs a warning that names the field. The one
  exception is `exclude_app_ids`: the console list and `entra.yml`'s list are
  **added together** (union, ignoring case), so a console edit can only exclude
  more apps and never un-freezes an app the local file excludes. The impact
  preview (7.5) therefore looks at the console list only; it cannot see the
  local file, and an app that is already excluded locally is listed as frozen
  although nothing changes for it;
- a field the console leaves empty keeps its local value, and then the default;
- `smtp.to` is optional locally once the console has recipients.

Check the hourly timer (section 5) and add `type` (and, for notify, an entry
without `collection` and `fields`) to the `modules:` block.

### 7.8 API

See [api.md](api.md#modules-panel). Admin calls need a signed-in administrator;
a token reaches only its own module's `settings` and `runs` (and `status` for a
notify module). Any other caller gets `403` for a module name that is not its
own, whether or not the module exists.

## 8. `rackbook-certs`

Reads the certificates you name, from files on its own host and from TLS
addresses, and keeps their records up to date. One instance runs on one host
(usually Rackbook's): it reads that host's files and checks everything else over
the network. A file on another host cannot be named.

It is not an uptime monitor: it sends no HTTP requests and measures no
availability. It never creates or deletes a record, and it never reads a private
key into the program that talks to the network.

### 8.1 Server side (`rackbook.yml`)

```yaml
modules:
  certs:
    type: certs
    token: certs-sync          # the token's name; see "The credential" below
    collection: credentials
    fields: [expires, not_before, serial, fingerprint, issuer]
    direct_push: true
    settings:
      sync_at: ["03:00"]
      timezone: Asia/Shanghai
      certificates:
        - {record: tls-www, files: [/srv/certs/www/fullchain.pem], online: [{host: www.example.org, connect: 127.0.0.1}]}
```

**The credential** is given in one of two ways:

- **An API token**, for a module on another host: make the token named under
  `token` on the tokens page (scope `write`, collections `[credentials]`,
  actions `[update]`) and give it to the module.
- **A host credential**, for a module on Rackbook's own host: the deployment
  makes a secret there, `rbk_` and 43 letters or digits, in a file that the
  server (uid 10001 in the container image) and root can read, and both sides
  read that file. No person handles it and it does not expire.

  ```sh
  rackbook serve ... --module-secret-file=certs=/run/secrets/certs-module.token
  ```

  The flag is `NAME=PATH` (`NAME` is the entry under `modules:`), can be given
  more than once and is read once at start: a missing or malformed file stops
  the start; a `NAME` that is not a `certs` module of `rackbook.yml` only logs a
  warning, and the credential is refused until it is one. The credential is at
  most an editor, never an admin, may only update records of the module's
  collection under the rules of 7.1, and reaches only
  `/api/c/<collection>` and `/api/modules/<name>/`. Its writes are
  `Edited-by: module:<name>`. `token` stays in `rackbook.yml`: it names the
  module in the `Edited-via` trailer, and a token of that name that already
  exists keeps working (revoke it on the tokens page once the host credential is
  in use); a new one cannot be made while the host credential serves the module.
  While `rackbook.yml` does not load it is read-only.

- `fields` must contain `expires`. The module compares and writes only the
  fields listed there.
- Each entry of `certificates` names one record and at least one source. An
  `online` address has `host`, and optionally `port` (443), `server_name` (the
  name asked for in the handshake, `host` when empty) and `connect` (where to
  connect, `host` when empty; use it to reach the server itself behind a CDN).
- Limits: 200 records; 50 files and 50 addresses for one record; 500 files and
  500 addresses in all.
- A record that does not exist is reported by the module, not refused by the
  server, so renaming a record cannot make `rackbook.yml` invalid.
- The token needs no right to create records, and it cannot take over a record:
  see 8.5.

### 8.2 Local config (`/etc/rackbook/certs.yml`)

It holds no secret. The collector obeys it as root, so only root may write it.

```yaml
rackbook:
  url: https://rackbook.example.org
  token_file: rackbook-token        # in $CREDENTIALS_DIRECTORY (or an absolute path)
  collection: credentials
  source: certs                     # the module's name under modules:
files:
  allow: ["/srv/certs/*/fullchain.pem"]
online:
  private: ["127.0.0.0/8", "::1/128"]   # the default
```

- `files.allow`: the only files the collector reads. A pattern is an absolute
  path ending in `.pem`, `.crt`, `.cer` or `.cert`; `*`, `?` and `[…]` match
  within one directory level; the file name part must not contain `key`.
- `online.private`: the loopback, private and `100.64.0.0/10` ranges that may be
  checked. Absent means loopback only; `[]` means none. Public addresses are
  always allowed. Unspecified, multicast, broadcast and link-local addresses and
  the cloud metadata addresses are never allowed.

### 8.3 When it runs

```
rackbook-certs --config /etc/rackbook/certs.yml [--once] [--dry-run] [--force]
rackbook-certs due --config /etc/rackbook/certs.yml
rackbook-certs collect --config /etc/rackbook/certs.yml
```

A check is due when the general rule says so (7.2: a daily time passed, or "run
now"), with one addition: after a run has started, the next one waits 55 minutes
unless a new "run now" request arrives. That covers failed runs and lost
reports, so the timer may fire every minute. The last attempt is noted in
`$STATE_DIRECTORY/attempt.json` (the current directory when that is unset).

There is no local fallback. When the settings cannot be read (network, `403`,
`404`, another type), nothing is checked. A paused module reports nothing.

| command | exit status |
|---|---|
| the program | `0` done (or nothing due), `1` the run failed or the settings cannot be read, `2` bad config or flags |
| `due` | `0` due, `1` not due, `255` cannot tell (settings, config or flags): as `ExecCondition` expects, so that a broken setup shows as a failed unit and not as a skipped one |

`--dry-run` checks now, prints the outcomes, and writes and reports nothing.
`--force` checks now even if nothing is due or the module is paused. Without
`--once` the program asks every minute. Files are only as fresh as the last
`collect`, and output more than an hour old is not used (the run fails): with
file sources, run `collect` before each check, as the timer of 8.6 with `--once`
does.

A run stops checking after 8 minutes (what is left is `not_finished`) and stops
writing after 12, and it always reports. A run that is stopped (`SIGTERM`) is
reported as failed without results: the last ones stay, a waiting "run now"
keeps waiting, and it is tried again after the 55 minutes. When the attempt cannot be noted, nothing
is checked, and the failure is reported once (and once for each "run now"), not
every minute.

A report is at most 1 MiB. Long texts of a certificate are shortened, and a
report that would still be too large leaves out the files found, then the
certificate details, then the sources, but never the checks.

A certificate problem does not fail a run: the run is `ok` and counts it under
`problems`. A run is `failed` when the record list cannot be loaded; when there
are online addresses but no system root certificates; when there are files to
read but the collector left no output (the addresses are still checked); or when
a write failed for another reason than Rackbook refusing it.

### 8.4 Reading certificates

**Files.** `rackbook-certs collect` runs as root before the check. It reads at
most 500 files that match `files.allow`, each a regular file of at most 256 KiB,
reached without any symlink in its path (list the real path). The certificates
of one file may take 64 KiB and those of all files 16 MiB; what is over is
`too_large`. A file with any
PEM block other than a certificate, such as a private key, is refused as a whole.
It writes the certificates (at most 5 a file, the first is the server's own) to
`$RUNTIME_DIRECTORY/files.json`, owned by the unit's own user, mode 0600. It
runs on Linux only; on other systems only addresses can be checked.

**Addresses.** The name is resolved once, every address of it (at most 8) is
checked against 8.2, and the checked address is the one dialled. An IPv6
address that carries an IPv4 one (NAT64 `64:ff9b::/96`, 6to4,
IPv4-compatible) is judged as that one, and `64:ff9b:1::/48` is refused. Each address is
tried twice, 10 seconds each, 16 at a time. The handshake accepts any
certificate, so an expired one can be read, but the server has to prove that it
holds the key; nothing is sent after the handshake. An IPv6 address without a
route is skipped when another address of the name answered.

An online certificate that is not self-signed must verify against the system
roots, or against a CA certificate the server sends whose fingerprint equals
that of the record's `issuer` record. For an expired certificate only the
validity period is ignored.

### 8.5 Rules and handover

A record is handed over to the module by an administrator's ordinary save that
sets `source: certs`. Until then the module only reports on it. To take it back,
set `source` to `manual`.

For each monitored record the first rule that applies wins, and nothing is
written unless a rule says so.

| state | meaning |
|---|---|
| `record_missing`, `revoked`, `other_source` | no such record; it is revoked (not a problem); another module maintains it |
| `read_failed` | a file or an address could not be read |
| `no_names`, `names_differ` | the record lists no names; or not exactly the names of every certificate read |
| `self_signed_differs` | `self_signed` in the record does not match |
| `issuer_differs` | the organisation is not the one in the subject of the record's CA record |
| `untrusted` | an online chain does not verify |
| `new_self_signed` | only addresses were given, and the self-signed certificate is not the one the record has |
| `other_certificate` | an address shows a certificate that is in no file and does not end before them (a CDN?) |
| `not_served` | the files were renewed, but an older certificate is still served |
| `not_yet_valid` | the certificate is not valid yet |
| `duplicate` | another record that is not revoked has this fingerprint |
| `manual` | the record is kept by hand; a problem when it differs from the certificate |
| `ok`, `updated` | nothing to change; written |
| `write_refused` | the update failed (after one reload on a conflict) |

- **Names.** A record with `san` must list exactly the certificate's DNS names
  and IP addresses (the common name for a certificate without any). Without
  `san`, the one name is the `CN` of `subject`, or `subject` itself when it is a
  host name with a dot or an IP address; a certificate with several names then
  needs `san`.
- **Which certificate.** Files only: the one that ends first. Addresses only: the
  one that ends first. Both, and everything served is in the files: the served
  one that ends first, so that a leftover directory raises no alarm. Both, and a
  served one is in no file and ends before every file: `not_served`; it is
  written only if the record shows a later date (and, when self-signed, already
  has its fingerprint).
- **Fields.** `expires` and `not_before` are UTC dates `YYYY-MM-DD`; `serial` is
  upper-case hex, compared as a number; `fingerprint` is `sha256:XX:…`.
  `issuer` is the name of the one record of kind `ca` whose `subject` has the
  same `C`, `O` and `CN`; with none or several it is left alone
  (`issuer_record_missing`). CA records and self-signed certificates get no
  issuer. A record of a self-signed root CA needs `self_signed: true`.

Remaining limits:

- An address checked without a file, whose site later moves behind a CDN with
  the same CA and names, shows the CDN's date. Set `connect` to the server.
- A file alone does not prove that the server uses it.
- Whoever steals the module's token can write wrong values into handed-over
  records. Each write is a commit marked with the module's name.
- The same holds for whoever can read the file of a host credential (root on
  that host): they can also read the module's collection and settings and report
  false runs. They can do nothing else with it. To replace it, have the
  deployment make a new file and restart the server.

A problem that is still there at a later daily check is mailed once by
`rackbook-notify` (7.6).

### 8.6 systemd units

```ini
# /etc/systemd/system/rackbook-certs.service
[Unit]
Description=Rackbook: check certificates
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecCondition=/usr/local/bin/rackbook-certs due --config /etc/rackbook/certs.yml
ExecStartPre=-+/usr/local/bin/rackbook-certs collect --config /etc/rackbook/certs.yml
ExecStart=/usr/local/bin/rackbook-certs --config /etc/rackbook/certs.yml --once
# the token of the tokens page; on Rackbook's own host, the file of the host
# credential instead, the one the server reads with --module-secret-file (8.1):
# LoadCredential=rackbook-token:/etc/rackbook/certs-module.token
LoadCredential=rackbook-token:/etc/rackbook/credentials/certs-rackbook-token
StateDirectory=rackbook-certs
RuntimeDirectory=rackbook-certs
RuntimeDirectoryMode=0700
TimeoutStartSec=15min
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

# /etc/systemd/system/rackbook-certs.timer
[Timer]
OnCalendar=minutely
AccuracySec=1s

[Install]
WantedBy=timers.target
```

- `ExecCondition` ends the unit unless a check is due, so root reads files only
  for real runs, and "Check now" takes about a minute. An hourly timer also
  works.
- `+` runs the collector as root, outside the unit's sandbox. `-` lets the check
  go on when it fails: the run then reports that there is no output.
- Do not set `RuntimeDirectoryPreserve=`: with `DynamicUser` the directory would
  become a symlink, which the collector refuses.
- The unit fails until `rackbook.yml` has the module's entry, on purpose.

### 8.7 In the console

The module's page (**Modules**, then the module; administrators only) has the list
**Monitored certificates** above the settings.

- **The list.** A table with one row for each entry: the record, the state in a
  few words, the expiry date in the ledger (with the date the check read, when it
  is another one), the sources and **Details**. Every row is one line of the same
  height (two on a phone); text that does not fit is cut off and shown on hover.
  Where the page is too narrow for the record names, the sources are only in the
  opened row. An open row stays open on another page, and the list follows it
  when a new result moves it.
  What needs attention comes first. Search it by record, name or path, or pick a
  filter: all, needs attention, to hand over, not confirmed online, OK. Each
  filter shows its count. The list has pages, with the rows-per-page choice under
  it. **Details** opens a panel under the row: the full state and since when, the
  failure reason and notes, the actions that settle it, every source with its
  address, expiry and result, the certificate's names, issuer, serial number and
  fingerprint, and **Edit**, **Remove** and the ledger record.
- **Add certificate / Edit.** Choose the record, then files on the module's
  host, addresses to check online, or both. The host's allowed file patterns are
  shown. **Also check on this server** adds an online check of the file's name
  through `127.0.0.1`. Port, server name and connect address are under
  **Advanced**. **Save and check** saves the settings and asks for a check.
  Closing the dialog with unsaved input asks first.
- **Handover.** **Let the module update this record** shows what would change,
  then saves the record with `source` set to the module. **Accept this
  certificate** does the same for a certificate that only a person can confirm
  (a new self-signed one, other names, another issuer). It is refused when an
  address served the certificate with a chain that does not verify, and when
  the files and addresses show different certificates. When a site moves to a
  private CA, first set the issuer in its record by hand. Until the next check,
  a saved row says that it is waiting for it. **Hand over all that
  match** lists the changes and makes one commit for each record; it takes only
  records with a file or a `connect` address and no other record with the same
  names.
- **Removing.** **Remove** asks whether to return the record to manual. A file
  that no longer exists has **Remove this file** in its row's panel. Records the module
  keeps but no longer checks are listed under **No longer checked**.
- **Certificates without a record** lists the other files the collector found,
  with **Monitor** and **New record** (a filled-in form; nothing is created by
  itself).
- **Old results.** Results from before the last change of the settings are
  marked as such, and handover waits for the next check. If a refresh fails,
  the page keeps what it had loaded and says so.

With `write.mode: pr` every save opens a pull request, no check is requested,
and there is no bulk handover. While the settings form below has unsaved
changes, entries cannot be added, edited or removed.
