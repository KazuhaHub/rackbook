# Rackbook HTTP API

All endpoints return JSON (`Content-Type: application/json; charset=utf-8`)
except the export endpoints. Errors always have the shape
`{"error": "<code>", "message": "<human text>", ...}`.

## Identifiers

- **Record id**: the values of the collection's `key` fields, each escaped
  (`%` → `%25`, `/` → `%2F`) and joined with `/`. Example:
  `web-hostco-ashburn-va-us-dc/SSH`. In URL paths the whole id is one path
  segment, so clients pass it through `encodeURIComponent`. A collection
  without `key` uses `#<index>` (0-based position in the list).
- **Record hash**: first 16 hex chars of SHA-256 over the record's canonical
  JSON (keys sorted, no whitespace). Writes send the hash they started from.

## Read

### `GET /api/meta`

```json
{
  "title": "示例网络台账",
  "description": "…",
  "readOnly": false,
  "writeMode": "push",
  "user": {"id": "a@example.com", "email": "a@example.com", "name": "a",
           "role": "editor", "authMethod": "cloudflare-access",
           "canEdit": true, "canAdmin": false, "locale": "en-US"},
  "locale": "zh-CN",
  "defaultLocale": "zh-CN",
  "i18n": {"en-US": {"title": "Example network ledger", "description": "…"}},
  "alert": {"kind": "history_rewritten", "lastGood": "<40 hex>", "remote": "<40 hex>"},
  "collections": [
    {
      "name": "services",
      "title": "服务端口",
      "description": "…",
      "group": "",
      "i18n": {"en-US": {"title": "Services", "description": "…", "group": "…"}},
      "key": ["device", "service"],
      "label": "",
      "list": ["device", "service", "port", "exposure", "managed"],
      "facets": [
        {"field": "device", "match": "exact", "values": []},
        {"field": "exposure", "match": "contains", "values": ["公网", "Tailscale"]}
      ],
      "schema": { "…JSON Schema object…": true },
      "refs": [{"field": "device", "to": "devices", "toField": "name", "allow": ["all"]}],
      "backrefs": [{"collection": "addresses", "field": "device", "title": "地址",
                    "i18n": {"en-US": {"title": "Addresses"}}}],
      "notes": [{"title": "…", "text": "…", "i18n": {"en-US": {"title": "…"}}}],
      "count": 12,
      "expiryField": "",
      "revokedField": ""
    }
  ],
  "modules": [
    {"name": "entra", "collection": "credentials",
     "fields": ["kind", "expires", "kid"], "directPush": true}
  ]
}
```

`locale` is the console language for this request: the best match of the
`Accept-Language` header among `zh-CN`, `zh-TW` and `en-US` (`zh-HK`, `zh-Hant` →
`zh-TW`; `zh`, `zh-Hans` → `zh-CN`; any `en-*` → `en-US`), or `defaultLocale` when
nothing matches. `defaultLocale` is `i18n.default` of `rackbook.yml` (`zh-CN` when
unset). `user.locale` is the language the person saved with
`PUT /api/account/preferences`; it is absent until they choose one, and the console
prefers it over `locale`. The response carries `Vary: Accept-Language` and
`Cache-Control: no-store`.

`i18n` carries the configured text in the other languages as raw maps (`{<locale>: {key: text}}`),
so the console resolves by its current language and a language switch needs no new request. The
top level has `title` and `description`, a collection `title`, `description` and `group`, a note
`title`, and a back-reference entry `title` (from `backref_title`). A key is left out when it has no
translation, and the whole `i18n` is left out when there is none. `title`, `description`, `group`
stay the standard text, in `defaultLocale`. A language's text is its entry, else the standard
text. `schema` is the raw schema file, so `x-rackbook-i18n`, `x-rackbook-enum-icons` and `oneOf`
labels reach the console as written (see the README, "Ledger text in several languages"). The
check API's messages are not translated.

### `PUT /api/account/preferences`

`{"locale": "en-US"}` → `200 {"locale": "en-US"}`. The value is normalized the same
way as above (`zh-HK` is stored as `zh-TW`); `{"locale": ""}` clears the preference and
answers `200 {"locale": ""}`. It is stored per identity in `<state-dir>/preferences.json`
(memory only without `--state-dir`), so it follows the person across browsers.

- `400 invalid_locale` for a value that is not supported (nothing is stored), `400 bad_request`
  for a body without `locale`.
- `409 no_identity` when the server does not know who is calling (`--auth none` without
  `--editor`: everyone shares one anonymous identity, which gets no server-side preference;
  the console then keeps the choice in the browser).
- `403 forbidden` for API tokens, OAuth access tokens and MCPHub credentials.
- Same-origin and `Content-Type: application/json` are required, as for every write.
- It works with `--read-only`: that mode protects the ledger, and a preference is
  Rackbook's own state outside the data repository.
- Works in every login mode (`oidc`, passkey sessions, `cloudflare-access`, and `none`
  with `--editor`). The console calls it only for `oidc`, passkey and `cloudflare-access`:
  under `none` everyone shares one identity, so it keeps the choice in the browser.

- `user` is always present. `role` is `admin`, `editor` or `viewer` (the role
  after any scope narrowing, from `auth.roles` evaluated on this request).
  `authMethod` is `none`, `cloudflare-access`, `oidc`, `passkey`, `local` (a local account), `mcphub`, `oauth` or
  `token`. `canEdit` is `role` ≥ editor and the server is not read-only;
  `canAdmin` is `role` = admin. `auditor: true` appears only for a person (or the token or grant
  of a person) on `auth.auditors`: a capability next to the role, not part of it (an admin has no
  `auditor` unless listed; an auditor with no role has `role` = `viewer`, the floor). `canInfra: true`
  appears for an infra administrator or an infra auditor, and `canInfraWrite: true` only for an
  administrator when the infra editors are on; an infra auditor has `infraAuditor: true` instead (see Infra, below). `id` (lowercased identity), `email` and `name`
  are left out when unknown (auth `none` without `--editor`).
- `alert` is present only while the remote Git history was rewritten (see
  [design.md](design.md), section 3): writes return `503` until an
  administrator accepts it with `POST /api/admin/accept-remote`. It can also be
  `{"kind": "config_error", "message": "…"}` when `rackbook.yml` no longer
  loads (writes `503 config_error`, everyone is capped at viewer); a rewritten
  history takes precedence.
- `branding` is `{"name": string, "logo": bool}`: `branding.name` (empty when unset)
  and whether a custom logo is served at `/branding/logo`.
- `list` empty → the client shows all schema properties in order.
- `facets[].match`: `exact` (values = distinct field values, computed by
  the client when `values` is empty), `contains` (a record matches a value if
  the field contains it as a substring), `prefix`.
- `expiryField` and `revokedField`: the properties marked
  `x-rackbook: {expires: true}` and `{revoked: true}` in the collection's
  schema, or `""` ([modules.md](modules.md), section 1.1).
- `modules`: the `modules:` allow list of `rackbook.yml` (always an array,
  empty without one; token names are never shown).
- `refs`: this collection's fields that reference another collection.
- `backrefs`: `[{"collection": "addresses", "field": "device"}]` on
  `devices` — other collections whose field references this one.

### `GET /api/c/{collection}`

```json
{"records": [{"id": "…", "hash": "…", "data": {"device": "…", "service": "…"}}]}
```

Records in file order. No server-side paging or filtering.

### `GET /api/c/{collection}/{id}`

```json
{
  "id": "…", "hash": "…", "data": {…},
  "backrefs": {"addresses": [{"id": "…", "hash": "…", "data": {…}}], "services": […]}
}
```

`backrefs` includes, per back-referencing collection, the records whose
reference field equals this record's referenced field (for `services`, rows
with `device: all` are included too, because `all` is an allowed literal that
applies to every device). 404 `{"error":"not_found"}` if missing.

### `GET /api/check`

```json
{"ok": false, "errors": [
  {"collection": "services", "id": "x/SSH", "path": "/device", "rule": "ref",
   "message": "unknown devices.name \"x\""}
]}
```

`rule` ∈ `yaml`, `schema`, `unique`, `ref`, `same_set`, `config`.
`path` is a JSON pointer inside the record (may be empty).

Each error also carries `keyword` (what failed) and, for the keywords below,
`params` (the values its message is made of), so a client can word it in the
reader's language. `message` stays the English text and is the fallback: show
it for a keyword you do not know or when a param you need is missing.

```json
{"collection": "devices", "id": "gw", "path": "/ipv4_type", "rule": "schema",
 "message": "\"静态\" is not allowed; use code \"static\"",
 "keyword": "enum", "params": {"value": "静态", "use": "static"}}
```

| `keyword` | `params` |
|---|---|
| `type` | `want` (list of types), `got` |
| `required` | `missing` (field names; `path` is the object that lacks them) |
| `dependentRequired`, `dependencies` | `property`, `missing` |
| `enum` (also an enum written as `oneOf` of `const`s) | `allowed` (every code); for a field's own choices also `value`, and `use` instead of `allowed` when the value is one of the labels or a code in other letters (the code to write) |
| `const` | `want` |
| `format` | `value`, `format` |
| `pattern` | `value`, `pattern` |
| `minLength`, `maxLength`, `minItems`, `maxItems`, `minProperties`, `maxProperties` | `limit`, `got` |
| `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf` | `limit`, `value` (numbers) |
| `uniqueItems` | `first`, `second` (indexes of two equal items) |
| `additionalProperties` | `properties` (the fields that are not allowed) |
| `unique` | `fields`, `values`, `key` (true when the uniqueness is the collection's key) |
| `ref` | `value`, `target` (`collection.field`), and the rule's own text: `ruleMessage` (rackbook.yml `message`), `ruleMessageI18n` (`{locale: message}`) when set |
| `same_set` | `value`, `side` (`left`: in the collection but not in the file; `right`: the other way), `left` (`collection.field`), `right` (`file path`), `ruleMessage`, `ruleMessageI18n` |

Other schema keywords (`contains`, `propertyNames`, …) carry `keyword` without
`params`; a failed `not` or `false` schema, and `yaml`, `config` and `secret`
errors, carry neither. The same shape is
used wherever check errors appear: the `422 invalid` write error, the type
editor's plan (`invalid`, `dangling`, `other`) and the MCP tools.
### `GET /api/expiring?days=30[&collection=<name>…][&unknown=true]`

```json
{"today": "2026-11-18", "days": 30,
 "items": [
   {"collection": "credentials", "id": "tls-www", "label": "tls-www",
    "expires": "2026-11-10", "daysLeft": -8, "status": "expired", "source": ""}
 ]}
```

The records of collections with an `expires` mark that are expired or expire
within `days` (default 30, clamped to 0..3650; today is the UTC date; today
counts as `expiring`, 0 days left). `collection` can repeat to limit the
listing. Empty or missing dates and records with a non-empty `revoked` field
are left out; with `unknown=true`, records whose date is not a date (for
example `待补`) are listed too, with `status: "unknown"` and `daysLeft: null`.
`label` is the collection's label field, else the id; `source` is `""` for a
record entered by hand. Sorted by `daysLeft`, unknown last. `400 bad_request`
for a `days` that is not a whole number, `404 not_found` for an unknown
collection. Needs read access; API tokens may call it.

### `GET /api/history?limit=20[&collection=c[&id=<record id>]]`

```json
{"commits": [{"hash": "abc1234", "author": "a", "email": "a@example.com",
  "date": "2026-11-17T12:00:00Z", "subject": "ledger(services): edit x/SSH"}]}
```

`collection` limits to commits touching that collection's file. With `id` too
(needs `collection`, else 400) the list is that record's history: the commits
carrying the trailer `Record: <collection>/<id>`, falling back to the
collection file's history when none does. Empty list when the data directory
is not a Git checkout.

### Record history, restore and deleted records

Described in the README, section *Record history, restore and deleted records*:
`GET /api/c/{collection}/{id}/history`, `GET /api/c/{collection}/{id}/history/{commit}`,
`POST /api/c/{collection}/{id}/restore` (`{"commit", "hash", "confirm_not_secret"}`; `409 restore_needs_edit`
carries the old content) and `GET /api/c/{collection}/deleted`. Reading is open to every role; restoring has the
gates of `PUT`.

## Write

All writes: `403 {"error":"read_only"}` in read-only mode and
`403 {"error":"forbidden"}` when the caller's role may not do it (creating and
editing need `editor`, deleting needs `editor`); any request from an
identity without a role gets `403 {"error":"no_role"}`; `422 {"error":"secret_detected","findings":[…]}` when a value looks like a secret (see below); `422 {"error":"invalid","errors":[…check errors…]}` when the result
would not validate (errors as in `/api/check`, limited to the ones the write
introduced); `409 {"error":"conflict","current":{id,hash,data}|null}` when the
record changed since `hash` (or a record with the new id already exists, or
it was deleted); `415 {"error":"unsupported_media_type"}` when POST/PUT is not
`application/json`; `403 {"error":"cross_site"}` for cross-site requests;
`503 {"error":"history_rewritten","lastGood":"…","remote":"…"}` while the
remote's history is rewritten (full commit hashes; see `alert` above);
`503 {"error":"repo_dirty"|"repo_diverged"}` when the server's clone has local
changes or unpushed commits (an administrator must fix the clone). Other
failures are `500 {"error":"internal","message":"…","requestId":"…"}`; the
details are only in the server log. Success responses carry `commit` (short hash, or `""` when
the server runs without Git; the pull request URL with `"pullRequest": true`
in pr mode and for writes by API tokens). `503 {"error":"pull_request_unavailable"}`
when a write must be a pull request but the server has no remote or no
`RACKBOOK_GITHUB_TOKEN`. With an API token (`Authorization: Bearer rbk_…`),
`403 forbidden` also means the token's collections/actions do not allow it.

### `POST /api/c/{collection}`

Body `{"data": {…}}` → `201 {"id","hash","data","commit"}`.

### `PUT /api/c/{collection}/{id}`

Body `{"data": {…}, "hash": "<base hash>"}` → `200 {"id","hash","data","commit"}`.
Changing key fields changes the id (rename).

### `DELETE /api/c/{collection}/{id}?hash=<base hash>`

→ `200 {"commit": "…"}`.

Writes with a token listed under `modules:` in `rackbook.yml` follow the
module rules ([modules.md](modules.md), section 2.3): `403 forbidden` for a
write to another collection, any delete, a create whose `source` is not the
module's name, an update of a record whose `source` is not the module's name,
and an update that changes a field outside the module's `fields`. The commit
carries the trailer `Source: <module>`.

### `POST /api/admin/accept-remote`

Admin only (`403 forbidden` otherwise). Body `{"commit": "<hash>"}`, the
current tip of the remote branch as shown in `alert.remote` (at least 7 hex
characters) → `200 {"ok": true, "lastGood": "<full hash>"}`. The server moves
its clone to that commit and records it as the new base, which clears `alert`.
`409 {"error":"no_alert"}` when no rewrite is active, `409 not_remote_tip` when
the commit is not the tip after a fresh fetch, `409 local_commits` when the
clone has commits that exist nowhere else, `400` without a commit, `503
repo_dirty` if the clone has local changes, `403 read_only` in `--read-only`
mode. A refused request changes nothing.

### API tokens (admin)

Admin only, and never with a token (`403 forbidden`); `404` unless token support
is on (it is in `rackbook serve`).

- `GET /api/admin/tokens` → `{"tokens": [{name, prefix, scope, collections?, actions?, writeMode?, createdBy, created, expires?, revoked?, status: active|revoked|expired, lastUsed?, creatorRole, creatorAuditor?, module?, warnings: [creator_no_role|limited_by_creator|push_needs_admin]}], "mcpUrl"}`; `module` names the module (rackbook.yml `modules:`) that uses the token. `creatorAuditor: true` says the creator is on `auth.auditors` now; the token then carries the capability (`user.auditor` in its `/api/meta`) for as long as that holds, but it cannot reach the activity or audit routes (it is limited to the paths below).
- `POST /api/admin/tokens` `{"name", "scope": "read"|"write", "collections": [], "actions": ["create","update","delete"], "writeMode": ""|"pr"|"push", "expiresDays": 0}` → `201 {"token", "secret", "snippet", "claudeCode", "commit", "pullRequest"}`. The secret is shown only here. `400` for invalid input, `409 exists` for a taken name, `422 refused` for the token name of a module that is served by a host credential (below). `403 creator_role_from_claims` when the creator's role for this token (viewer for `read`, editor for `write`, admin for `write_mode: push`) comes only from `group:` or `app-role:` entries: a token is evaluated for its creator by identity alone (an exact entry, `*@domain`, `oidc:<sub>`, `*`), without the claims of their sign-in, so it would have no role or less than it says. `oauth:` and `mcphub:` entries never match a creator. A token made by a local account records `created_via: local` in `tokens.yml` and is evaluated as that local identity (`local:<username>` entries); it stops working at once while the account is disabled, removed, reset or not yet set up (`creator_no_role` in the list), and works again if the account does. An existing token whose creator loses the identity entry stops working (`creator_no_role` in the list), like any role loss.
- `DELETE /api/admin/tokens/{name}` → `200 {"ok", "commit"}`; `404` for an unknown name.

Bearer tokens are accepted on `/mcp`, `/api/c/…`, `/api/meta`, `/api/check`, `/api/history`, `/api/expiring`, `/api/modules/…` (only the calls of the modules panel below), `/export.*` and `/llms*` (`403 forbidden` on any other path); `401
invalid_token` (expired, revoked or unknown) and `429 rate_limited` with
`Retry-After` after repeated failures from one address.

The host credential of a `certs` module (`serve --module-secret-file`, [modules.md](modules.md) 8.1) is sent the same
way and counts as a token, with a smaller reach: `/api/c/<its collection>…` and `/api/modules/<its name>/…` only
(`403 forbidden` elsewhere, `/mcp` included), update as the only write, and `401 invalid_token` while `rackbook.yml` has
no `certs` module of that name. In the answer for one record, `backrefs` lists only records of its own collection for it;
the other collections are empty.

### Roles (admin)

The role editor of the console (Users → Roles). Administrators on a console session only: `403 forbidden` for
everyone else (an auditor or an editor included) and for any credential: an API token (the token layer reaches only
the paths listed above, and the handler refuses a token identity too), and an OAuth or MCPHub access token.
`POST` is subject to the usual write gates: `403 cross_site` for a cross-site request, `415` for a body that is not
JSON, `403 read_only` in `--read-only` mode (the preview works there; it writes nothing). A change is a commit to
`rackbook.yml` through the normal write path (the `Edited-by` and `Edited-via` trailers, the audit `commit` event),
or, with `write.mode: pr`, a pull request. Design: `docs/design-audit.md`, section 4.

- `GET /api/admin/roles` → `{version, loads, problem?, explicit, roles: {admin, editor, viewer}, auditors, file,
  writeMode: "push"|"pr", readOnly, sso, authMode, editors, infra, infraClaims?, local, you}`. Each list is `[{value, kind, notes}]`: `kind` is
  `identity`, `domain` (`*@domain`), `any` (`*`), `group`, `app-role`, `oidc`, `mcphub`, `oauth` or `local`
  (`""` for an entry that does not parse); `notes` are `{level: "error"|"warning", code, message, also?}`: the
  codes are `empty`, `too_long`, `control_chars`, `format_chars` (zero-width, bidi and other Unicode format characters, line and paragraph separators, C1 controls), `invalid` (the parser's message), `wildcard_admin`, `wildcard_editor` (for `*`, `*@domain`, `mcphub:*`, `oauth:<alias>:*`), `no_sso`,
  `unknown_issuer`, `no_mcphub`, `local_unavailable` (local accounts are not available here), `local_no_account` (no account has that name), `local_inactive` (the account is disabled or removed), `also_in` (`also` names the other list), `duplicate`.
  `version` is a hash of the four lists (not of the file: an unrelated change of `rackbook.yml` leaves it as it
  was), `loads` is false when the latest `rackbook.yml` does not load (the lists are then those of the last file
  that did, `problem` says why, and nothing can be saved), `explicit` is false when there is no `auth.roles` block,
  `local` is `{available, accounts: [{username, name?, state}]}`: whether the account store is open (`--auth login` with a state key) and the accounts, by username, so that a `local:` entry can be offered by name (`state` is `invited`, `active`, `restricted`, `passkey_only`, `reset_pending`, `disabled` or `removed`; nothing of an account's credentials is ever in it). The last-admin rule counts a `local:` admin entry only while it names an account that is not disabled or removed (`local:*`: while some account is not), and an edit that would leave no admin entry through which anyone can sign in is `422 last_admin`; an admin list that has none already is not refused for an edit that does not take one away. `sso` is true when `auth.mode` is `oidc`, `authMode` is how the server authenticates (`none` = nobody signs in, so anyone who reaches the console is an admin), `editors` the legacy `auth.editors` list (read as editors, never changed here), `infra` says `/infra` is on (its administrators and auditors are set
  by deployment flags, never here; with `--infra-dir` they are the `admin` list and `auditors` returned here, so `infraOneList: true` is sent and the lists' entries must be exact), `infraClaims?` is `{admins?, auditors?, claimsAbsolute}` (seconds): the one `group:<id>` or `app-role:<value>`
  entry that `--infra-admins` and `--infra-auditors` each name, as the flag has it (absent when neither names one; the
  console shows it in the note about `/infra`), `you` is the caller's own `{role, auditor, roleFrom, auditorFrom, byIdentity,
  auditorByIdentity}` (`roleFrom` is a list of `identity`, `group` and `app-role`; `byIdentity` is the role that
  remains when only entries that name the caller count).
- `POST /api/admin/roles/preview` `{version, roles: {admin, editor, viewer}, auditors}` (all four lists are
  required, complete, `[]` for none; entries are trimmed) → `{version, changed, file, diff, subject, entries,
  warnings: [{list, entry, note}], you: {now, after}, pullRequest, readOnly, refusal?}`. `diff` is the unified
  diff of `rackbook.yml` that saving would make (made with `yamledit`: comments, key order and layout are kept; empty
  when nothing changes or an entry is invalid), `subject` the default commit subject, `entries` the new lists
  described as above, `you.now` and `you.after` the caller's capability before and after, evaluated on their own
  session (identity and the claims of the sign-in), `pullRequest` whether a save would open a pull request.
  `warnings` are the notes of the added entries, plus `never_seen` (an added identity or `*@domain` entry that
  nobody in `audit/identities.json` matches). A change a save would refuse is answered `200` with `refusal:
  {code, message, entries?}` so that the page can show everything; `409 conflict` (stale `version`),
  `409 config_degraded`, `400 bad_request` and `422 unsupported` are errors, as below.
- `POST /api/admin/roles` `{version, roles, auditors, message?}` → `200 {changed, commit, pullRequest, subject, file,
  version, roles, auditors}`; in pull request mode `{changed, pullRequest: true, pullRequestUrl, subject, file}`
  and nothing changes until it is merged. `message` replaces the default subject (`roles: admin +a@x, editor -b@x`)
  (one line, at most 200 characters). Nothing is written when nothing changes (`changed: false`). Refusals, each
  with `error` and `message`:

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | a list is missing or null, an unknown key, `version` missing, invalid JSON |
| 409 | `conflict` | the lists changed since `version`; `current: {version, roles, auditors}` (described entries) |
| 409 | `config_degraded` | the latest `rackbook.yml` does not load (`problem`). In a deployment with the viewer cap on a broken config the admin gate answers first |
| 422 | `invalid_entries` | an entry the parser of `rackbook check` refuses, an empty one, one with a control character or over 256 bytes, or more than 1000 entries; `entries` describes each |
| 422 | `last_admin` | no `admin` entry would remain |
| 422 | `self_lockout` | the caller would no longer be an admin after the change |
| 422 | `self_lockout_claims` | the caller would be an admin only through `group:` or `app-role:` entries (an entry that names them is required: an exact identity, `*@domain`, `oidc:` or `*`) |
| 422 | `no_roles_block` | `rackbook.yml` has no `auth.roles` |
| 422 | `unsupported` | the layout of a list cannot be edited in place (a flow list over several lines, an alias, a non-string item); `message` names it |
| 422 | `secret_detected` | the secret scan blocks a value; also a `refusal` of the preview |
| 403 | `read_only`, `forbidden`, `cross_site` | the gates above |
| 503 | `config_error`, `repo_dirty`, `repo_diverged`, `pull_request_unavailable` | the write path, as for records |

## Sign-in & security (`/api/admin/signin`)

The page of the console where administrators change how people sign in (design:
`docs/design-local-accounts.md`, section 9). It edits the non-secret `auth.*` keys of `rackbook.yml` (and one entry of
`auth.mcp.direct_push`, see `mcp.admins_direct` below) as one commit through the
normal write path, like the role editor (`yamledit`: comments, key order and layout stay; the `Edited-by` and `Edited-via`
trailers; the audit `commit` event; or, with `write.mode: pr`, a pull request), and the two secrets, which are write-only and
stored in `<state-dir>/secrets.enc`, never in Git. Who may reach it: an administrator signed in on the console. An API token, an
OAuth or MCPHub access token, a viewer, an editor and an auditor who is not an administrator get `403 forbidden`. `POST` is subject
to the usual write gates (`403 cross_site`, `415`, `403 read_only` for a save in `--read-only` mode; the preview works there).

- `GET /api/admin/signin` → `{version, loads, problem?, file, settings, defaults, bounds, writeMode, readOnly, authMode,
  auditAvailable, trustedIssuers, mcp, oidcWarning, has_captcha_secret, has_oidc_client_secret, secrets, local, sso, pins, banners}`.
  `settings` are the values in force (every default filled in), shaped like the keys of `rackbook.yml` under `auth`:
  `login: {mode, sso_only}`, `local: {passwordless, password_min_length, invite_ttl, reset_ttl, reauth_window}`,
  `captcha: {enabled, provider, site_key, login, links, trigger, threshold}`, `throttle: {max, window}`, `lock: {enabled, duration,
  scope}`, `nist_cap`, `twofa_limits: {totp_per_day, passkey_path_per_hour}` and `oidc: {issuer, client_id, scopes, identity_claim,
  identity, name_claim, label, allowed_tenants}` (`identity` is `claim` or `subject`), and `mcp: {admins_direct}`. Durations are `90m`, `24h`, `72h`. `defaults`
  has the same shape, `bounds` maps a key (`throttle.max`) to `{min, max}` (durations in seconds). `version` is a hash of `settings`
  (not of the file: an unrelated change of `rackbook.yml` leaves it as it was). `loads` is false when the latest `rackbook.yml` does not
  load: the settings are then those of the last good file and nothing can be saved. **Secrets**: only `has_captcha_secret` and
  `has_oidc_client_secret` (whether one is in use) and `secrets: {available, captcha: {source, editable, bound, providers}, oidc: {...}}` (`providers`: the token providers that have a stored CAPTCHA secret, names only);
  `source` is `env` (set by the deployment: no *Change*, no *Clear*), `console` or `none`; `available` is false without the state key
  and `--state-dir` (a secret can then only come from the environment); `bound` (the client secret) says the stored one belongs to the
  issuer and client id now in force. A secret value is in no answer. `local: {available, adminExists}` (the account store is open;
  an active local administrator with a password and a second factor exists). `sso: {configured, active, problem?, source?}`
  (`problem`: `oidc_secret_binding`, `oidc_pin_mismatch`, `oidc_secret_missing` or `oidc_invalid`; `active` means configured and enabled,
  never "healthy"). `pins: {pinned, issuer?, clientId?, issuerValue?, clientIdValue?}`: `RACKBOOK_OIDC_ISSUER` and
  `RACKBOOK_OIDC_CLIENT_ID`, which fix the provider (the console does not edit them). `trustedIssuers` lists
  `auth.mcp.trusted_issuers` (`issuer`, `alias`, `kind`, `audience`, `introspection`), read-only. `banners` are `[{code, kind}]`:
  the `settings_problem` codes that hold now (`sso_only_without_local_admin`, `oidc_secret_binding`, `oidc_pin_mismatch`),
  `captcha_outage` and `audit_unavailable`.
  **The MCP switch.** `settings.mcp.admins_direct` is true when `auth.mcp.direct_push` has exactly the entry
  `{roles: [admin], collections: ["*"]}`: what admins create and update through MCP, from an AI client they signed in to, is then committed straight to the branch
  (API tokens keep their own write mode)
  (deletes are always pull requests; with `write.mode: pr` every write is one, so the switch has no effect). Saving `true`
  adds that entry, `false` removes it and nothing else (the `direct_push` key goes when the entry was all it held); comments
  and other lines stay. `mcp: {enabled, otherDirectPush}` in the answer says whether `/mcp` accepts OAuth access tokens
  (`auth.mcp.builtin_issuer` or `trusted_issuers`) and lists the other entries as `{users, roles, collections}`: they are
  written by hand, the console never changes them, and they apply whether the switch is on or off.

**Recovery from a broken single sign-on configuration.** Saving the sign-in settings (and starting a test sign-in) from a single sign-on session needs a recent sign-in at the provider (design 6), so it needs a working live provider. If the provider is misconfigured or down, an administrator cannot save through an SSO session: sign in as a **local administrator** (`/auth/login?local=1`; a local session re-authenticates with its own password and second factor), or edit `auth.oidc` in `rackbook.yml` directly (a commit to the data repository, which the server reads on its next pull), and use `rackbook accounts recover <username> --grant-admin` if no local administrator exists.

- `GET /api/admin/signin/banners` → `{banners}`: the same list, for the banner the console shows to administrators.
- `POST /api/admin/signin/preview` `{version, settings?, secrets?, message?}` → `200 {version, changed, file, diff, subject, changes:
  [{path, area, from, to}], areas, notes: [{code, message}], secrets: [{name, action}], repoints, fingerprint, pullRequest, readOnly,
  refusal?}`. `settings` may leave keys out (they keep their value). `secrets` is `{set: {captcha_secret?, oidc_client_secret?},
  clear: [name]}`: a blank value keeps what is stored (design 9.3: "empty means keep"), `clear` removes. `diff` is the unified diff
  of `rackbook.yml` that saving would make, `changes` the keys that change (none of them holds a secret), `areas` the audit areas
  (`security`, `captcha`, `lockout`, `sso`, `mcp`), `notes` the warnings that are not refusals (`sso_sessions_end`: everyone signed in through
  SSO will be signed out, `sso_untested`, `identity_claim`), `repoints` whether the issuer, client id or identity claim change,
  `fingerprint` names the SSO settings (it holds nothing of a secret), `tested` says the caller has passed a test sign-in with these settings and the client
  secret the save would leave in force (a test made with the secret in use does not vouch for a typed one, and the reverse; the pairing is kept on the server), `secrets` what the save does with secrets (names only). A change a save
  would refuse is answered `200` with `refusal: {code, message, field?, fields?}` so that the page can show everything.
- `POST /api/admin/signin` `{version, settings?, secrets?, message?}` → `200 {changed, commit, pullRequest, subject, file, version,
  settings, secrets, has_captcha_secret, has_oidc_client_secret}`; in pull request mode `{changed, pullRequest: true, pullRequestUrl,
  ...}` and nothing changes until it is merged. Needs a recent authentication (`403 reauth_required`; a person from single sign-on signs in at the provider again). Order: the CAPTCHA
  secret, then `rackbook.yml`, then the client secret, bound to the issuer and client id the file now holds (removing single sign-on
  takes it with it). Events: `settings_changed` once per area, after the commit (`identity`, `method`, `addr`, `area`, `detail`: `auth.<key>: old → new`;
  none for a pull request: it is not in force until merged, and the pull that brings it writes the event with `cause: config`),
  `settings_secret_set` and `settings_secret_cleared` (`detail: ["name:captcha_secret:turnstile"]`: the CAPTCHA secret of a token provider
  is stored per provider, for the provider the save leaves live, and used only while that provider is live; the page's `captcha_secret` means that one).
  If the file landed and the client secret could not be stored the answer is `500 secret_failed` with `committed: true`; both that and
  `503 audit_unavailable` (`committed: true`) carry `secrets_stored`: the names of the secrets whose change was made (the client secret is stored
  whether or not the event could be written). `secrets.clear` takes `captcha_secret` (every stored CAPTCHA secret), `captcha_secret:<provider>` (one) and `oidc_client_secret`. Refusals, each with `error` and `message`:

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | an unknown key, a secret that is too long or has control characters, `version` missing, invalid JSON |
| 409 | `conflict` | the settings changed since `version`; `current: {version, settings}` |
| 409 | `config_degraded` | the latest `rackbook.yml` does not load (`problem`) |
| 403 | `reauth_required` | a local session whose last full authentication is older than `auth.local.reauth_window` (`reauth`: the page) |
| 422 | `invalid_settings` | a value outside its bounds or not one of the choices, a bad duration or site key, an issuer that is not https, one of issuer and client id without the other, or `rackbook.yml`'s loader refuses the result; `field`, `fields: [{field, message}]` |
| 422 | `sso_only_no_local_admin` | `sso_only` turned on with no active local administrator who has a password and a second factor |
| 422 | `no_local_admin` | `login.mode: local_only`, or single sign-on removed, with no local administrator |
| 422 | `sso_test_required` | who may sign in through SSO changes (issuer, client id, claims, scopes, tenants) or a new client secret is set, there is no local administrator, and no test sign-in with these settings and that client secret has succeeded as an administrator |
| 422 | `captcha_secret_required` | a token provider enabled or switched to (or its secret cleared) with no secret stored for that provider, in the environment or in the save |
| 422 | `oidc_secret_required` | the issuer or client id changed with no new client secret in the same save; or the client secret cleared while SSO is on; or SSO has none |
| 422 | `pinned_by_deployment` | the issuer or client id changed while `RACKBOOK_OIDC_ISSUER` / `RACKBOOK_OIDC_CLIENT_ID` pin them |
| 422 | `secret_from_environment` | a secret set or cleared that the environment provides |
| 422 | `secrets_unavailable` | a secret set or cleared with no state key |
| 422 | `pr_mode_repoint` | the issuer or client id changed in pull request mode |
| 422 | `mcp_disabled` | `mcp.admins_direct` changed while no OAuth issuer is configured for MCP (no `auth.mcp.builtin_issuer` or `trusted_issuers`) |
| 422 | `unknown_secret` | a secret name other than `captcha_secret` and `oidc_client_secret` |
| 422 | `unsupported` | the layout of `rackbook.yml` cannot be edited in place (a flow list inside a flow mapping, an alias, a block scalar); `message` names it |
| 422 | `secret_detected` | the secret scan blocks a value |
| 503 | `audit_unavailable` | the audit log cannot be written; with `committed: true` when the settings were saved and only their event is missing |
| 403 | `read_only`, `forbidden`, `cross_site` | the gates above |
| 503 | `config_error`, `repo_dirty`, `repo_diverged`, `pull_request_unavailable` | the write path, as for records |

- `POST /api/admin/signin/sso/test` `{settings?: {oidc}, secret?}` → `200 {id, url, fingerprint, expires}`. Prepares a **test sign-in**
  of the SSO settings as the page has them, saved or not; the browser then goes to `url` (`/auth/oidc/test/start?id=<id>`), signs in at the
  provider, and comes back to the console at `/admin/signin/sso?sso_test=<id>`. Needs a recent authentication. `secret` is the client secret
  typed for the test; without it the secret in use is taken, but only when the issuer and client id are the ones it is for (a secret is never
  sent to another provider): `422 oidc_secret_required`. A test works while SSO is off (that is what it is for). The provider's connections (a test's and the live
  login's) refuse link-local and cloud metadata addresses, checked when the connection is made; private, loopback and CGNAT addresses and the
  environment's proxy are fine. `422 invalid_settings` for settings that cannot be a provider, `429` for more than
  eight tests at once. A test lives ten minutes, in memory.
- `GET /api/admin/signin/sso/test/{id}` → `{id, state: "pending"|"ok"|"failed", reason?, identity?, name?, role?, admin, fingerprint,
  expires}`. Only the administrator who made the test can read it (`404` for anyone else). `reason`: `session` (not signed in as the
  same administrator), `idp_unavailable`, `idp_error` (the provider or the exchange refused), `claims`, `tenant`. The test ends in this
  result and never in a session: it issues no cookie, writes no `login` event and changes nothing live, whether it succeeds or fails.
- `GET /auth/oidc/test/start?id=<id>` — the browser's way into a test; it redirects to the provider only for the signed-in administrator who
  made the test, and back to the console with the reason otherwise (`error=expired` for an unknown or finished test).

## Local accounts: Users and My account (`/api/admin/accounts`, `/api/account/local`)

The screens of the console for local accounts (design: `docs/design-local-accounts.md`, sections 5 and 12). Both are served only when the
server has local accounts (a state key); without one `GET /api/admin/accounts` answers `{available: false, accounts: []}` and every other
call `404 local_unavailable`. A refusal is `{error, message, ...}`; the console words the stable `error` code in the person's language and
never shows `message`.

### Users: `/api/admin/accounts` (administrators)

Who may call: an administrator signed in on the console, on a person's session. An API token, an OAuth or MCPHub access token, a viewer, an
editor, an auditor and a person with no role get `403 forbidden`. Every change is a `POST` and needs, besides the usual gates (`403
cross_site`, `415`), a **recent authentication**: `403 reauth_required` with `reauth`, the page to go to (a local account is sent to
`/auth/local/reauth?return=…`; a person who signed in through single sign-on is sent to `/auth/oidc/start?return=…` to sign in at the provider
again, because their last sign-in must be within `auth.local.reauth_window`; the same gate now applies to saving roles, saving the sign-in settings, starting a test sign-in and creating an API token). Every change **fails closed** with `503 audit_unavailable` while the
audit log cannot be written (every `POST` of this section). The operations are the commands of `rackbook accounts` run by the same code, with the administrator as the
actor of their audit events (`identity`, `method` `local` or `oidc`, `addr`, `target: local:<username>`, a `change:<id>` detail), so
a console operation and the command line give the same account.

- `GET /api/admin/accounts` → `{available, accounts, evidence, sso, ssoOnly, canAssignRole, inviteTtl, resetTtl, minLength, revoker,
  auditUp, readOnly, self?}`. Each account: `{username, name, state, role, roleEntry, created, createdBy, lastLogin?: {time, addr},
  hasPassword, totp, passkeys, locked, lockedUntil?, totpLocked, pending?: {kind, scope?, expires, expired, issued, held, heldUntil?, by},
  revocations: {tokens, grants, all?}, notices, self}`. `state` is `invited`, `active`, `restricted`, `passkey_only`, `reset_pending`, `disabled`
  or `removed`; `role` is what `auth.roles` gives `local:<username>` (or `local:*`) whatever the state, `roleEntry` says an entry names the
  account itself; `totp` and `passkeys` say which second factors exist (a count, never their material); `revocations` are the API token names and
  OAuth grant ids still to be revoked (`all`: "everything the account owns when it is applied", 5.11); `evidence` is the names of the files a start
  set aside. Nothing in it is a password, a hash, a seed, a key or a link.
- `POST /api/admin/accounts` `{username, name?, role?}` → `201 {ok, link, account, role?}`: an invite (5.1). `username` matches
  `^[a-z][a-z0-9._-]{0,31}$` and has never been used (`409 username_used`; a removed name stays used). `role` (`admin`, `editor`, `viewer`) is saved as
  `local:<username>` through the role editor's write path (its refusals apply); if that fails the invite stands and `role` is `{role, assigned:
  false, error}`, and Users shows "no role" with *Assign*. `link` is `{username, kind, scope?, url, expires}`: **shown once**, here and nowhere
  else; the list never holds it, the audit log never records it, the server never logs it, and the answer is `Cache-Control: no-store`. Event `account_invited`.
- `POST /api/admin/accounts/{username}/{action}`, with `{}` or the body the action takes:
  - `reset` `{scope}` (`password`, `second_factor`, `all`) → `{ok, link, revoked?, account}`. The account is `reset_pending` (no role), its sessions end, its API tokens and
    OAuth grants are revoked (5.11), a link is made. Not on yourself (`409 not_yourself`); refused for a disabled or removed account (`409 bad_state`); an
    invited account gets a new invite. Event `account_reset_issued` (`code: <scope>`, `detail: expires, tokens, grants`).
  - `disable` → `{ok, revoked?, account}` (`account_disabled`), `enable` (`account_enabled`, refused with `409 revocations_pending` while revocations are
    pending), `remove` (`account_removed`: credentials deleted, a tombstone stays), `unlock` (`account_unlocked`: locks and counters cleared, `restricted` and
    `passkey_only` lifted), `end-sessions` (`sessions_ended`, `reason: admin`). `disable`, `remove` and `reset` are refused on yourself (`409
    not_yourself`) and on the last active local administrator while local accounts are the only way in as an administrator, that is while `sso_only` is in force or
    single sign-on is not available (`409 last_local_admin`).
  - `revocations` → `{ok, revoked: {tokens, grants, pending}, account}` carries out the pending revocations now (they are also retried every minute and at start);
    `409 no_revoker` when the server cannot revoke at the moment, `503 revocations_failed` when they could not be carried out (`revoked.pending: true`).
  - `role` `{role}` → `{ok, role}` gives an account that has no entry in `auth.roles` its role, through the role editor's write path (`404 no_such_account` for a name that is not an existing local account; `409 has_role` when an entry exists: the
    role editor owns changes; `403 read_only`; the role editor's refusals by their code, such as `last_admin`).

  `revoked` is `{tokens, grants, pending}`: how many were revoked now, and whether some are still pending. A refusal can carry `account` (the row after the attempt).

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request`, `bad_username`, `bad_scope`, `bad_role` | invalid JSON or an unknown key; a username, scope or role that is not one |
| 403 | `forbidden`, `cross_site`, `reauth_required`, `read_only` | the gates above (`read_only`: only for `role`) |
| 404 | `no_such_account`, `local_unavailable`, `not_found` | no such account; no local accounts here; no such action |
| 409 | `username_used`, `bad_state`, `not_yourself`, `last_local_admin`, `revocations_pending`, `no_revoker`, `has_role` | as above |
| 503 | `audit_unavailable`, `revocations_failed` | the audit log cannot be written; the revocations could not be made |

### My account: `/api/account/local` (a local account)

The signed-in local account's own, nobody else's: the account is the one the session names, and no request names another (an unknown key is `400`). A person
from single sign-on gets `403 local_only`, an API token or an OAuth or MCPHub access token `403 forbidden`. Every call that changes something needs a recent authentication
(`403 reauth_required`, as above), except `notices/seen`, which only records that the holder read what administrators did and needs none (reading is free). **Which calls answer `503
audit_unavailable`:** the ones that write the account store, since they are audited first and fail closed: `password`, `totp/finish`, `DELETE totp`, `passkeys/finish`, `PUT` and `DELETE`
`passkeys/{id}`, `sessions/end` and `notices/seen`. `totp/begin` and `passkeys/begin` write nothing (a sealed token, a ceremony) and do not. The writer checks, inside the change, that the
calling session is still the account's current one: a session that was ended meanwhile (sign out everywhere, an administrator's *End sessions*, a password change) gets `401 login_required`
and nothing is changed or issued. A password change, a replaced or removed factor and *Sign out everywhere* renew the account's session id and secret, which ends **every** session of the account; the
browser that made the change is given a session again with the time of the authentication **and the start** of the one it replaces (the absolute lifetime does not begin again, and no sign-in is recorded), but only if the
sessions were not ended in between; if they were, the change **was made** and the answer is `200 {ok: true, signed_out: true}` with the cookie cleared (the console says so and goes to the sign-in), never an error. Every change of the holder's own that ends the sessions, *Sign out everywhere* included, keeps of the account's known networks (`good_buckets`) **only the network of the request, and only if it is already known** (a restricted account signs in only from a known network, so the holder keeps the one they are on); it never adds one and forgets the rest, so a network somebody else made known does not outlive the holder's change. An administrator's, the command line's, a reset's and a disable's end of the sessions forgets them all. The last passkey of a restricted account is refused (`409 last_factor`) while the request's network is not known. A `password` change and a `totp/finish` are refused with `409 unknown_network_locks_out` while the account is `restricted` or `passkey_only` (the state its failures lead to), has no passkey and the request's network is not known: they would forget every known network and lock the holder out. *Sign out everywhere* is never refused; `GET /api/account/local` has `signOutLocksOut`, true in exactly that situation, and the console warns before it is confirmed (afterwards only a passkey or an administrator's *Unlock* signs the account in).

- `GET /api/account/local` → `{username, name, state, created, hasPassword, totp?, passkeys: [{id, name, added, backupEligible}], maxPasskeys, minLength, lastLogin?,
  lastSecondFactorFailure?, session: {issued, authAt, factor, recent, windowSeconds}, warnings, notices: [{time, kind, by}], tokens, grants, revocations}`.
  `totp` is when the authenticator was added; a TOTP seed, a passkey's key and a password hash are never returned, now or after enrolment. `warnings` are codes:
  `second_factor_failed`, `restricted`, `passkey_only`, `one_factor`. `tokens` and `grants` are what *Sign out everywhere* can also revoke (names and ids).
  Sessions are stateless cookies, so only this session is described.
- `POST /api/account/local/password` `{password}`: a new password under the rules of 4.2. `422 password_rules` with `rule` (`too_short`, `too_long`, `common`, `weak`,
  `contains_username`, `contains_host`) and `min`. Event `password_changed`.
- `POST /api/account/local/totp/begin` → `{enrol, secret, uri}` (the seed is shown here, once); `POST …/totp/finish` `{enrol, code}` confirms it and replaces the
  authenticator (`422 bad_code`); `DELETE …/totp` removes it. Events `factor_added` / `factor_removed` (`code: totp`).
- `POST /api/account/local/passkeys/begin` → `{ceremony, options}`; `POST …/passkeys/finish` `{ceremony, credential, name?}` (`422 passkey_failed`, `409 too_many_passkeys`,
  `409 passkey_used`); `PUT …/passkeys/{id}` `{name}` renames (`factor_renamed`); `DELETE …/passkeys/{id}` removes (`factor_removed`, `detail: name, credential:<id>`).
- **The last working second factor is never removed**: `409 last_factor` (the second factor is mandatory, design 2.2). Working, not only present: in `passkey_only` the last passkey stays even with an authenticator beside it. A passkey's name has control characters, zero-width and bidi characters dropped and is cut at 60 characters.
- `POST /api/account/local/sessions/end` `{revoke?}` → `{ok, revoked?}`: *Sign out everywhere*. With `revoke` the account's API tokens and OAuth grants are revoked as well (5.11,
  `pending_revocations`). Event `sessions_ended` (`reason: self`, `detail: tokens, grants`). The cookie is cleared.
- `POST /api/account/local/notices/seen` `{upTo?}`: the holder has been shown the notices of an administrator's actions up to `upTo` (all when it is left out); they
  are cleared (`account_notices_seen`). It needs no fresh authentication.

## Login (`--auth oidc`)

Only with the built-in login (see the README and design-v0.2.md section 2).
Without a valid session every API request gets `401
{"error":"login_required","message":…,"login":"/auth/login?return=…"}` (plus
`"reason":"expired"` after a timeout); an identity without a role gets `403
{"error":"no_role"}`. Console pages redirect to `/auth/login` instead.

Public endpoints (no session):

- `GET /auth/login[?return=<path>][&error=<code>]` — the console's login page
  (`error`: `no_role`, `tenant` (both served with status 403), `idp_error`,
  `idp_unavailable`, `expired`, `bad_callback`, `claims`, `session_too_large`, `not_fresh`, `logged_out`). With a
  valid session and no `error` it redirects to `return`. With `auth.login.mode: sso_redirect`, single sign-on configured and
  no session, it redirects (`303`) to `/auth/oidc/start` (keeping `return`) unless the query has `error` or `local=1`
  (`local=1` shows the local form: the way in for administrators when the provider breaks).
- `GET /auth/config` → `{"oidc": bool, "provider": "oidc", "passkeys": bool, "mode": string, "local": bool, "label": string,
  "name": string, "logo": bool, "locale": string, "defaultLocale": string}`. `mode` is `auth.login.mode` as the page
  uses it (`dual`, `sso_first`, `sso_redirect`, `local_only`; every mode is `local_only` when `oidc` is false) and `local` says
  local accounts are offered (a state key and a state directory). `sso_only` is not here: it is the endpoint's business. `locale` is
  the `Accept-Language` match (see `GET /api/meta`) and `defaultLocale` is `i18n.default`;
  the response has `Vary: Accept-Language` and `Cache-Control: no-store`. `label` is `auth.oidc.label` (empty when unset),
  `name` is `branding.name` (empty when unset) and `logo` says whether
  `branding.logo` is configured. `captcha`, only while `auth.captcha` is enabled and local accounts are offered, is `{"login": bool,
  "links": bool}`: which pages carry a CAPTCHA (the provider and its site key come with an attempt, below). `provider` is kept for older consoles and is always
  `"oidc"`. `oidc` is false when only local accounts are configured (`--auth login` without `auth.oidc`); `/auth/oidc/start` and `/auth/oidc/callback` then answer `404 sso_off`.
- **Local accounts** (docs/design-local-accounts.md, 5 and 8; the console pages are documents of their own). Every answer
  is JSON with `Cache-Control: no-store` and, for an error, `{"error": <code>, "message": <english text>}`; the console words
  the codes itself. Every path under `/auth/` carries the stricter `Content-Security-Policy: default-src 'self'; script-src
  'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self'; frame-src 'none';
  object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'` (no `'unsafe-eval'`). While `auth.captcha` is
  enabled with a token provider, the policy of **`/auth/login`** (when `auth.captcha.login`) and of **`/auth/local/setup`** (when
  `auth.captcha.links`) adds that provider's origins, read on every request and for no other path: Turnstile
  `https://challenges.cloudflare.com` to `script-src` and `frame-src`; reCAPTCHA `https://www.google.com` and
  `https://www.gstatic.com` to `script-src` (both scoped to their `/recaptcha/` path), `https://www.google.com/recaptcha/` and `https://recaptcha.google.com/recaptcha/` to `frame-src`; hCaptcha `https://hcaptcha.com` and
  `https://*.hcaptcha.com` to `script-src`, `frame-src`, `style-src` and `connect-src`. The image provider adds nothing. The rest of the
  console keeps its own policy.
  - `GET /auth/local/setup`, `GET /auth/local/reauth` — the console's pages for an invite or reset link and for
    re-authentication. The link's token is in the URL fragment, which never reaches the server.
  - `POST /auth/local/attempt` `{"context"?: "login"|"link"|…, "challenge"?: bool}` (the body may be empty) → `200 {"attempt": <sealed
    token>, "captcha": bool, "passkey": {"publicKey": …}, "challenge"?: …}`. The token carries the passkey challenge and, with the
    CAPTCHA, what it was minted for and the answer of the image drawn for it (nothing is kept on the server); it is bound to the
    client network, expires in 5 minutes and is used once. `captcha` is false while `auth.captcha` is off (and then there is no
    `challenge` and nothing else changes). With it on, `context` is `login` (the default) or `link`; any other context (a passkey
    proof, re-authentication) mints a ceremony with no CAPTCHA. The answer depends on the client network only, never on a name (a
    `username` in the body is ignored): `captcha` is true when the network has reached the trigger, and `challenge: true` in the
    request asks for a CAPTCHA anyway, which the page sets after a sign-in was answered `captcha_required` (a typed name that has
    failed `threshold` times needs one, and that is decided at the sign-in). When `captcha` is true,
    `challenge` is `{"provider": "image", "image": "data:image/png;base64,…"}`, or `{"provider": "turnstile", "site_key", "action":
    "login"|"link", "cdata": <the attempt's id, 32 hex>}` (the widget is rendered with both), or `{"provider": "recaptcha"|"hcaptcha",
    "site_key"}`. `429 too_many_attempts` when the rendering budget (50 a second, 10 a minute per network) or the flood ceiling is out.
  - `POST /auth/local/login` `{"username", "password", "code"?, "passkey"?, "attempt"?, "captcha"?, "return"?}` — the one-step sign-in: the
    password and **either** the 6-digit `code` **or** the passkey assertion (with its `attempt`) are checked in the same request.
    `200 {"ok": true, "return": <path>}` sets the session cookie (the audit line is written first: `503 audit_unavailable` and no
    session when it cannot be). Failures: `401 sign_in_failed` for everything that depends on the name (unknown, wrong
    password, wrong or reused code, disabled, removed, invited, reset-pending, a restricted or passkey-only account, TOTP stopped
    for the account), after one argon2id run or an equal wait, with one body for all of them; `403 sso_required` instead of it
    for every such failure while `sso_only` is in force, and for the correct credentials of an account that is not an
    administrator; `429 too_many_attempts` for the flood ceiling (600 requests a minute per network), the throttle and the locks,
    after a fixed 250 ms and without a hash, the same for every name (with the CAPTCHA on, reaching the throttle makes the CAPTCHA
    required instead, and an attempt that carries a verified solve goes past the throttle; the locks still refuse); `401
    captcha_required` while the CAPTCHA is on and the attempt is missing, used (by any path: a sign-in, a re-authentication or a reset proof), expired, minted for another network or kind, not
    solved, wrongly solved or refused by the provider (one answer for every name, after the fixed 250 ms, before any hash; with
    the CAPTCHA on a sign-in needs an attempt even when no CAPTCHA is required); `503 captcha_unavailable` (with `Retry-After`)
    when the provider cannot be asked or no secret is set for a token provider, which refuses the attempt without spending it;
    `429 too_many_attempts` when a verified solve finds no room in the solved set; `403 no_role` for correct credentials of an account that has no role (no session); `503 busy` when no hashing slot
    freed in 5 seconds; `503 audit_unavailable`; `400 bad_request`.
  - `POST /auth/local/setup/open` `{"token", "attempt"?, "captcha"?}` — with `auth.captcha.links` on it needs an attempt of context
    `link` and its solve, always, and answers `401 captcha_required`, `503 captcha_unavailable`, `503 busy` or `429` as the sign-in
    does; the throttle then makes no refusal. Holds the link for this browser for 30 minutes (cookie `__Host-rackbook_setup`)
    and says what it is for: `200 {"kind": "invite"|"reset", "scope": "all"|"password"|"second_factor", "username", "name",
    "minLength", "expires", "newPassword", "currentPassword", "newFactor", "proveFactor", "proveWith": ["totp","passkey"]}`.
    `404 invite_invalid`, `410 invite_expired`, `409 invite_claimed` (held by another browser), `409 revocations_pending`.
  - `POST /auth/local/setup/totp` `{"token"}` → `200 {"enrol", "secret", "uri"}` (a new authenticator secret, sealed into `enrol`, as
    base32 and as an `otpauth://` URI); `POST /auth/local/setup/passkey` `{"token"}` → `200 {"ceremony", "options"}`.
  - `POST /auth/local/setup/finish` `{"token", "password"?, "current_password"?, "totp"?: {"enrol", "code"}, "passkey"?: {"ceremony",
    "credential", "name"}, "proof"?: {"code"} | {"attempt", "passkey"}, "return"?}` — one audited change that sets what the scope
    names, makes the account active, consumes the link and renews the session id and secret, then signs the person in:
    `200 {"ok": true, "signedIn": bool, "return"?, "reason"?}` (`signedIn: false` with `reason: no_role` for an account with no
    role). `422 password_rules` (`rule`: `too_short`, `too_long`, `common`, `weak`, `contains_username`, `contains_host`), `422
    factor_required` (a second factor is never optional), `422 bad_code`, `422 passkey_failed`, `401 sign_in_failed` for a wrong
    current password or existing factor (ten of these end the link), and the link errors above.
  - `POST /auth/local/reauth` `{"password", "code"?, "passkey"?, "attempt"?, "return"?}` — needs a local session. `200 {"ok":
    true, "return"}` sets a new cookie with the time of this authentication. `401 sign_in_failed` (the third consecutive failure
    ends every session of the account and clears the cookie), `401 login_required` without a local session.
  - **`403 reauth_required`** `{"error", "message", "reauth": "/auth/local/reauth?return=<path>"}` is what a local session whose
    last full authentication is older than `auth.local.reauth_window` (default 10 minutes) gets from `POST /api/admin/tokens`,
    `POST /api/admin/signin/sso/test` and `POST /api/oauth/consent` with `approve: true` (the consent request is not used up). The console sets
    `return` itself: in Tokens and Sign-in & security it offers the page in a new tab next to the button, elsewhere it goes there and comes back.
    Saving roles and the sign-in settings answers `403 fresh_signin_required` instead.
- `GET /branding/logo`, `GET /branding/favicon` — the images of `branding.logo` and
  `branding.favicon` (also public; GET and HEAD only). They carry the exact
  `Content-Type`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-cache`, an
  `ETag` (content hash; `If-None-Match` gets `304`) and
  `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`.
  Without a configured file `/branding/favicon` serves the console's own favicon and
  `/branding/logo` answers `404` (the console then shows its default mark).
- `GET /auth/oidc/start[?return=<path>]` — redirects to the IdP and sets the
  `__Host-rackbook_login` binding cookie. `return` must be a same-origin path.
  With `fresh=1` it asks the provider to sign the person in again (`prompt=login`, `max_age=600`, and `login_hint` with the name of the current single sign-on session when its identity claim is `preferred_username`, `upn` or `email`, except the `#EXT#` name of an Entra guest); the callback then needs the ID
  token's `auth_time` to be no earlier than a minute before the attempt began and no more than a minute in the future, else it redirects to `/auth/login?error=not_fresh` (and writes `login_refused` with reason
  `not_fresh`) and leaves the session the person had as it is. A fresh sign-in puts `auth_time` in the session (`fsh`) and its `login`
  event carries the detail `fresh`; an ordinary sign-in carries the ID token's `auth_time` the same way when it is not more than a minute in the future (the token's `iat` is not compared with it), and none without it. Its `login` event then carries the detail `auth_time:<unix seconds>` instead of `fresh`, so the audit trail shows the provider's own authentication time; it gives a fresh sign-in only while that time is less than the window (12 hours) old. A gate that needs one answers `403 fresh_signin_required`
  `{"message", "signin": "/auth/oidc/start?fresh=1&return=/", "maxAgeSeconds": 43200, "signedInAt"?}` (not `reauth_required`: the console
  does not redirect by itself); for an identity that is not a single sign-on session (a local account, a token) it answers
  `403 fresh_signin_unavailable` `{"message"}` with no `signin` link, because no sign-in at the provider can make it fresh.
- `GET /auth/oidc/callback` — completes the login; always redirects (to `return`
  on success, else to `/auth/login?error=<code>`).
- `POST /auth/logout` (same-origin only) → `200 {"login": "/auth/login?error=logged_out"}`
  when `Accept: application/json`, else `303`.
- `POST /auth/passkey/begin`, `POST /auth/passkey/finish` — passkey sign-in. People who sign in through
  the OIDC provider get none: `auth.passkeys` is ignored while a provider is configured (a warning at
  start and in `rackbook check`), and both routes answer `403 {"error": "passkey_sso"}` when `auth.passkeys`
  is set (the routes are not registered when it is not). `GET /auth/config` then has `"passkeys": false`. The code that
  serves them is kept for local accounts (design-local-accounts.md, 2.2).

With a session:

- `GET /api/account` → `{"id", "name", "email", "role", "auditor", "authMethod", "passkeysEnabled",
  "canEnrol", "enrolUntil", "locale"?, "passkeys": [{"id", "name", "created"}], "passkeyError"?,
  "roleFrom": [...], "auditorFrom": [...], "claimsAbsolute"?, "sessionEnds"?, "infraFrom"?, "infraAuditorFrom"?,
  "infraEnds"?, "infraClaimsAbsolute"?}`. `roleFrom` and `auditorFrom`
  list the kinds of entry that grant the role and the auditor capability now (`identity`: an exact entry,
  `*@domain`, `oidc:<sub>`, `*`; `group`; `app-role`), sorted, only the entries of the list of the
  highest matching role. `claimsAbsolute` (seconds) and `sessionEnds` (RFC 3339) are present when the session's
  role or capability came from claims at sign-in: it ends at the latest then (`auth.session.claims_absolute`).
  `infraFrom` and `infraAuditorFrom` are the `/infra` capability in force: `identity` (listed by name), `group` or `app_role`
  (empty = not that way); an administrator's line replaces the auditor's (`infraAuditorFrom` is then empty); `infraEnds` (RFC 3339) and `infraClaimsAbsolute` (seconds) say when that access
  lapses (only when it rests on a group or app role): `--infra-claims-absolute` after the sign-in, even if the session goes on.
  `passkeysEnabled` is false under OIDC.
- `POST /api/account/passkeys/begin` `{"name": "MacBook"}`, `POST /api/account/passkeys/finish?ceremony=<id>`:
  `403 passkey_sso` while `auth.passkeys` is ignored (always, with an OIDC provider); the console does not show
  them to SSO identities.
- With a passkey session, an unreadable or missing `.rackbook/passkeys.yml` (for example during a pull) answers `503 passkey_unavailable` and keeps the cookie; only a file that loads without the credential ends the session. These endpoints refuse API tokens and OAuth access tokens (`403`).
- `DELETE /api/account/passkeys/{id}`: `403 passkey_sso` while `auth.passkeys` is ignored.
- Admin: `GET /api/admin/users` → `{"users": [{"id", "name", "method", "role", "auditor"?, "seen",
  "firstSeen", "lastSeen", "passkeys"}], "passkeysEnabled"}` (users seen since the
  server started plus users with passkeys; `role` is the effective role, `none` if
  they have none; group and app-role entries are evaluated with the claims of the person's last sign-in)
  and `DELETE /api/admin/passkeys/{id}` (`403 passkey_sso` while `auth.passkeys` is ignored).

## Built-in authorization server

Only with `auth.mcp.builtin_issuer.enabled` (docs/oauth-server.md). `GET /api/meta`
then carries `"oauthServer": true`. Public (no session; the first four answer
cross-origin requests):

- `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata.
- `GET /oauth/jwks` — the public signing key.
- `POST /oauth/register` — RFC 7591 registration, JSON body `{redirect_uris, client_name?, token_endpoint_auth_method?: "none", grant_types?, response_types?}` → `201` (`200` for a repeated registration) `{client_id, client_name, redirect_uris, …}`; `400 invalid_redirect_uri | invalid_client_metadata`, `429` (per client address) or `503` (every stored registration in use), `404` when `dynamic_registration` is off or `allowed_clients` is set.
- `POST /oauth/token` — form body. `grant_type=authorization_code` (`code`, `client_id`, `redirect_uri`, `code_verifier`, optional `resource`) or `grant_type=refresh_token` (`refresh_token`, `client_id`, optional narrower `scope`) → `{access_token, token_type: "Bearer", expires_in: 600, refresh_token, scope}`; errors are RFC 6749 `{error, error_description}` (`invalid_grant`, `invalid_target`, `invalid_scope`, `unsupported_grant_type`, `invalid_client`). Responses are `no-store`.

With a session:

- `GET /oauth/authorize?response_type=code&client_id&redirect_uri&code_challenge&code_challenge_method=S256&resource&scope&state` — checks the request. A client or redirect URI that cannot be trusted gets an HTML error page (in the person's saved console language, else the browser's `Accept-Language`, else `i18n.default`); other errors redirect to the client with `error`, `state` and `iss`; a good request redirects to `/oauth/consent?req=<id>`.
- `GET /api/oauth/consent?req=<id>` → `{clientName, clientId, redirectUri, redirectHost, scopes, canWrite, user}` (`404` if the request expired or belongs to someone else).
- `POST /api/oauth/consent` `{"req", "approve": true|false}` → `{"redirect": "<client redirect URI with code, state and iss, or error=access_denied>"}`. Same-origin only; the request is decided once.
- `GET /api/account/grants` → `{"grants": [{id, clientId, clientName, scopes, canWrite, created, lastUsed}]}` and `DELETE /api/account/grants/{id}` (own grants; `404` otherwise).
- Admin: `GET /api/admin/grants` (adds `user`, `userName`) and `DELETE /api/admin/grants/{id}`.

Grant endpoints refuse API tokens and OAuth access tokens (`403`). A revoked
grant's access token stops working at once.

## Exports

- `GET /export.md` — Markdown (`text/markdown; charset=utf-8`)
- `GET /export.json` — `{"title", "collections": {name: [data…]}, "notes": […]}`
- `GET /llms.txt`, `GET /llms-full.txt` — `text/plain; charset=utf-8`

## MCP

`POST /mcp` (streamable HTTP) — the tools of `rackbook mcp` on stdio (read
only), plus `history_list` / `history_diff` and, for callers that may write,
`records_create`, `records_update`, `records_delete` and `records_apply`. The surface (families,
arguments, result shapes, limits) is specified in `mcp-surface.md`; `ledger_info`
reports what this server offers. Tools: `ledger_info`, `ledger_search`,
`ledger_check`, `ledger_export`, `collections_list`, `collections_describe`,
`records_query`, `records_get`, `records_create`, `records_update`,
`records_delete`, `records_apply`, `history_list`, `history_diff`, `expiry_list`; resources
`rackbook://info`, `rackbook://collections`, `rackbook://collections/{collection}`,
`rackbook://records/{collection}/{id}`, `rackbook://export/markdown`,
`rackbook://llms.txt`; prompts `audit_record`, `prepare_change`,
`explain_collection`. Where the infra editors and the built-in authorization
server are on, `sshkeys_propose` too, for an administrator's grant with the
write scope (`mcp-surface.md`). Auth: the console's mode,
an OAuth access token of a trusted issuer (`auth.mcp`, README), or an API token.
Writes over `/mcp` are pull requests unless `auth.mcp.direct_push` allows a direct commit; for admins the console sets that
with `mcp.admins_direct` (above). API tokens keep their own `write_mode`.
`/.well-known/oauth-protected-resource` (RFC 9728, public) describes the
resource; a missing or invalid token gets `401` with `WWW-Authenticate: Bearer
resource_metadata="…"` (plus `scope="…"` with the built-in authorization server), a valid token without a role `403` with
`error="insufficient_scope"`. Tools fail with the API's error codes in a tool
error (`isError`) whose `structuredContent` is `{"error","message","details"?}`
(`details` carries `current`, `errors`, `references` or `findings` as the HTTP
body does at top level; a referenced record is `conflict` with
`details.references`). Lists take `cursor` and `limit` and return `next_cursor`
(`""` on the last page). A write returns `{change: {kind: "commit" |
"pull_request", id, url?}, record?, cleared?, message}`; with `dry_run: true` it
returns `{dry_run: {valid, changed, would_be: "direct_push" | "pull_request",
files: [{path, status, diff}], problems: [{error, message, details?}]}, record?}`
and writes nothing. `records_apply` takes up to 50 creates and updates as one
change and returns `records: [{item, action, collection, id, hash, changed}]`
instead of `record`; a refusal lists every item's problem in `details.problems`,
and a conflict there holds only `current: {id, hash}` (`mcp-surface.md`). `idempotency_key` makes a retry within 24 hours return the
first result (`replayed: true`).

Deprecated aliases (removed in v0.17.0, same arguments and results as in v0.2):
`list_collections`, `get_schema`, `list_records`, `get_record`, `search`,
`check`, `list_problems`, `export_markdown`, `record_history`, `create_record`,
`update_record` and `delete_record`. Their results keep the v0.2 shapes
(`{count, records}`, `{matches}`, `{commits}`, and for writes the flat
`{id, hash, data, commit | url, pullRequest}` with the flat
`{"error","message","status",…}` errors), and `update_record` / `delete_record`
take `hash` where the new tools take `expected_hash`. Each description starts
with `Deprecated: use <new>; removed in v0.17.0`, and `ledger_info.deprecated`
lists them.

## Static console

Every other `GET` serves the embedded console (`index.html` for unknown paths,
so client-side routes work).

## Modules panel

Design and the rules behind it: [modules.md](modules.md) section 7. Admin calls
need a signed-in administrator and are never answered to a token (`403
forbidden`). A module uses its own token for the three calls marked *module*.
`/api/meta` lists the modules too (`modules: [{name, type?, readOnly, collection, fields, directPush}]`, no token names).

| Request | Who | Answer |
|---|---|---|
| `GET /api/modules` | admin | `{modules: [...], now, writeMode, historyKept}`. Each module: `{name, type, token, tokenStatus: active\|revoked\|expired\|missing\|host, readOnly, collection?, fields, directPush, settings, version, paused, status: ok\|failed\|skipped\|never, lastRun, lastOk, runs, runRequest, schedule: {times, timezone, default}, nextRun, due, keys, problems, toHandOver, stale}`. `problems` (checks that need attention) and `toHandOver` (checked records still kept by hand, state `manual`) count the last certificate checks a `certs` module reported, so a later failed run does not hide them. `stale`: not paused, and the last successful run started more than 48 hours ago (false for a module that never succeeded). `settings` holds only the values that are set; `runs` is the last 30, newest first; `nextRun` is the next daily time (null when paused); `due` says it would run at its next hourly check |
| `GET /api/modules/{name}/settings` | module, admin | `{name, type, settings, version, runRequest, lastOk, lastRun, now, fields}` (`fields`: the record fields the module may write). A module token (or any other non-admin caller) gets `403` for every module name but its own, whether the name exists or not, so names cannot be probed; an administrator gets `404` for an unknown one. `lastOk` is when the last successful run **started** |
| `PUT /api/modules/{name}/settings` | admin | body `{version, settings, confirm_impact?}` (the complete new settings; keys left out are removed; `version` is required). One Git commit: `{name, changed, commit, pullRequest, settings, version}`; nothing is written when nothing changed (`changed: false`). `409 conflict` with `current: {settings, version}` when the settings changed since; `422 refused` (the reason in `message`) for an unknown key or a value that is not valid; `422 confirm_required` with `impact` for a risky change that is not confirmed; `422 no_settings` for a module without a `type`; secret detections as for records; `403 read_only` in `--read-only` mode |
| `POST /api/modules/{name}/preview` | admin | body `{settings}` → `{records: [{id, label, expires, effect: frozen\|maybe_revoked}], risky}`: what the change would do to the module's records; writes nothing |
| `POST /api/modules/{name}/run-request` | admin | stores one pending "run now" request → `{runRequest: {id, requested, by}}`. Asking again replaces it with a new id, so a run that is already in progress cannot clear the later request. `409 paused` while the module is paused |
| `POST /api/modules/{name}/runs` | module | body `{started, finished, status: ok\|failed\|skipped, counts: {created, updated, revoked, sent, checked, problems}, error?, run_request?, certs?}` (RFC 3339 times, `finished` more than 24 hours ahead of the server clock is refused; one that is merely ahead (a fast module clock) is accepted and stored exactly as reported, with a log line when more than 10 minutes ahead) → `201 {ok: true}`. Only the module's own token (`403` otherwise, an administrator included); `400` for an invalid body, and for `certs` (below) from a module that is not of type `certs`; the body is at most 1 MiB. `error` is cut to 300 characters on one line. A run that carries the pending request's id clears it; consecutive `skipped` runs replace each other. The server keeps the last 30 runs per module in `<state-dir>/modules.json` |
| `GET /api/modules/{name}/checks` | admin | what a `certs` module last reported (`certs` below, with `since` on every check and `seen`), or `null` |
| `GET /api/modules/status` | admin, notify module | `{modules: [{name, type, paused, lastRun, stale, lastOk, problems}]}`: for rackbook-notify's digest. `problems` is `[{record, state, since, seen, other?}]`, the longest standing first, at most 50 (`seen`: when the server received the last check that found it; `other`: the second record of state `duplicate`). `403` for any other token |

### Certificate checks (`certs`)

A module of type `certs` has the settings `paused`, `sync_at`, `timezone` and
`certificates: [{record, files?, online?: [{host, port?, server_name?, connect?}]}]`.
Each entry has at least one file (an absolute, clean path on the module's host)
or address (a host name or IP; `port` 0 means 443). A record, a file and an
address (connect address or host, port, server name) appear once each. At most
200 entries, 50 files and 50 addresses per entry, and 500 files and 500
addresses in all. Its `modules:` entry needs `collection`, and `fields` with
`expires` among them. A record that does not exist is reported by the module,
not refused here.

The `certs` object of a run report:

```json
{"version": "<settings version checked>", "finished": "<RFC 3339>",
 "certs":  [{"names": [], "more_names": 0, "subject": "", "issuer": "", "not_before": "", "not_after": "", "serial": "", "fingerprint": "", "self_signed": false}],
 "checks": [{"record": "tls-www", "state": "ok", "notes": [], "problem": false, "values": {}, "changed": [], "cert": 0, "other": "",
             "sources": [{"kind": "file", "target": "", "address": "", "error": "", "skipped": false, "cert": 0, "trusted": true, "name_ok": true}]}],
 "found":  [{"path": "", "error": "", "cert": 0, "suggest": []}],
 "allow":  []}
```

`cert` is an index in `certs`. The server refuses (`400`) more than 200 checks,
500 found files or 20 names per certificate, an index out of range, a record
listed twice, and a record id or state that is not one plain line. It sets
`since` itself: the time from which the record has had this state and `problem`
value. It also sets `seen` on the detail: when it received it. The last detail of each module is kept in
`<state-dir>/module-certs.json`; a run without `certs` leaves it in place.

## Activity and the audit log

README, *Activity*. Every role may call `GET /api/activity` and is limited to the areas it may see; who sees which
area is decided in one place (`canSee` in `internal/api/activity.go`):

| Class | Who |
|---|---|
| ledger commits without `.rackbook/` | every role |
| state (`.rackbook/` commits and their diffs), audit events, the client address (`addr`), the JSONL export | admins and auditors (`auth.auditors`, README *Auditors*) |
| infra commits and infra audit events | infra administrators and infra auditors |

- `GET /api/activity?since&until&identity&area&collection&id&limit&cursor` → `{items, cursor?, areas, audit, scanned}`. `areas` lists what the caller may name; another area is `403 forbidden`.
- `GET /api/activity?format=jsonl` → every match as `application/x-ndjson`. Admins and auditors; `403` for everyone else.
- `GET /api/activity/commit/{area}/{hash}` → `{area, hash, files, moreFiles}`. `ledger`: `.rackbook/` files only for admins and auditors. `infra`: infra administrators and infra auditors. A file is `{path, status, patch?, truncated?, hidden?}`; `hidden: true` says the patch is left out on purpose: secret files, and a file judged as a whole that may hold a secret and cannot be masked, that hides on one side of the commit a text of 4 characters or more visible only on the other, or that is larger than 1 MiB before or after. Judged as a whole are `.yml`, `.yaml` and `.json` files anywhere, every file in `inventory/host_vars/` or `inventory/group_vars/`, and a file with the same content as one of these in the commit (a rename). With something hidden before or after, the patch is made with the masking of `GET /api/infra/hosts/{name}/vars`: a hidden part is one `(hidden):<mark>` line. The mark changes when the part does; it is different in every answer, so marks of two answers cannot be compared. With nothing hidden the patch is git's own. At most about 8 MiB of these files are read for one commit; those after it are `truncated` without a patch. In other files secret-looking values are hidden line by line.
- `GET /api/audit/status` → `{enabled, ok, problems, lastSeq, failed?}`. Admins and auditors. A problem is `{kind, seq, file?, detail?, recordedAt}`; `kind` is `edited`, `missing`, `reordered`, `cut_from_end`, `head_mismatch`, `first_file_mismatch` or, with the optional daily anchor (README, *The daily anchor*), `anchor_mismatch`, `anchor_ahead`, `anchor_invalid`, `anchor_rewritten` (`detail` names the commit), `anchor_unreadable` (the anchors could not be read or checked; `detail` gives the reason) or `anchor_more` (`seq` is the anchored seq and `detail` names its day).
- A daily anchor is an ordinary Activity row in the `ledger` area: `subject` `audit: anchor seq <N>`, `identity` `rackbook-audit-anchor`, `method` `system`, `state` `only`, so it follows the same visibility as any `.rackbook/` commit (admins and auditors) in every list, history and diff.
- `GET /api/audit/identities` → `{enabled, max, identities: [{identity, name?, role, auditor?, lastSignIn, method}]}`, the content of `audit/identities.json`, most recent sign-in first (`max` is the cap, 5 000: past it the oldest sign-ins are dropped). `role` is the effective role the last time Rackbook looked (`none`, `viewer`, `editor`, `admin`), `auditor` is the `auth.auditors` flag then. No groups and no claims. **Admins and auditors**, like the sign-in events it summarises (`seeAudit`); every other role, and a token, gets `403 forbidden`. `enabled: false` and no entries without `--state-dir`.
- Audit events of a sign-in: `login` and `login_refused` (reason `no_role`) carry `"groups": "overage"` when the ID token's groups were cut off (Entra sends no `groups` past 200 and sets `_claim_names.groups` or `hasgroups: true`; or more than 40 values or 700 bytes) and `"app_roles": "overage"` when the `roles` claim was; a list cut at the cap keeps the values that fit, in token order, and only Entra's overage drops all groups; values dropped so that the session cookie fits 4096 bytes set the marker too. A sign-in that cannot fit a cookie even without claims is a `login_refused` with reason `session_too_large` (no marker) and the error page `/auth/login?error=session_too_large`. `role_changed` is `{identity, name?, method, from, to, auditor_from, auditor_to, cause, addr?}`: `from` and `to` are roles (`none` included), `auditor_from` and `auditor_to` booleans, `cause` is `sign_in` (seen at sign-in, also at a sign-in refused for having no role) or `config` (seen at the person's next request after `rackbook.yml` changed, written once). A person Rackbook has not seen before has no `role_changed`. With `--infra-dir`, the `login` event of every method (single sign-on, passkey, local account) carries the same `infra_via` and `infra_auditor_via` from the admin list and `auth.auditors`, and `infra_overage: groups` when the sign-in lost its groups to an Entra overage and a group entry in those lists could have admitted the person. A `login` also carries `infra_via` (`identity`, `group` or `app_role`: how the person is an `/infra` administrator now, absent when not) and `infra_auditor_via` (the same for `--infra-auditors`), and `infra_overage` (`groups`, `app_roles` or `groups,app_roles`) when `--infra-admins` or `--infra-auditors` has a `group:` or `app-role:` entry the person did not match and the sign-in lost the list that entry needs. The infra events (an infra `commit`, `write_refused`, `secret_revealed`, `secret_reveal_refused`, `reencrypted`) carry `infra_via` as it was when they happened. The three `infra_*` fields are given only to a caller who is an `/infra` administrator or auditor, in the Activity items and in the export. Activity items carry these fields (`infra_via`, `infra_auditor_via`, `infra_overage`, `groups`, `app_roles`, `from`, `to`, `auditor_from`, `auditor_to`, `cause`) on audit rows, and the JSONL export too. An audit event about a local account that somebody else acted on (an administrator, or the offline command line) carries `target` (`local:<username>`), the account acted on; `identity` stays the actor. Items and the export carry it to whoever may see the audit area; it is absent when there is none.
- `POST /api/audit/ack` `{"through": <seq>}` → the status. **Admins only**: an auditor, an editor, a token and a read-only server are `403`; `409 nothing_to_ack | no_audit_log`; `400` for a bad body.

An auditor never gets a success from any write route (`403`), and the only write open to every signed-in person is
`PUT /api/account/preferences` (their own language).

## Infra (`--infra-repo` or `--infra-dir`)

With `--infra-dir` the callers are the people of `rackbook.yml`: the `admin` list of `auth.roles` (infra administrators) and
`auth.auditors` (infra auditors), read live: a change takes effect once the server has the new `rackbook.yml` (its next pull, or the next request on a server without Git). While `rackbook.yml` does not load, a person counts as an infra administrator (or auditor) only if they are in the last good list **and** in the same list of the current file (read on its own; an inexact entry there matches nobody; an unreadable list leaves nobody): they can read, and every write answers `409 paused`. Only a
person's own session counts there (single sign-on, passkey or local account); a token, an MCP or OAuth grant, MCPHub
and Cloudflare Access identity gets `403 forbidden` whatever its role. Both lists must hold exact entries (no
wildcards, no group display names, no `app-role:`, and `group:<guid>` only under a Microsoft Entra issuer; `rackbook check`
with `--infra-dir` or an `infra/` directory, and the server, refuse a file that has them). A single sign-on session counts only
if it was issued under the issuer, client ID, identity claim and an allowed tenant that `RACKBOOK_OIDC_ISSUER`,
`RACKBOOK_OIDC_CLIENT_ID`, `RACKBOOK_OIDC_IDENTITY_CLAIM` and `RACKBOOK_OIDC_ALLOWED_TENANTS` pin (the settings call refuses
to change these four with `422 pinned_by_deployment`). A local account without a second factor is not an infra administrator
or auditor: every `/infra` call answers `403 fresh_signin_unavailable` with `reason: no_second_factor`, and `/api/meta` has
`user.infraNoSecondFactor: true`. The
rest of this section describes the old flags (`--infra-repo` with `--infra-admins` and `--infra-auditors`, deprecated),
whose pins and `--infra-claims-absolute` do not apply to `--infra-dir`.

Only with `--infra-repo` or `--infra-dir` (README, *Infrastructure view and editors*); without it every path below is `404`.
Each call needs a person listed in `--infra-admins`, or, for the read class below, in `--infra-auditors` (by exact identity, or through the one `group:<id>` or `app-role:<value>` entry either flag may also have: the group or app role must be among the values their OIDC session kept, and counts only until `--infra-claims-absolute` (1h to 24h, default 24h, a deploy flag) after the sign-in; an overage that dropped or cut it matches nobody; see README, *Infra administrators by one group or app role*), who signed in with the OIDC login **under the issuer and
client ID pinned by `--infra-oidc-issuer` and `--infra-oidc-client-id`, with the identity claim and tenant of `--infra-oidc-identity-claim` and `--infra-oidc-tenant`**: any other caller, a token of the
listed person included, gets `403 forbidden`. None of these calls is on `/mcp`: `/infra` cannot be read or changed there, and
an agent can only leave an SSH public key for a person to check (`sshkeys_propose`). `/api/meta` tells such a person with
`user.canInfra: true`, and with `user.canInfraWrite: true` when the editors are on (`--infra-write`, not `--read-only`).

Every route is in one of three classes:

- **read**: infra administrators and infra auditors (`--infra-auditors`, the same pinned provider and OIDC sessions only): `GET /api/infra/hosts`, `…/hosts/{name}`, `…/certs`, `…/iplists`, `…/commits`, `…/groups`, `…/features`, `…/write`, and `GET /api/activity/commit/infra/{hash}`. For an infra auditor `GET /api/infra/write` answers `{enabled: false, secrets: false, fresh: false, auditor: true}` and `canRevert` in the commits is false; `user.infraAuditor: true` marks them in `/api/meta`.
- **secret**: infra administrators only; an infra auditor gets `403 forbidden`: `GET …/hosts/{name}/secrets`, `POST …/secrets/reveal|set|unset|reencrypt`, `GET /api/infra/ssh-keys/proposals`, `DELETE /api/infra/ssh-keys/proposals/{id}`, and `GET …/hosts/{name}/vars` (the editor's raw host_vars file; what the hide scan finds is masked or the content left out, and is admin-only as defence in depth). The hide scan is the boundary: a plaintext secret it does not recognise reaches an infra auditor through `GET /api/infra/hosts/{name}` (`vars`) and infra commit diffs, as it reaches infra administrators.
- **write**: infra administrators only (with a recent sign-in): every other `POST` (`…/vars`, `…/features/{feature}`, `…/groups`, `…/commits/{hash}/revert`). A refused attempt is audited.

`hub` is `{state: ok|stale|missing|invalid, error?, time?, ageSeconds, unconfigured?}` (`unconfigured`: no `--hub-status-file`, the state is then `missing`), the state of the hub's
status file. Anything but `ok` means its data is not current: `report` is left out and `certs`
and `lists` are empty. `repo` is `{branch, head?, syncedAt, error?}`: the commit the clone is at
and the last successful and failed refresh.

| Request | Answer |
|---|---|
| `GET /api/infra/hosts` | `{repo, hub, hosts: [{name, groups, hasVars, features, report?, behind, commitUnknown?, managed}]}`. `managed`: in the managed group (`--infra-managed-group`; every host when that is `""`), so expected to report. `features` are the enabled names under `features:`; `report` is the hub's latest `{appliedCommit?, result, message?, time, receivedAt?, features?}`; `behind` is true when the applied commit is not `repo.head` (with `--infra-dir`: when its `infra/` tree differs from the tip's; `commitUnknown` is then true when the applied commit is not in the clone at all) |
| `GET /api/infra/hosts/{name}` | `{repo, hub, host: {name, groups, hasVars, vars?, features: [{name, enabled, settings?}], hidden}, report?, behind, commitUnknown?}`. `vars` is the host_vars file as YAML with `(hidden)` for each part that `GET …/vars` hides (`hidden` is the same number there); the features' `settings` have it in the same places. A file that `GET …/vars` withholds (`hidden > 0` and no `masked`) comes without `vars` and `settings`. A feature inside a hidden part or a withheld file keeps `name` and `enabled`, unless its name is not a valid feature name or contains a hidden text. `404` for a name that is not in the inventory |
| `GET /api/infra/certs` | `{hub, certs: [{name, owner, notAfter?, failing, lastError?}]}` |
| `GET /api/infra/iplists` | `{hub, lists: [{name, version?, entries, warnings}]}` |
| `GET /api/infra/commits` | `{repo, canRevert, commits: [{hash, author, time, subject, files, revertible, reason?, later?}]}`: the last 50, newest first. `reason` (when not revertible): `merge`, `root`, `not_editable`, `later_commits` (`later` lists them), `empty`, `not_on_branch` |

### Editors (`--infra-write`)

Each write is one commit on the followed branch (README, *Editing the infra repository*). A write needs
the person above **and** a sign-in no older than `--infra-write-max-age`; otherwise `403`
`{"error": "reauth_required", "maxAgeSeconds": 43200}` and the console offers a new sign-in. With the
editors off or on a `--read-only` server a write is `403 read_only`. Writes are `POST` with
`Content-Type: application/json` from the console's own origin. Every body may carry `"preview": true`: the
answer is then `200` with what would happen and nothing is committed (a preview needs the same
sign-in). `base` is the object ID the `GET` returned for the file; a file that changed since is a conflict.

| Request | Answer |
|---|---|
| `GET /api/infra/write` | `{enabled, secrets, fresh, signedInAt?, maxAgeSeconds}`; `secrets` is true when `--sops-age-key-file` is set |
| `GET /api/infra/features` | `{features: [{name, description?, type?, settings: [{name, type: string\|int\|bool\|enum, description?, enum?, default?, required?, requiredWhen?, secret?, pattern?, min?, max?}]}], invalid: [name]}` |
| `GET /api/infra/hosts/{name}/vars` | `{path, exists, base, content, hidden, masked?}`. In a file with secret-looking values (`hidden > 0`), `masked: true` says `content` has one `(hidden-N)` line (`key: (hidden-N)`, `- (hidden-N)` or `# (hidden-N)`) in place of each hidden part; a file that cannot be masked with certainty (also one larger than 512 KiB, and one that is not one valid YAML mapping and has anything that looks like a secret in any document or line) comes with `content: ""` and no `masked`, and edits of it are `422 edit_failed`. With `hidden: 0` the content is the file as it is, valid YAML or not |
| `POST /api/infra/hosts/{name}/vars` | `{base, content, preview?, confirmSecretScan?}`: replaces the file. For a masked file, `content` must keep every `(hidden-N)` line unchanged, once and in order; the original lines are put back, and `422 edit_failed` refuses an edit that would change what is hidden. The answer does not depend on whether typed text equals a hidden value; once such text is committed, the file can no longer be masked. Answer `{commit?, diffs: [{path, status, diff}], issues, blocked}` |
| `POST /api/infra/hosts/{name}/features/{feature}` | `{base, enabled, settings: {name: value}, preview?, confirmSecretScan?}`: `enabled: false` removes `features.<feature>`; otherwise the settings listed (empty or omitted = default) replace those of the feature and nothing else changes. A `secret: true` setting with a non-empty value is stored in the host's SOPS file under `feature_<feature>_<setting>` in the same commit (empty or omitted = keep it; `secretsBase` optionally names the object ID of the SOPS file as the editor saw it); `422 invalid` `feature.secret_unavailable` without `--sops-age-key-file`, `feature.bad_value` for a value its definition refuses. `base` is the one of the host's `vars` |
| `GET /api/infra/groups` | `{base, membership: {groups, hosts, direct: {host: [group]}}}`: who `inventory/hosts.yml` lists directly in each group of `all.children` |
| `POST /api/infra/groups` | `{base, changes: [{host, group, member}], preview?}` |
| `GET /api/infra/ssh-keys` | Readable by infra auditors too (public keys are not secret). `{base, configured, keys: [{name, key, options?, from?, type, fingerprint, comment?}], hosts: [name], managed: [name], problems: [issue]}` for `infra_ssh_admin_keys` and `infra_ssh_admin_hosts` in `inventory/group_vars/all.yml`. `base` is the object ID of that file (`""` = it does not exist yet); `configured` is true when either variable is set; `fingerprint` is `SHA256:...` as `ssh-keygen -l` prints it; `managed` are the hosts the list may name; `problems` are what the checks find in the list now |
| `POST /api/infra/ssh-keys/inspect` | `{key}` (a pasted public key line, administrators only, no fresh sign-in needed, changes nothing): `{key, type, fingerprint, comment?}` with the line normalised to single spaces; `422 invalid` `{issues: [{code: ssh.key_format\|ssh.key_rsa\|ssh.key_decode, ...}]}` when the role would not take it |
| `POST /api/infra/ssh-keys` | `{base, keys: [{name, key, options?, from?}], hosts: [name], preview?, confirmSecretScan?}`: replaces `infra_ssh_admin_keys` and `infra_ssh_admin_hosts` and nothing else in `inventory/group_vars/all.yml` (the only call that can write that file); an unknown field is `400 bad_request`. The commit subject names what changed (`infra(group_vars/all): ssh admin keys +a -b; hosts +h`). Answer as for the other editors |
| `GET /api/infra/ssh-keys/proposals` | Administrators only, no fresh sign-in (it grants nothing). `{proposals: [{id, name, key, type, client, expiresInSeconds}]}`: the SSH public keys that AI clients proposed with `sshkeys_propose` under the caller's own account, oldest first; empty where the tool is off. `key` is `<type> <base64>`; the fingerprint is not given |
| `DELETE /api/infra/ssh-keys/proposals/{id}` | Administrators only, same-origin like every write: `{ok: true}`, or `404 not_found` for a proposal that is unknown, expired or somebody else's. Nothing is committed |
| `POST /api/infra/commits/{hash}/revert` | `{preview?}`: commits the files that commit touched back to how they were before it |

Errors of a write: `409 conflict` `{reason: changed|later_commits, files, later, diffs}` (diffs: the
current file against the edit); `409 revert_refused` `{reason}`; `409 busy` (the branch moved on three
attempts); `422 invalid` `{issues: [{code, severity: error|confirm|warning, file?, path?, params?, message}]}`
(the checks refused it: `code` and `params` are translated by the console, `message` is English);
`422 no_change`; `422 edit_failed` (the change cannot be made to the file); `403 forbidden` for
anyone else. Issues with severity `confirm` (a heuristic secret finding) are let through when
`confirmSecretScan` is true. Issue codes: `yaml.invalid` (its message has at most the line, never text of the file), `yaml.multi_document`, `yaml.not_mapping`,
`yaml.duplicate_key`, `inventory.missing`, `inventory.shape`, `inventory.not_managed`,
`inventory.no_host_vars`, `inventory.no_secrets`, `inventory.agent_missing`, `inventory.agent_extra`, `inventory.switch_group`, `yaml.anchor`, `yaml.tag`, `vars.template`, `vars.ansible_key`, `vars.infra_key`, `vars.unreadable`, `vars.root_dir`, `inventory.bad_host_name`, `inventory.bad_group_name`, `inventory.host_name_clash`,
`feature.unknown`, `feature.not_mapping`, `feature.settings_not_mapping`, `feature.unknown_setting`,
`feature.secret_in_vars`, `feature.secret_unavailable`, `feature.hidden_value`, `feature.bad_value`,
`feature.missing_required`, `secret.found`, `secrets.invalid`, `secrets.no_metadata`, `secrets.not_encrypted`,
`secrets.recipients`, `secrets.no_rule`.

`feature.hidden_value`: a setting was sent as `(hidden)` but the file hides no value there. Where it does, `(hidden)` means
"keep it as it is". A feature edit that would remove or rewrite a hidden value is `422 edit_failed`. A secret scan finding
inside a hidden part (a value, or anything below a mapping or list hidden as a whole) is a `warning` and needs no
`confirmSecretScan` when the edit leaves the hidden parts unchanged and the same rule reported the same place before.

SSH admin key codes (the rules of the infra repository's role `ssh_admin_keys`, `422 invalid` unless a warning; `params` carry `entry`
(the 1-based position), `name`, `host` and so on): `ssh.empty` (the list is empty: it would lock everyone out), `ssh.list_type`,
`ssh.entry_type`, `ssh.unknown_field`, `ssh.name`, `ssh.name_dup`, `ssh.key_format`, `ssh.key_rsa` (inspect only), `ssh.key_decode`,
`ssh.key_dup`, `ssh.options_type`, `ssh.options_bad`, `ssh.options_dup`, `ssh.options_not_sk`, `ssh.from_format`, `ssh.from_item`,
`ssh.hosts_type`, `ssh.hosts_dup`, `ssh.host_unmanaged` (against the group named `managed`, as the role does), `ssh.plain_scalar` (a name, key, `from` or host written unquoted as something YAML 1.1 reads as a non-string, such as `yes` or `1:2:3:4:5:6:7:8`; the editor always writes them double-quoted), `ssh.location` (`infra_ssh_*` in a `group_vars` file other than `all.yml`), and the
warning `ssh.no_hosts` (no host is listed, so the keys are written nowhere). `infra_ssh_*` in `host_vars` or `hosts.yml` is `vars.infra_key`,
whose message points at the SSH keys page.

### Secrets (`--sops-age-key-file`)

The secrets of a host's `secrets/<host>.sops.yaml` (README, *Editing secrets*). Same callers as the editors. Without
`--sops-age-key-file` every call but the `GET` is `403 secrets_off`. Reveal, set and unset also need a
sign-in no older than `--infra-write-max-age` (`403 reauth_required`); set and unset need the editors on (`403 read_only`).
A value is never in a listing, a diff, an audit entry or a log; only a successful reveal returns it.

| Request | Answer |
|---|---|
| `GET /api/infra/hosts/{name}/secrets` | `{enabled, canWrite, publicKey, file: {host, path, exists, base, keys: [{name, editable}], recipients, rule, canDecrypt, lastModified?, problem?}}`. Read from the YAML without decrypting. `recipients` are the age recipients of the file, `rule` those of its creation rule in `.sops.yaml` (`null` = no rule), `canDecrypt` whether Rackbook's key is among them, `publicKey` is Rackbook's own age public key (to add as a recipient). `editable` is false for a nested value or a name the editor does not accept. `404` for a host not in the inventory; `422 edit_failed` for a host that is not managed, is named `admin`, or has no rule of its own (`^secrets/<host>\.sops\.yaml$`) in `.sops.yaml`. Without `--sops-age-key-file`: `{enabled: false}` |
| `POST /api/infra/hosts/{name}/secrets/reveal` | `{key}` → `{key, value}` with `Cache-Control: no-store`. `404 no_such_key` (also for a name outside `^[a-z0-9_-]+$`), `429 rate_limited` after 10 a minute, 30 an hour or 100 a day per person, counted in `--state-dir` (`Retry-After`; audited with the limit in `detail`, and logged as a warning), `403 read_only` on a `--read-only` server. The value is exactly the stored bytes, `422 edit_failed` when Rackbook's key is not a recipient of the file. Audited as `infra(secrets/<host>): reveal <key>` with outcome `revealed`, `reveal_failed`, `no_such_key` or `rate_limited` |
| `POST /api/infra/hosts/{name}/secrets/set` | `{base, key, value}`: sets or replaces one key (creates the file from its `.sops.yaml` rule when the host has none; `base` is `""` then). One commit `infra(secrets/<host>): set <key>`; answer `{commit, diffs, issues}` (the diff lists key names only). Values are non-empty UTF-8 text of at most 16 KiB, line breaks kept exactly (a PEM block with BEGIN and END on one line is refused); key names `^[a-z0-9_-]{1,128}$`, not `sops`, not ending in `_unencrypted` (`422 edit_failed`) |
| `POST /api/infra/hosts/{name}/secrets/unset` | `{base, key}`: deletes one key, one commit `infra(secrets/<host>): delete <key>` |

The checks after an edit refuse (`422 invalid`) a SOPS file that is not fully encrypted or whose recipients differ from its
creation rule: `secrets.invalid`, `secrets.no_metadata`, `secrets.not_encrypted` (`params.name`), `secrets.recipients`,
`secrets.no_rule`. Conflicts and `409 busy` are as for the other editors.

### Console (`--infra-console`)

A fixed list of actions run on one machine through the infra hub (README, *The remote console*). The two routes exist only when
`--infra-console` is given; without it they are `404`, and `/api/meta` has no `user.canInfraConsole`. Infra administrators only,
whoever the infra gate admits as one (the `--infra-admins` list, or with `--infra-dir` the `admin` role of `auth.roles`; a person's
own session, never a token or a grant): an infra auditor, a token, MCP and every other caller get `403 forbidden`, and a local
account with no second factor gets `403 fresh_signin_unavailable` with `reason: no_second_factor`; the infra auditors never see the console). The
list is [fleet/console.md](fleet/console.md), the protocol the hub and agent speak. On a `--read-only` server both routes
answer `403 read_only`. `user.canInfraConsole: true` in `/api/meta` marks an administrator on a server where the console is on.

A run also needs the **fresh sign-in** that the infra writes and the secrets need: the person signed in again (single sign-on
asked again at the provider, a passkey with user verification, or a local account's password and second factor) no longer than
12 hours ago (`maxAgeSeconds: 43200`). Otherwise `403 fresh_signin_required` with `{method, signin, maxAgeSeconds, signedInAt?}`
(`method` is `sso`, `passkey` or `local`, and `signin` where or how to renew it), or `403 fresh_signin_unavailable` for a caller
who can never have one. A refused run is recorded as `console_refused` with code `fresh_signin_required`.

| Request | Answer |
|---|---|
| `GET /api/infra/hosts/{name}/console` | `{state, fresh, maxAgeSeconds, actions, signedInAt?, freshUntil?, method?, signin?, reason?}`; `fresh`, `maxAgeSeconds`, `signedInAt`, `method`, `signin` and `reason` are what `GET /api/infra/write` says about the sign-in (`method` and `signin` when it is not fresh and can be renewed, `reason` when it cannot). `state` is `listening` (the machine's agent is waiting for a console at the hub), `not_listening` or `hub_unavailable` (the hub's socket does not answer; kept for 5 seconds). `fresh` is whether a run is allowed now; `actions` is the list the console offers: `[{name, confirm, cancellable, timeoutSeconds}]`. It writes nothing to the audit log. `404` for a host not in the inventory, `403 read_only` |
| `POST /api/infra/hosts/{name}/console/run` | `{action, args?, confirm?}`: opens one session on the machine, runs the one action in it and closes it (one session per action). The answer is a Server-Sent Events stream (`text/event-stream`), below. Everything that can be refused is refused before the stream starts, with a normal JSON error |

`action` is one of `unit.status`, `journal.tail`, `apt.upgradable`, `unit.restart`, `apt.update`, `apt.upgrade`,
`packages.repair`, `system.reboot`; `args` is the object of that action (for example `{"unit": "nginx.service"}`), checked as the
agent checks it. `apt.upgrade`, `packages.repair` and `system.reboot` need `confirm: true` (`400 confirm_required`). Those three
cannot be cancelled once started.

Order of the checks, and the errors: `403 forbidden`, `403 read_only`, `403 fresh_signin_required`, `404 not_found` (no such
host), `400 bad_request` (action or args) and `400 confirm_required`, `409 busy` (`scope: host`: a session is already open on
the machine) or `503 too_many` (Rackbook's own limit: eight sessions are open in all), `422 host_key` (`reason: missing`:
the host has no `age_public_key` in its `host_vars`; `not_in_sops_rule`: the key is not a recipient of the host's rule in
`.sops.yaml`; `not_this_host`: the key is also the `age_public_key` of another host), `503 audit_unavailable` (the `console_started` entry could not be written, so nothing was sent), then the hub and
the machine: `409 not_listening` (`hub`: the hub's code), `409 busy` (the hub has a session for it), `503 hub_unavailable`
(`detail`: `missing`, `refused`, `denied`, `io` or the hub's own code, `too_many` included: the hub's eight socket connections
are in use), `502 agent_refused` (`reason`: what the agent said, such as `tls`, `alpn`, `no_answer`, `wrong_host`,
`action_not_offered` or `connection`), and `500 internal` for a failure of Rackbook's own (the certificate, the encryption, the
random numbers). The caller who is not an infra administrator gets `403 forbidden` and nothing is written to the audit log.

The stream. Each event is one line `data: <json>` followed by an empty line; the JSON has a `type` (there is no `event:` line):

| `type` | Other fields |
|---|---|
| `started` | `{type, ref, session}`: `ref` is `rb-<seq of console_started>`, the same in the audit log and on the machine's own journal; `session` is the hub's session id |
| `output` | `{type, data}`: a piece of the action's output (UTF-8, in order). When the browser reads more slowly than the machine writes, pieces are dropped (by count, or when more than 4 MiB wait) and the closing event (`done`, `lost` or `ended`) has `truncated: true` |
| `wait` | `{"type":"wait"}`: a keep-alive every 15 seconds when nothing else was sent |
| `done` | `{type, ok, exit, tookMs, truncated, result?, error?: {code, message, reason?}}`: the action ended. `error.code` is `refused` (with `reason`: `config_run` a configuration run holds the machine, `cooldown`, `console_busy`, `ending`, `other`), `failed`, `timeout`, `internal` (also when Rackbook's own handling of the session failed) or another code of the protocol |
| `lost` | `{type, truncated?}`: the connection to the machine was lost before the action ended (also when Rackbook stopped). The action may still be running on the machine. `truncated: true` only when output was dropped |
| `ended` | `{type, reason, truncated?}`: the machine ended the session. `truncated: true` only when output was dropped |

The stream is the end of the request: after `done`, `lost` or `ended` the server closes it. A browser that leaves does not stop
the action: the server finishes it and writes the audit entry; a cancellable action is cancelled when the browser leaves, an
upgrade, repair or reboot is not. A browser that has already left before the run is sent gets nothing sent for it, whatever the
action: it is recorded as `cancelled`.

Audit events (area `infra`): `console_started` is written **before** anything is sent to the hub and fails closed (no entry, no
session): `{identity, host, action, ref, detail: ["args:<compact JSON>", "commit:<12 characters of the infra repository's head>"]}`.
`console_finished` ends it with the outcome `ok`, the error code of the action, `ended`, `lost` (`code: shutdown` with `reason: rackbook_stopped` when Rackbook stopped while the action ran), `cancelled` (the browser left before
the run was sent; nothing was sent to the machine, for any action) or `internal` (Rackbook's own failure), and `code` (the refusal reason, the ended reason, `timeout`),
`detail: ["ref:…", "session:…", "exit:…"]`. `console_refused` records a call refused after authentication, with `code` one of
`fresh_signin_required`, `host_key` (`reason`), `agent_refused:<reason>`, `not_listening` (`reason`: the hub's code), `busy`,
`too_many`, `hub_unavailable` (`reason`: the detail), `bad_request`, `internal` or `cancelled`. After a `console_started` every
request ends with exactly one of `console_finished` and `console_refused`. A caller who may not use the console is not recorded.
Output is never in the audit log.

**A known gap, narrowed.** When Rackbook is stopped in an orderly way, it cancels the actions that can be cancelled and waits up
to 30 seconds for the others; an action still running then gets `console_finished` with outcome `lost`, `code: shutdown` and
`reason: rackbook_stopped`, and its session is ended (the action may still be running on the machine; its own journal has the
result under the same `ref`). If Rackbook is killed or crashes, `console_started` is there and `console_finished` is not.

## Data types (administrators only)

All answers are 403 for anyone below the admin role. Design: `docs/design-v0.2.md` section 3.

| Request | Answer |
|---|---|
| `GET /api/types` | `{types: [{name, title, group, icon, file, path, schemaFile, count, fields, problems}], fieldTypes, formats, dataDir, schemaDir}` |
| `GET /api/types/{name}` | `{type, incoming}`: the collection as the console edits it, with `type.version` (a hash of the schema file and the collection's entry; changing or deleting the type needs it) (fields with console type and options, key, label, list, facets, multi-field unique rules, read-only extras and same_set rules) and the collections that reference it |
| `POST /api/types/{name}/plan` | the dry run. Body `{type, migrations}`; a name that does not exist plans a creation, `{delete: true}` plans the removal. Answer: `{clean, changed, subject, files: [{path, status, diff}], invalid, dangling, other, backrefs, migrations, refusals}` |
| `POST /api/types` | create from `{type}`: one commit with `rackbook.yml`, `schemas/<name>.json` and the empty data file. 201 |
| `PUT /api/types/{name}` | change from `{type, migrations}` (the `type` carries the `version` it was read with, or send `version` beside it; 400 without): one commit. 409 `conflict` with `current` when the type changed since; 422 `refused` with the plan when it is not clean. Removing a field that has values is refused unless the `remove-field` migration is chosen |
| `DELETE /api/types/{name}?version=…` | remove an empty, unreferenced collection (its data file stays). 400 without `version`, 409 `conflict` when stale, 422 `refused` otherwise |

Shapes of `type` (the console's view of a collection), beyond the fields named above:

- `type.i18n`: `{<locale>: {title?, description?, group?}}`, the collection's `i18n` entry in `rackbook.yml`.
- `field.i18n`: `{<locale>: {title?, description?}}`, the property's `x-rackbook-i18n` (the standard `title` and
  `description` are in the default language).
- Leaving `type.i18n`, `field.i18n` or `field.ref.i18n` out of a request keeps what is stored; `{}` clears it.
  (Enum `labels` are part of the items and are replaced with them.)
- `field.enum[]`: `{value, color?, icon?, label?, labels?: {<locale>: text}}`. `value` is the stored code, `color` goes to
  `x-rackbook-enum-colors`, `icon` (a lucide name in kebab-case) to `x-rackbook-enum-icons`, `label` is the
  default-language label (the `oneOf` title) and `labels` the other languages (`x-rackbook-i18n.<locale>.enum`).
  When any item has a `label` or `labels` the field is written as `oneOf` (`{const, title?}` entries), otherwise as a
  plain `enum`; the other keyword is removed.
- `field.ref.i18n`: `{<locale>: {message?, backref_title?}}`, the translations of the reference rule.
- `fieldTypes` has `country` and `subdivision` after `hostname`; `formats` lists their formats too.

A plan is refused (`refusals`, code `invalid`) for an unsupported language, a key a block does not take
(`field.i18n` has no `enum`; give enum labels on the items), an empty enum code, and an icon name that is not
lowercase letters, digits and single hyphens (at most 64 characters), a label used for two codes of a field in one
language or equal to another code of the field, and any translation sent for a field whose stored `x-rackbook-i18n` the
console cannot read (fix it in the schema file). Empty text is dropped, not refused. Keys the console does not know
inside an existing `x-rackbook-i18n` language (and languages it does not have) are kept.

Migrations: `{kind: "remove-field", field}` deletes the field from the records that have it;
`{kind: "fill-default", field, value?}` gives a new required field a value (the field default when `value` is
omitted) in the records that lack it. The plan lists what is on offer (`migrations`) and what it refused
(`refusals`: rename, layout, narrowing, shared-schema, field-in-use, not-empty, referenced, ...).

`DELETE /api/c/{collection}/{id}` answers 409 `referenced` with `references: [{collection, id, field}]` when other
records point at the record; `?clearReferences=true` removes those references in the same commit.

## Secret detection

Every write path scans what it is about to write (records, data types, passkey
and token names) and refuses it with

```json
{"error": "secret_detected", "message": "a possible secret was found; nothing was written",
 "findings": [{"rule": "github-token", "collection": "devices", "id": "web-1",
               "path": "/notes", "excerpt": "ghp_…"}]}
```

status `422`. `path` is the JSON pointer of the field (`in: "key"` is added when
the secret is a field name, and `path` is then its map). `excerpt` is at most the
first 4 characters of the match. The MCP write tools return it as a tool error
(`isError`; the new `records_*` tools carry `findings` in `details`, the
deprecated names return the body above), and the CLI exits 1. `GET /api/check` (and `rackbook
check`) report secrets already in the data as errors with `rule: "secret"`, the
same redaction and the message `possible secret (<rule>): <excerpt>`. Passkey
enrolment with a name that is a secret answers the same `422` before the
ceremony starts. Configure it under `secret_scan` in `rackbook.yml`; see the
README.
