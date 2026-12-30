# Rackbook

Git-native infrastructure ledger: schema-checked YAML as the source of truth,
with a web console, CLI and MCP server for humans and AI.

[中文说明](#中文说明)

Rackbook keeps the facts about your infrastructure — devices, addresses,
service ports, network plans, sites, conventions, to-dos — as plain YAML
files in a Git repository. It gives you:

- **`rackbook check`** — JSON Schema validation of every record plus
  cross-collection rules (unique keys, references, "this set equals that
  inventory group"), all declared in config. Run it in CI.
- **`rackbook serve`** — a web console (search, filter, sort, per-record
  detail pages with everything that references the record in tabs, rows you
  can open with the keyboard, in-place editing of enum / boolean / date cells,
  schema-driven create/edit/delete forms with searchable selects, tags and
  suggestions, a question before unsaved changes are left behind, and
  validation problems that lead to the field that is wrong; see [docs/design.md](docs/design.md) section 6). Every save is a Git commit with the editor's
  identity, pushed to your repository. Records live only in Git; what the
  server keeps for itself (local accounts, the audit log, preferences) is in
  `--state-dir`.
  - **Sign-in and roles**: single sign-on through any OIDC provider, and
    [local accounts](#local-accounts) beside it, with roles by name, group or
    app role ([Built-in login](#built-in-login-oidc)).
  - **History**: a hash-chained [audit log](#audit-log), one [Activity](#activity)
    timeline of commits and sign-ins, and field-level
    [record history](#record-history-restore-and-deleted-records) with restore.
  - **AI agents**: MCP at `/mcp`, with write tools for callers that may write,
    and a built-in OAuth authorization server for MCP clients.
  - **Infrastructure**: optional [`/infra` pages](#infrastructure-view-and-editors)
    to view and edit an Ansible + SOPS repository.
- **`rackbook mcp`** — a local, read-only MCP server over stdio
  (list, get, search, schema, check).
- **`rackbook export`** — Markdown, `llms.txt` and JSON.
- **`rackbook list/get/add/set/rm`** — scriptable edits from the terminal.

Edits touch only the lines of the record that changed: comments, blank lines
and formatting in your YAML stay exactly as you wrote them, so diffs stay
reviewable.

The console is in Simplified Chinese, Traditional Chinese and English
([Console language](#console-language)). Field labels come from the `title`
of each schema property, with translations next to it if you add them.

## Quick start

```bash
# binary from the releases page, or:
go install github.com/kazuhahub/rackbook/cmd/rackbook@latest   # API + CLI (console not embedded)

git clone https://github.com/KazuhaHub/rackbook && cd rackbook
rackbook check  --config examples/homelab/rackbook.yml
rackbook list   --config examples/homelab/rackbook.yml services --where device=web-hostco-ashburn-va-us-dc
rackbook export --config examples/homelab/rackbook.yml --format markdown
rackbook serve  --config examples/homelab/rackbook.yml --no-git   # http://127.0.0.1:8080
```

With Docker:

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/examples/homelab:/data" ghcr.io/kazuhahub/rackbook:latest \
  serve --listen 0.0.0.0:8080 --config /data/rackbook.yml --no-git --insecure-no-auth
```

Inside a container Rackbook listens on all interfaces, so it refuses to run
without authentication unless you pass `--insecure-no-auth` — only do that for
a local demo published on `127.0.0.1` as above.

`go install` builds without the web console (it is compiled from `web/` by
`make build`); release binaries and images include it.

## Your own ledger

A data repository needs a `rackbook.yml`, one JSON Schema per collection and
your YAML files, in any layout. `examples/homelab/` is a complete template:

```yaml
title: My ledger
collections:
  devices:
    title: Devices
    file: ledger/devices.yml        # a top-level YAML list…
    schema: schemas/device.json
    key: [name]                     # record id + uniqueness
    facets: [category, site]
  tailscale_ranges:
    file: ledger/networks.yml
    path: tailscale                 # …or a list under a key path
    schema: schemas/network-range.json
    key: [range]
rules:
  - ref: {from: services.device, to: devices.name, allow: [all]}
  - same_set:
      left:  {collection: devices, field: name, where: {managed: true}}
      right: {file: inventory/hosts.yml, path: all.children.managed.hosts, take: keys}
write:
  mode: push      # or: pr (opens a GitHub pull request per edit)
  branch: main
```

See [docs/design.md](docs/design.md) for every option and
[docs/api.md](docs/api.md) for the HTTP API.

## Deployment

Rackbook runs on a host you control, in its own clone of the data repository,
and pushes every edit. People sign in with any OpenID Connect identity provider
(Microsoft Entra ID, Keycloak, Authentik, Google, ...); a reverse proxy or
Cloudflare in front provides TLS.

1. **Deploy key.** Create an SSH key and add it to the data repository as a
   deploy key *with write access*. Clone the repository on the server with
   that key into a directory the container can write, e.g. `/srv/rackbook/repo`.
   (Or use a [GitHub App](#github-app-instead-of-deploy-keys) from v0.7.2 on.)
2. **Register the app with your IdP** as a confidential web client. The redirect
   URI is `<base-url>/auth/oidc/callback`, e.g.
   `https://ledger.example.com/auth/oidc/callback`. Note the issuer URL, the
   client ID and the client secret (Entra walkthrough: see
   [Built-in login](#built-in-login-oidc)).
3. **Configure `rackbook.yml`** in the data repository: the issuer, the client
   ID and **roles**. Nobody who matches no role gets in.

   ```yaml
   auth:
     mode: oidc
     oidc:
       issuer: https://keycloak.example.com/realms/home
       client_id: rackbook
       identity_claim: email            # must be controlled by the IdP, see below
     roles:
       admin:  [owner@example.com]
       editor: ["*@example.com"]
   ```

   The identity claim (default `preferred_username`) names the person in roles
   and in Git commits, so **it must be controlled by the IdP**, never editable
   by users or by tenants you do not trust: whoever can set it to someone
   else's address becomes that person. `email` is accepted only with
   `email_verified: true`. If your IdP cannot guarantee that, use
   `identity: subject` and match `oidc:<sub>` role entries instead.
4. **Run it.**

   ```yaml
   # compose.yaml
   services:
     rackbook:
       image: ghcr.io/kazuhahub/rackbook:1
       restart: unless-stopped
       command: >
         serve --listen 0.0.0.0:8080 --config /data/repo/rackbook.yml
         --trusted-proxy 172.16.0.0/12
       environment:
         RACKBOOK_AUTH: oidc
         RACKBOOK_BASE_URL: https://ledger.example.com
         RACKBOOK_OIDC_CLIENT_SECRET: ${RACKBOOK_OIDC_CLIENT_SECRET}  # from .env, never the repo
         RACKBOOK_OIDC_ISSUER: https://login.microsoftonline.com/<tenant-id>/v2.0   # the pins the secret belongs to:
         RACKBOOK_OIDC_CLIENT_ID: 00000000-0000-0000-0000-000000000000                # equal to auth.oidc in rackbook.yml
         RACKBOOK_SESSION_KEY: ${RACKBOOK_SESSION_KEY}                # openssl rand -base64 32
         RACKBOOK_COMMITTER: "Rackbook <rackbook@example.com>"
         GIT_SSH_COMMAND: ssh -i /data/deploy_key -o IdentitiesOnly=yes
       volumes:
         - /srv/rackbook:/data
       ports:
         - "127.0.0.1:8080:8080"
   ```

   Point your reverse proxy (Caddy, nginx, Traefik) or Cloudflare Tunnel at
   `127.0.0.1:8080` and terminate TLS there. `RACKBOOK_BASE_URL` is the public
   `https` URL: it is the base of the IdP redirect, the host of the session
   cookies, and it is used in `llms.txt`.
   `--trusted-proxy` lists the CIDRs of the proxy as the container sees it, so
   login and token rate limits use the real client address (the
   `CF-Connecting-IP` header) instead of the proxy's. Sessions are signed
   cookies (`RACKBOOK_SESSION_KEY`); the server keeps no state of its own.
5. **Passkeys.** Not for people who sign in through the identity provider: their second
   factor is the provider's own. `auth.passkeys` is ignored beside an OIDC provider (with a
   warning); see [SSO and passkeys](#sso-and-passkeys).
6. **AI agents.** `/mcp` and `/.well-known/oauth-protected-resource*`
   authenticate with their own bearer tokens (API tokens or OAuth access tokens,
   below); no proxy login is needed in front of them. Or run `rackbook mcp`
   locally against a clone.

### Alternative: Cloudflare Access

Optional. If you would rather have Cloudflare Access authenticate people, set
`auth.mode: cloudflare-access` (or `RACKBOOK_AUTH=cloudflare-access`).

1. In Cloudflare Zero Trust create a self-hosted application for the hostname
   with a policy for the people allowed in. Note your team name
   (`<team>.cloudflareaccess.com`) and the application's **AUD tag**.
2. Run the same compose service with `RACKBOOK_AUTH: cloudflare-access`,
   `RACKBOOK_CF_TEAM` and `RACKBOOK_CF_AUD` instead of the OIDC variables.
   Rackbook verifies the `Cf-Access-Jwt-Assertion` header on every request
   (signature, issuer, audience, expiry), so a request that bypasses Access is
   rejected, and uses the `email` claim as the Git author. Restrict who may edit
   with `auth.editors` or `auth.roles` (below); everyone else Access lets in can read.
3. Access login must not sit in front of the bearer-token endpoints: add an
   Access **Bypass** policy for exactly `/mcp`, `/.well-known/oauth-protected-resource`
   and `/.well-known/oauth-protected-resource/mcp` (the rest stays protected).
   Or give an agent an Access service token and send `CF-Access-Client-Id` /
   `CF-Access-Client-Secret` with its MCP requests.

Rackbook fetches the remote every minute, so changes pushed from elsewhere
appear without a restart. If someone changed the same record in the meantime,
the console shows a conflict instead of overwriting it.

### Roles

```yaml
# rackbook.yml
auth:
  roles:
    admin:  [owner@example.com]
    editor: ["*@example.com", "mcphub:alice"]
    viewer: ["*"]
```

Entries are exact identities, `*@domain`, `mcphub:<username>`, `group:<id>`, `app-role:<value>`,
`local:<username>` or `local:*` (local accounts, see [Local accounts](#local-accounts)) or
`*` (anyone authenticated), matched case-insensitively (except `app-role:`, which is exact and
case-sensitive); the highest role wins.
Viewers read, editors also create, edit and delete records, admins also do
administrative actions. Without a `roles` block every authenticated identity
is an editor, and `auth.editors` keeps working. Matching folds ASCII case only.
MCPHub users match only `mcphub:<username>` entries (or `mcphub:*`), plus
exact/`*@domain` entries only for a *verified* e-mail address (the token's `email` with `email_verified: true`, or an issuer marked `emails_verified: true`) if `auth.mcp.match_email: true`; a username that merely looks like an address never matches. Roles are read from the
current config on every request, so a change pulled from Git applies at once; for `group:` and
`app-role:` entries what is read at once is the entry, while the claims it is matched against are
read at sign-in (see [Roles from the identity provider's claims](#roles-from-the-identity-providers-claims)).
`/api/meta` reports `user.role`, `user.canEdit` and `user.canAdmin`.

`local:` entries match only a local account (`user.authMethod: local`), and no other kind of entry does:
`*` and `*@domain` never reach a local account, and an identity from single sign-on, MCP, an OAuth issuer or a
token that is merely called `local:alice` matches nothing (single sign-on refuses such a name at sign-in). The
username in an entry is lower case, 1 to 32 characters of letters, digits, `.`, `_` and `-`, starting with a letter; the
entry is compared case-insensitively. A local account has a role only while it is active, restricted or
passkey-only: a disabled, removed, invited or reset account has none, on every path (session, API token, OAuth grant
and access token), at once. Without a `roles` block a local account has no role (the "everyone is an editor"
default is for the people the file does not know), so a deployment with local accounts needs one.

#### Auditors

```yaml
# rackbook.yml
auth:
  roles: { … }
  auditors: ["group:<entra-group-id>", "audit@example.com"]
```

An **auditor** is not a fourth role. The roles are a scale (viewer < editor < admin, the highest wins);
auditing is a separate capability granted by its own list, `auth.auditors`, which takes the same entries as a
role list (an identity, `*@domain`, `group:<id>`, `app-role:<value>`, `oauth:<alias>:<user>`,
`mcphub:<username>`, `oidc:<sub>`, `*`) and the same validation (`rackbook check` reports a bad entry under `auth.auditors`). It is read from the
current config on every request, like the roles, so a change pulled from Git applies at once.

- **What it adds.** Seeing and exporting the audit areas of [Activity](#activity) (sign-ins, refusals,
  `.rackbook/` commits and their diffs, the client address of an audit event), and the audit log status and
  banner. Nothing else: an auditor cannot acknowledge a chain problem (that stays admin-only), cannot reveal
  a secret, and cannot write.
- **The viewer floor.** Somebody on the list with no role gets viewer access to records. Somebody on the list
  who has a role keeps it, so an auditor who is also an editor still edits, and sees *Restore*; an auditor
  without the editor role never does (every write route answers `403`).
- **An admin is not automatically an auditor.** Admins already see everything auditors see, so in practice the
  only difference is the label: `user.auditor` in `/api/meta`, and the *Auditor* badge on the account page,
  appear only for people who are on the list.
- **Tokens and grants.** An API token carries the capability of the person who made it for as long as that
  person is on the list *by identity* (a name or `*@domain`; a `group:` or `app-role:` entry does not count, as
  it does not for the role, see [API tokens](#api-tokens)); removing them takes it away at the next request. An
  OAuth/MCP grant keeps the claims of the sign-in that approved it for `claims_absolute`, then is evaluated by identity entries alone. Neither can reach the activity or audit
  routes anyway (tokens are limited to record paths).
- **Older servers** ignore `auth.auditors` (the file is not decoded strictly), so on them it grants nothing.
  Bump the Rackbook version in the ledger's CI first so that CI checks the key.
- `app-role:<value>` entries work here as in a role list. An auditor by group or app role has the capability
  for as long as the session lasts (see `claims_absolute` below), and `role_changed` records the flag too.

For `/infra` with `--infra-dir`, `auth.auditors` is also the list of infra auditors (see *Who is an infra administrator with `--infra-dir`*); with the old `--infra-repo` they are a separate deploy flag, `--infra-auditors` (deprecated, see below).

#### Editing roles in the console

An administrator edits the lists in **Users → Roles**: the three role lists and `auth.auditors` as lists of
entries, each with its kind (a person, `*@domain`, everyone, `group:`, `app-role:`, `oidc:`, `mcphub:`,
`oauth:`) and a short explanation. Add an entry with a kind and a value (the form gives quick hints as you type; the
server's parser, the one `rackbook check` uses, decides on preview and save), remove it, or move it between the three roles. **Preview changes** shows the
unified diff of `rackbook.yml`, what **you** would be afterwards (*Admin (by name)*), and warnings; **Save**
then makes the change, with an optional commit message. The page is for administrators on a console session
only: it is hidden for anyone else and the server answers `403` regardless (an auditor or an editor included).

**Change role** on a row of the **Sign-ins** tab does the same for one person: pick Admin, Editor, Viewer or no entry of their own, see what
they will be and what changes in `rackbook.yml`, and save. It only changes the entry that names the person, and the highest list with any
match wins: an own entry never lowers a role that a group, an app role, `*@domain`, `*`, `local:*` or the legacy `auth.editors` gives, and
the dialog says so. Above 8 people the list has a search box and role filters.

- **One commit, as any other edit.** Saving is a single commit to `rackbook.yml` through the normal write path,
  with the `Edited-by` and `Edited-via` trailers and the audit `commit` event; the subject is
  `roles: admin +alice@x, editor -bob@x` unless you write your own. In `write.mode: pr` it opens a pull request
  instead (the response and the page say so, with the link) and nothing changes until it is merged; with
  `--read-only` the page can preview but not save. Activity shows the commit like any other change to
  `rackbook.yml`, and the `role_changed` events that follow are the lazy ones described
  [below](#roles-from-the-identity-providers-claims): they are written at each affected person's next request.
- **Comments and layout stay.** The lists are changed in place (`internal/yamledit`): only the lines of the
  entries that change are touched, the comments, the order of the keys and the style of each list (a block
  list, or `[a, b]` on one line) stay. A list that ends up empty is written as `key: []`; a key that is missing
  (`viewer`, `auditors`) is added at the end of its mapping. A layout the console cannot edit safely (a flow list
  spread over several lines, an anchor or alias, a list whose items are not plain strings) is refused with
  `422 unsupported` and the name of the list: edit that one by hand. Entries that stay keep their order; new ones
  go at the end.
- **What it refuses.** At least one `admin` entry must remain (`last_admin`). **You must still be an admin
  after the change, and an admin through an entry that names you**: the editor evaluates your own session (your
  identity and the claims of your sign-in) against the new lists, and refuses with `self_lockout` when you would no
  longer be an admin (you removed or downgraded your own entry) and with `self_lockout_claims` when you would be an
  admin only through a `group:` or `app-role:` entry. An entry that names you is an exact identity, `*@domain`,
  `oidc:` or `*`: those are what an API token of yours and a session past `claims_absolute` are evaluated by
  (see [API tokens](#api-tokens)), so an admin who is one only by group would be locked out there. One consequence:
  an admin by group alone can read the page but can save only a change that also adds their own name to `admin`. Invalid
  entries (`invalid_entries`: the parser's messages, plus no control characters and at most 256 bytes an entry)
  and a `rackbook.yml` that does not load (`config_degraded`; the lists shown are those of the last file that
  loaded) are refused too. A stale draft is a `409 conflict`: the page offers to reload.
- **Version.** `version` is a hash of the four lists, not of the file, so an unrelated edit of `rackbook.yml`
  (a module setting, a comment) never makes a draft stale, while a change to a list does. The edit is made on the
  newest tip: if the remote moved meanwhile it is made again there, and checked against the lists as they are
  then.
- **Warnings.** An entry that can match nobody here (`group:`, `app-role:` or `oidc:` without single sign-on, an
  `oauth:` alias that is not in `auth.mcp.trusted_issuers`, `mcphub:` without an MCPHub issuer, `local:` while local
  accounts are not available, a `local:` name that has no account, or whose account is disabled or removed), a
  wide entry in `admin` or `editor` (`*`, `*@domain`, `mcphub:*`, `oauth:<alias>:*`, `local:*`), an entry also in another role (the highest wins), and, in
  the preview, an added identity or `*@domain` entry that nobody in `audit/identities.json` matches, which is
  usually a typo. Group and app role entries cannot be checked: their claims are not kept.
- **Pull request mode.** Last-admin and self-lockout are checked for each pull request against the tracked
  branch as it is when the request is made. Two role pull requests opened from the same version can together remove
  every admin, or the last admin entry that names someone. Whoever merges role pull requests must look at them in
  order (the second needs a fresh look after the first is merged). Rackbook does not list open pull requests, so the
  preview cannot warn that another one is open.
- **Preview shows every refusal.** That includes a value the secret scan blocks (`secret_detected`), and entries
  with invisible or direction-changing Unicode characters (zero-width, bidi overrides, line separators) are invalid.
- **`auth.mode: none`.** With no sign-in, whoever can reach the console is an administrator, here as for every other
  admin write (data types, modules, tokens); the page shows a warning banner. Put a proxy or a real sign-in in front
  before relying on roles.
- **Legacy `auth.editors`.** The v0.1 list still makes its entries editors. The page lists them read-only
  (`GET` returns `editors`): change them in `rackbook.yml` by hand.
- **Tokens and grants never reach it.** The API token layer reaches only the record paths, and the handler also
  refuses a token, an OAuth or an MCPHub credential, so only a person's console session can edit roles.
- **`/infra`.** With `--infra-dir` the `admin` list and `auth.auditors` edited here **are** the infra administrators
  and auditors, so the editor refuses an entry that is not exact in those two lists (a `not_exact` error naming the
  entry; see *Who is an infra administrator with `--infra-dir`*). With the old `--infra-repo` the administrators and
  auditors come from deployment flags (`--infra-admins`, `--infra-auditors`), not `rackbook.yml`, so the editor does not
  show or touch them (the page says so, and names the one group or app role each flag has, if any; see *Infra
  administrators by one group or app role*).

Local accounts appear as `local:<username>` entries. `GET /api/admin/roles` has a `local` object,
`{available, accounts: [{username, name, state}]}`, so the console can offer them by name (nothing of an account's
credentials is in it). The last-admin rule counts the admin entries somebody can sign in through: a `local:` entry
counts only while local accounts are available and the account (for `local:*`, some account) is not disabled or
removed, so an edit that leaves no such admin is refused as `last_admin`; an admin list that already had none is not
refused for an unrelated edit. The self-lockout rules evaluate a local administrator on their own session like any
other.

### Any OAuth provider: MCP and MCPHub

`/mcp` is an OAuth 2.0 **protected resource** (RFC 9728). Users sign in to an
authorization server you already run (or to Rackbook's own, see
[below](#built-in-authorization-server-no-external-issuer)); Rackbook never sees a
password. It verifies the access tokens the server issues, offline, and applies
the same `auth.roles` as the console. Tokens are
accepted **only on `/mcp`** (never as a console login, never on `/api`).

```yaml
# rackbook.yml
auth:
  roles:
    admin:  [owner@example.com]
    editor: ["mcphub:alice", "oauth:entra:bob@example.com"]
    viewer: ["mcphub:*"]
  mcp:
    resource: https://ledger.example.com/mcp      # the public URL of /mcp
    name: Kazuha Hub RackBook MCP                 # optional: display name offered to MCP clients (see below)
    trusted_issuers:
      - issuer: https://mcp.example.com            # MCPHub
        kind: mcphub                               # alias defaults to "mcphub"
      - issuer: https://login.microsoftonline.com/<tenant-id>/v2.0   # Entra ID
        alias: entra
        audience: api://<application-id>           # Entra's aud; default: resource
        require_typ_at_jwt: false                  # Entra access tokens have typ JWT
        username_claim: preferred_username
      - issuer: https://sso.example.com/realms/ledger                # Keycloak
        alias: keycloak
        username_claim: preferred_username
    scopes: {write: "rackbook:write"}              # default; read: "" = no scope needed
    match_email: false
    direct_push: []                                # see "What agents may write"
```

Per issuer: `algorithms` (default ES256, RS256, PS256, EdDSA; `HS*` and `none` are
a config error), `require_typ_at_jwt` (default true: RFC 9068 `typ: at+jwt`;
with false `typ: JWT` or none is accepted too, but an ID token is still
refused: its `aud` is not the configured audience, it has neither `scope` nor
`scp`, or it has `at_hash`, `c_hash`, `nonce` or `auth_time` and no scope),
`emails_verified` (the issuer only puts verified addresses in `email`), `audience`, `username_claim` (default `sub`), `scope_claim` (default:
`scope`, then `scp`, as a space-separated string or an array), `jwks_url`
(default: `jwks_uri` from the issuer's metadata).

**Verification.** `iss` and `aud` must match exactly (`aud` may be an array
that contains it), `exp` and `sub` are required, `iat`/`nbf` are honoured with 60 s
of skew. The issuer's metadata is fetched from RFC 8414
`/.well-known/oauth-authorization-server`, then OIDC
`/.well-known/openid-configuration` (path rules for issuers with a path like
`/v2.0` or `/realms/x` are followed), over HTTPS (plain HTTP only for
localhost); its `issuer` must equal the configured one. Keys are cached and
refetched at most once a minute, on an unknown `kid`.

**Opaque tokens (RFC 7662 introspection)** are supported per issuer:

```yaml
        introspection: {client_id: rackbook, client_secret_env: RACKBOOK_INTROSPECTION_SECRET}
```

(`endpoint` defaults to `introspection_endpoint` from the metadata.) The token
must be `active` with matching `iss`, `aud`, `exp`; answers are cached for 60 s
(refusals for 10 s, in a bounded cache). An opaque token is sent to one issuer
only: the one whose `introspection.token_prefix` it starts with, or the single
introspecting issuer. With several introspecting issuers every one needs a
`token_prefix`. Failed attempts are rate-limited per client like API tokens.

**Roles.** The user is the `username_claim` (folded to ASCII lower case) and is
matched like a console identity, with entries that name the issuer:
`mcphub:<user>` for `kind: mcphub`, `oauth:<alias>:<user>` for others (`*`
matches anyone of that issuer). Plain e-mail and `*@domain` entries match
these users only with `match_email: true` and a verified e-mail (see above). A scope can only narrow the role:
without the write scope the write tools are refused; viewers never write.
`/mcp` also still accepts a console login (the session cookie) as before.

**Responses.** A missing or invalid token gets `401` with
`WWW-Authenticate: Bearer resource_metadata="https://ledger.example.com/.well-known/oauth-protected-resource"`;
a valid token that grants no role gets `403` with `error="insufficient_scope"`.
The metadata (`/.well-known/oauth-protected-resource`, also under `/mcp`
as RFC 9728 asks) lists the resource, the issuers, the scopes and
`bearer_methods_supported: ["header"]` and `resource_name`.

`auth.mcp.name` (optional, at most 100 characters, no control, invisible or
line-separator characters) is the display name Rackbook offers to MCP clients:
as `resource_name` in that metadata and as the MCP server title
(`serverInfo.title`; the machine name stays `rackbook`), for clients that
display them. Without it the name is `branding.name` plus " MCP" (what the
sign-in page shows), or "Rackbook MCP" when there is no branding name; the site
`title` is not used unless you set it here yourself, because the metadata is
public before login. After a config reload the metadata changes at once on the
server but may be cached for up to 5 minutes (`Cache-Control: max-age=300`);
`serverInfo.title` is read at start, so it changes at restart.

#### MCPHub

1. In MCPHub add the Rackbook URL to `systemConfig.oauthServer.externalResources`:
   `{"resource": "https://ledger.example.com/mcp", "name": "Rackbook", "allowedClients": []}`
   (empty `allowedClients` = any registered client).
2. Set MCPHub's public base URL (`install.baseUrl` / `INSTALL_BASE_URL`); it
   issues tokens only then, because that is the `iss` Rackbook checks.
3. Register Rackbook as an upstream: type `streamable-http`, URL
   `https://ledger.example.com/mcp`, OAuth with `identityMode: personal`, so every
   user calls Rackbook with their own token.
4. Put users in `auth.roles` as `mcphub:<username>`.

**Network.** `/mcp` and `/.well-known/oauth-protected-resource*` validate bearer
tokens themselves, so no proxy login is needed in front of them. MCPHub can call
Rackbook over the public URL, the local network or Tailscale.

#### Entra ID and Keycloak

Entra: register an API (Expose an API, application ID URI `api://<id>`, scope
`rackbook.write`), set `accessTokenAcceptedVersion` to 2 in the manifest, and
use the issuer `https://login.microsoftonline.com/<tenant>/v2.0`, `audience:
api://<id>` and `scopes: {write: rackbook.write}`. Keycloak: use the realm URL
as issuer, add an audience mapper for the resource and a client scope
`rackbook:write`.

#### Connecting clients

Clients discover the authorization server from the protected resource
metadata, so they need only the URL. They must support OAuth for MCP with
dynamic client registration or a pre-registered client at your issuer.

```sh
# Claude Code
claude mcp add --transport http rackbook https://ledger.example.com/mcp
# then /mcp inside Claude Code to sign in

# MCP Inspector
npx @modelcontextprotocol/inspector
#   Transport: Streamable HTTP, URL: https://ledger.example.com/mcp, then "Open Auth Settings"
```

#### Built-in authorization server (no external issuer)

If you have no MCPHub, Entra or Keycloak, Rackbook can be the authorization
server itself. People approve each MCP client once in the console; the client
then keeps working across restarts, until the grant is revoked, the person loses
their role, or it goes 90 days unused. It works with the same `auth.roles` as
the console. How it works, with a plain-language paragraph per mechanism (PKCE,
resource binding, client metadata documents, registration, refresh rotation, the
state file and lock, the signing key): [docs/oauth-server.md](docs/oauth-server.md).

```yaml
# rackbook.yml
auth:
  mcp:
    resource: https://ledger.example.com/mcp
    builtin_issuer: {enabled: true}      # defaults: idle_expiry 90d, refresh_reuse_grace 60s,
                                         # dynamic_registration true, allowed_clients []
```

```sh
rackbook serve --state-dir /var/lib/rackbook --base-url https://ledger.example.com ...
```

`--state-dir` keeps `oauth-grants.json` and the generated signing key
(`oauth-signing-key.pem`, replace it and restart to rotate); `--base-url` is the
issuer. Both are required, and one server at a time may use a state directory
(a lock). Behind Cloudflare Access, bypass `/mcp`,
`/.well-known/oauth-protected-resource*`, `/.well-known/oauth-authorization-server`,
`/oauth/token`, `/oauth/register` and `/oauth/jwks`, and keep the rest behind the
login. Connect a client by giving it the `/mcp` URL; it finds the rest itself
and opens the console's consent page in the browser:

```sh
# Claude Code
claude mcp add --transport http rackbook https://ledger.example.com/mcp
# then /mcp inside Claude Code and choose "Authenticate"

# MCP Inspector
npx @modelcontextprotocol/inspector
#   Transport: Streamable HTTP, URL: https://ledger.example.com/mcp, then "Open Auth Settings"
```

```jsonc
// VS Code: .vscode/mcp.json (or "MCP: Add Server" > HTTP)
{ "servers": { "rackbook": { "type": "http", "url": "https://ledger.example.com/mcp" } } }

// Cursor: ~/.cursor/mcp.json (or the project's .cursor/mcp.json)
{ "mcpServers": { "rackbook": { "url": "https://ledger.example.com/mcp" } } }
```

VS Code and Cursor ask you to sign in when the server starts. The grants are
listed on **My account** (yours) and on the **Authorized clients** admin page
(everyone's), each with a revoke button. Writes through MCP follow the same
rules as before: pull requests by default.

#### What agents may write

#### MCP tools

Tool names are `<family>_<verb>`; the full surface is specified in
`docs/mcp-surface.md`. Start with `ledger_info` (server version, families, who
you are, limits, deprecated tools).

| family | tools |
|---|---|
| `ledger` | `ledger_info`, `ledger_search`, `ledger_check`, `ledger_export` |
| `collections` | `collections_list`, `collections_describe` |
| `records` | `records_query`, `records_get`, `records_create`, `records_update`, `records_delete`, `records_apply` |
| `history` | `history_list`, `history_diff` |
| `expiry` | `expiry_list` |
| `sshkeys` | `sshkeys_propose` (only where it is offered, see *What agents may write*) |

Lists and searches are paged with `cursor` / `next_cursor` (default 50, at most
500 per page, 100 for history). Tool errors are results with `isError` and
`{error, message, details?}`, using the HTTP API's codes. The server also offers
the resources `rackbook://info`, `rackbook://collections`,
`rackbook://collections/{collection}`, `rackbook://records/{collection}/{id}`
(percent-encode the id), `rackbook://export/markdown` and `rackbook://llms.txt`,
and the prompts `audit_record`, `prepare_change` and `explain_collection`.

The v0.2 tool names still work, from v0.6.0 until v0.17.0, as deprecated aliases with their old
arguments and result shapes, and are removed in **v0.17.0**:

| deprecated | use |
|---|---|
| `list_collections` | `collections_list` |
| `get_schema` | `collections_describe` |
| `list_records` | `records_query` |
| `get_record` | `records_get` (`include` replaces the always-on backrefs) |
| `search` | `ledger_search` |
| `check`, `list_problems` | `ledger_check` (one tool for both) |
| `export_markdown` | `ledger_export` |
| `record_history` | `history_list` |
| `create_record`, `update_record`, `delete_record` | `records_create`, `records_update` (`hash` is now `expected_hash`), `records_delete` |

Each alias's description starts with `Deprecated: use <new>; removed in v0.17.0`,
and `ledger_info.deprecated` lists them. `tools/list` shows the write tools only
to callers whose role and scopes allow them.

#### What agents may write

**SSH keys.** With the infra editors on (`--infra-write`, with `--infra-dir` or `--infra-repo`), no `--read-only` and the
built-in authorization server, `/mcp` also has `sshkeys_propose`. It takes one public key line and a name, and changes
nothing: the key waits in the server's memory for one hour (at most 5 per person), and the person finds it on the SSH keys
page, checks its fingerprint on the computer that owns it, chooses the hosts and saves it like any other key. The tool is
offered only to a client the person approved on the built-in server's consent page, with the write scope, while that person
has the console role `admin`; no other credential (an outside issuer, MCPHub, an API token) sees it. With `--infra-repo`, an
administrator who is not in `--infra-admins` can leave a proposal that nobody will see; it is gone after an hour. Write grants
that administrators approved before this tool existed have it without a new approval.

For records, MCP offers `records_create`, `records_update` and `records_delete` (same
validation and conflict rules as the API, `expected_hash` from `records_get`).
Each takes `dry_run: true` (the diff, the validation result and whether it would
be a direct push or a pull request, writing nothing) and an optional
`idempotency_key` (a repeat with the same key and arguments within 24 hours
returns the first result; kept in memory, lost on restart). `records_delete`
takes `clear_references`. `records_apply` writes records that belong together (a
device with its addresses and services): 1 to 50 creates and updates that may
refer to each other in any order, written as one commit or one pull request, or
not at all. If one of them needs a pull request, all of them go into it, and
every refused item is listed with its reason. It does not delete. Restoring a
record from its history stays per record; to undo a whole batch, `git revert`
its commit. A write returns `{change: {kind: commit|pull_request,
id, url?}, record?}`; the read tools `history_list` and `history_diff` show what
changed, and `ledger_check` reports what pauses writes. Writes by an OAuth user or an
API token are **contributor level**: each one opens its own pull request from
`rackbook/mcp/<user>/<yyyymmdd-hhmmss>` (needs `RACKBOOK_GITHUB_TOKEN` with
pull-request permission), and the commit carries `Edited-by: <user>` and
`Edited-via: mcp (MCPHub, client <client_id>)` (`mcp (<alias>, client ...)`
for other issuers). **Deletes are always pull requests.** Create and update can
go straight to the tracked branch only where an admin allows it:

```yaml
auth:
  mcp:
    direct_push:
      - {users: ["mcphub:alice", "oauth:entra:bob@example.com"], collections: [todo]}
      - {roles: [admin], collections: ["*"]}
```

For admins there is a switch in the console: **Commit admins' MCP changes directly**, under *AI clients (MCP)* on the
[Sign-in & security page](#the-sign-in--security-page). Turning it on adds the second entry above,
`{roles: [admin], collections: ["*"]}`; turning it off removes that entry. Entries written by hand are listed there and
never changed, and they still apply while the switch is off. It covers every AI client an admin has signed in to and given write access; API tokens keep
their own write mode. Deletes are pull requests either way. With `write.mode: pr` it has no effect.

`direct_push` users are method-gated: `mcphub:<user>` matches only MCPHub
users, `oauth:<alias>:<user>` only that issuer's, and a plain e-mail address
only with `match_email` and a verified e-mail; a bare username is a config
error.

If the server is in `history_rewritten`, `config_error` or dirty state, the
tools return the API's errors and writes are paused.

### API tokens

For scripts that do not use an OAuth provider, admins create tokens in the
console (**令牌**) or with `POST /api/admin/tokens`. A token is `rbk_` and 43
random base62 characters, shown once; `.rackbook/tokens.yml` in the data repo keeps
only its SHA-256 (committed as `rackbook(auth): create token <name>` /
`revoke token <name>`). Send it as `Authorization: Bearer rbk_...` to `/api/*`,
`/mcp`, `/export.*` and `/llms*`; it is never a console login.

- Scope `read`, or `write` (create/update/delete, optionally narrowed to
  `collections` and `actions`). A token never exceeds its **creator's current
  role**: if the creator is demoted the token shrinks, if the creator loses
  every role it stops working (the token list warns). Tokens never manage tokens,
  data types or users.
- **A token works through a role its creator holds by identity**: an exact entry, `*@domain`, `oidc:<sub>`
  or `*`. The creator is evaluated again on every request with the sign-in method recorded in the token, and
  the claims of their sign-in are not kept, so `group:` and `app-role:` entries never count, and `oauth:` and
  `mcphub:` entries never match (those identities do not sign in to the console). So a token cannot be made
  by an admin whose role (for what the token is to do: read needs viewer, write needs editor) comes only
  from a group or an app role: `POST /api/admin/tokens` answers `403 creator_role_from_claims` and the
  console says why. Ask an admin to list you by name in `auth.roles`. A token whose creator later loses the
  identity entry stops working, like any role loss (`creator_no_role` in the list). The same rule holds for
  the auditor capability: a token carries it only while its creator is on `auth.auditors` by identity.
- Writes by a token are pull requests (`rackbook/token/<name>/<time>`) and
  deletes always are. An admin may give a token `write_mode: push` for
  create and update on named collections; it only counts while the creator is
  still an admin. Trailers: `Edited-by: <creator>`, `Edited-via: rackbook
  (token:<name>)` (`mcp (token:<name>)` over `/mcp`).
- A `certs` module on the server's own host needs no token: the deployment
  makes a credential there and passes it with `serve --module-secret-file
  NAME=PATH` ([docs/modules.md](docs/modules.md), section 8.1).
- API tokens reach only `/mcp`, record and collection reads and writes
  (`/api/c/…`, `/api/meta`, `/api/check`, `/api/history`, `/api/expiring`), exports and
  `/llms*`. Account, passkey, user, token and type endpoints refuse them.
- Failed attempts are rate-limited per client IP (10 per minute, then `429`);
  the console login endpoints use the same client address, IPv6 counted per
  /64. The IP is the connecting address; `CF-Connecting-IP` is believed only
  from proxies listed in `--trusted-proxy` (CIDRs).
- `rackbook token list` and `rackbook token revoke <name> [--commit|--push]`
  work on the file directly. "Last used" is kept in memory, or across restarts
  in `<state-dir>/token-use.json` when `serve --state-dir` (`RACKBOOK_STATE_DIR`)
  names a writable directory outside the data repository (e.g. `/data/state`).
  The same directory keeps `preferences.json` (each person's console language).

### GitHub App instead of deploy keys

Instead of SSH deploy keys (and `RACKBOOK_GITHUB_TOKEN`), one GitHub App can
serve both repositories Rackbook uses: the data repository and, with
`--infra-repo`, the infra repository. Rackbook then fetches and pushes over
HTTPS with short-lived installation tokens, each requested for one repository
and the permissions that use needs (`contents: write` to push the ledger,
`pull_requests: write` only to open a pull request, `contents: read` for the
infra clone, which Rackbook only reads; `contents: write` for it only when the
[infra editors](#infrastructure-view-and-editors) are switched on with `--infra-write`).
Without the flags below nothing changes.

| Flag / environment | Meaning |
|---|---|
| `--github-app-id`, `RACKBOOK_GITHUB_APP_ID` | The App ID (a number, on the App's settings page) |
| `--github-app-key-file` | The App's private key (PEM). Instead: `RACKBOOK_GITHUB_APP_KEY` holds the PEM itself, or a systemd credential named `github-app-key` (`LoadCredential=github-app-key:/path/key.pem`). Never put the key in a flag value, in `rackbook.yml` or in Git |
| `--github-api` | REST base URL, only for GitHub Enterprise Server (default `https://api.github.com`; must be https). Tokens go only to `origin` URLs on that API's host (`github.com` for the default); `--github-repo` must match `origin` when an App is used |

The installation id is looked up from each repository and cached; tokens live in
memory only and are renewed 5 minutes before they expire. The token reaches git
through the environment of that one command, never in a command line, a log, the
remote URL or `.git/config`. An ssh-style `origin` is used over https for these
commands only. In compose, mount the key read-only and drop `GIT_SSH_COMMAND`:

```yaml
    command: >
      serve --listen 0.0.0.0:8080 --config /data/repo/rackbook.yml
      --github-app-id 1234567 --github-app-key-file /run/secrets/rackbook_app.pem
    secrets: [rackbook_app]
```

`--infra-ssh-key` and an App are two ways to fetch the infra clone; give only one.

#### Creating the GitHub App

1. In the organization: **Settings → Developer settings → GitHub Apps → New
   GitHub App**.
2. **GitHub App name**: e.g. `rackbook-<org>` (names are global). **Homepage
   URL**: any page you control, e.g. the repository URL.
3. **Webhook**: untick *Active*. Rackbook needs no webhook. Leave the callback
   URL and user authorization options empty.
4. **Repository permissions**: **Contents: Read & write**. Add **Pull requests:
   Read & write** only if you use pull-request mode (`write.mode: pr`) or
   contributor-level MCP writes. *Metadata: Read* is added automatically. No
   organization or account permissions.
5. **Where can this GitHub App be installed?** *Only on this account*.
6. Create it, note the **App ID**, then **Generate a private key**: a `.pem`
   file downloads once. Store it with mode `0600` (or as a secret), never in a
   repository.
7. **Install App** on the organization, choose **Only select repositories** and
   pick the ledger repository and the infra repository, nothing else.
8. Start Rackbook with `--github-app-id <App ID>` and the key. Remove the old
   deploy keys from both repositories once it works.

### Rackbook never force-pushes

Rackbook never runs `git push --force`, `--force-with-lease`, a `+refspec`,
`--mirror` or a branch/tag deletion, and never resets anything on the remote.
Every push is a plain fast-forward of one branch; if the remote moved, the edit
is re-applied on the new tip, and if that keeps failing you get a conflict
error. Tests enforce this on every git command the code runs.

It also notices when somebody else rewrites the remote's history. The server
remembers the last remote commit it accepted (`.git/rackbook-last-good` in its
clone). If `origin/<branch>` stops being a descendant of it, Rackbook pauses
all writes (HTTP `503 history_rewritten`, also for the CLI and MCP), keeps
serving the last good commit read-only without touching its clone, logs an
error and shows a red banner in the console. After checking the new history, an
administrator resumes with the banner's confirm button
(`POST /api/admin/accept-remote`) or
`rackbook serve --accept-remote <commit-of-the-current-remote-tip>`; in a plain
clone use `rackbook accept-remote <commit>` (it only records the base and never
touches your work tree). Accepting is refused unless a rewrite is active and the
new tip's config loads. The server's clone must contain only tracked files:
anything else makes writes fail with `repo_dirty` rather than risk overwriting it.

## Infrastructure view and editors

Rackbook can also show a repository of Ansible code with SOPS-encrypted secrets, and the status
of the infra hub that applies it, on its own pages under `/infra`. With `--infra-write` the same
people can also edit parts of that repository from the console (see *Editing the infra
repository* below). It is off unless `--infra-repo` or `--infra-dir` is given.

The infra tree is read from a clone of its own (`--infra-repo`), or, when the ledger carries it, from a directory of the
data repository (`--infra-dir`, see *Infra inside the data repository* below).

```
rackbook serve --auth oidc … \
  --infra-repo /data/infra --infra-branch main \
  --infra-admins me@example.org \
  --infra-auditors audit@example.org \
  --infra-oidc-issuer https://login.microsoftonline.com/<tenant>/v2.0 \
  --infra-oidc-client-id <the console's application ID> \
  --infra-oidc-tenant <the Entra tenant ID> \
  --hub-status-file /run/hub/status.json
```

| Flag | Meaning |
|---|---|
| `--infra-dir` | A directory inside the data repository (for example `infra`), instead of `--infra-repo`: one clone, one GitHub App installation. **The infra administrators are the `admin` list of `auth.roles` and the infra auditors are `auth.auditors`** (exact entries only, read from the live `rackbook.yml`); `--infra-admins` and `--infra-auditors` are refused with it (see *Who is an infra administrator with `--infra-dir`*). Rackbook reads `/infra` from that directory of the ledger clone (kept fresh by the ledger's own pull) and, with `--infra-write`, commits the infra edits there, **only under that directory**, through the same commit path as every other write and with the data repository's credential. It cannot be combined with `--infra-repo`, and `--infra-branch` and `--infra-ssh-key` do not apply (the ledger's branch and credential are used). It needs the data repository to be a Git clone (not `--no-git`); `--infra-write` also needs an origin and `--github-app-id`. The other `--infra-*` flags, the pins and the editors work as for `--infra-repo`. See *Infra inside the data repository* |
| `--infra-repo` | A git clone of the repository, made once by you (Rackbook does not clone). Every `--pull-interval` Rackbook runs `git fetch` and resets the clone to `origin/<branch>`; local changes in it are discarded. It pushes only with `--infra-write`, and then only commits made by the editors. It must not be, or sit inside, the ledger clone |
| `--infra-branch` | The branch followed, and the branch the editors commit to (default `main`) |
| `--infra-ssh-key` | (Or use the [GitHub App](#github-app-instead-of-deploy-keys): its token for this clone is `contents: read`, and `contents: write` only for an edit.) The private key (give it a read-only deploy key) used to fetch this clone, and only this clone. It cannot be combined with `--infra-write`. It reaches git in `GIT_SSH_COMMAND` in the environment of the git process, not on a command line; a `known_hosts` file beside the key is used with strict host key checking when it exists |
| `--infra-admins` | Comma-separated exact identities (no wildcards) who may use `/infra`, and optionally **one** `group:<id>` or `app-role:<value>` entry (see *Infra administrators by one group or app role*). This is **not** `auth.roles`, and it is never read from `rackbook.yml`, so nobody can grant it by editing the ledger. Needs `--auth oidc`: only a person who signed in with the console's OIDC login counts. API tokens (also the token of a listed person), MCP clients, OAuth access tokens, MCPHub, local accounts, passkey and Cloudflare Access identities are answered `403 forbidden`. Any other kind of entry (`*`, `*@domain`, `oauth:`, `mcphub:`, `local:`), a second claim entry, and a claim entry without the issuer, client and tenant pins are refused when the server starts |
| `--infra-auditors` | Optional. Comma-separated exact identities who may **read** `/infra` but nothing more (needs `--infra-admins`). Same rules as `--infra-admins`: OIDC login sessions only (never a token, MCP client, OAuth token, passkey or Cloudflare Access identity), the identity provider pinned by the `--infra-oidc-*` flags below, never read from `rackbook.yml`. They read hosts, groups, certificates, IP lists, commits, the diffs of infra commits and the infra audit events. They get `403 forbidden` on the secrets (the list of key names, reveal, set, unset, re-encrypt), on the raw `host_vars` editor file (kept admin-only as defence in depth: what the hide scan finds is masked or the content left out), and on every edit and revert. The boundary for plaintext in `host_vars` is that scan: a secret it does not recognise reaches an infra auditor through the host page (`GET /api/infra/hosts/{name}`) and through infra commit diffs, exactly as it reaches infra administrators A person on both lists is an administrator. Deploy it by adding the flag to the service's command line next to `--infra-admins`. It takes the same entries as `--infra-admins`, with its own single `group:`/`app-role:` entry; the two claim entries are independent of each other (one may be set without the other, and they may name different groups or roles) |
| `--infra-oidc-issuer`, `--infra-oidc-client-id` | **Required** with `--infra-repo`. The identity provider (issuer URL) and the application (client ID) that infra administrators sign in with. A session counts only if it was issued under exactly this issuer **and** this client ID (and the claim and tenant below); anything else is `403`, however it was obtained. See *Why the identity provider is pinned* |
| `--infra-oidc-identity-claim` | The ID token claim the administrators' identities are taken from (default `preferred_username`; `sub` for subject identities, which are then listed as `oidc:<sub>`). A session whose identity came from another claim is refused, so `auth.oidc.identity_claim` in the ledger cannot change who counts as an administrator |
| `--infra-oidc-tenant` | The tenant (the `tid` claim) the administrators sign in from. **Required for an Entra issuer**, and a tenant GUID in `--infra-oidc-issuer` must equal it; optional for other providers (then a session without a tenant is expected). A session from another tenant is refused; `allowed_tenants` in the ledger is not trusted |
| `--infra-write` | Turn on the editors. Needs `--github-app-id` (the App must have `Contents: read and write` on the infra repository) and cannot be combined with `--infra-ssh-key`; on a `--read-only` server the editors stay off |
| `--sops-age-key-file` | The age identity file Rackbook edits the infra repository's SOPS secrets with (see *Editing secrets*); empty = the secrets editor is off. Needs `--infra-write`, `--state-dir` (the reveal limits are kept there) and the `sops` and `age-keygen` binaries (the container image has them, pinned and checksummed). Mount the file read-only; it is Rackbook's own key, generated on the host, never an administrator's key. Rackbook shows its public key on a host's *Secrets* tab, to be added as a recipient of every **host** rule in `.sops.yaml` (never the `secrets/admin.sops.yaml` rule) |
| `--infra-claims-absolute` | How long after a sign-in the `group:` or `app-role:` entry of `--infra-admins` or `--infra-auditors` counts (default and longest `24h`, shortest `1h`; anything else stops the server at start). It is set here, never read from `rackbook.yml`, so nobody who can edit the ledger can lengthen it |
| `--infra-write-max-age` | How recent a person's sign-in must be for a write (default `12h`). An older session can still read; a write answers `403 reauth_required` and the console offers *Sign in again* |
| `--infra-managed-group`, `--infra-agent-group` | The inventory group whose hosts must each have host_vars and a SOPS file and that must contain every host of every group (default `managed`), and the group that must list exactly the managed hosts (default `infra_agent`). A group the inventory does not have switches its rule off; `""` disables the rule |
| `--infra-console`, `--infra-console-socket`, `--infra-console-key-file` | Turn on the [remote console](#the-remote-console): `--infra-console-socket` is the unix socket of the infra hub's console, `--infra-console-key-file` is Rackbook's console key (make it with `rackbook console-key init`). All three go together, they need `--state-dir` (every action is written to the audit log before it is sent), and under `--read-only` the console stays off. A socket that is not there yet is only a warning at start |
| `--hub-status-file` | The hub's `infra-hub status -o json` document (`apiVersion: v1`), rewritten by a timer on the same machine; mount it read-only into the container |

What the pages show:

- **Hosts**: the hosts of `inventory/hosts.yml` with their groups (also through parent groups) and
  whether `inventory/host_vars/<host>.yml` exists, joined with the hub's latest report per host
  (result, applied commit, time, message). A host whose applied commit is not the commit of the
  followed branch is marked *Behind main* (with `--infra-dir`: whose applied commit has a different
  `infra/` tree than the tip, so a record edit does not make hosts look behind). A host page has four
  tabs: *Overview* (report and groups), *Configuration*, *Secrets* (infrastructure administrators, not auditors) and
  *Console* (with `--infra-console`). With write access *Configuration* is the editor (see *Editing the infra
  repository*). Without it the tab is read only: the switches under `features:` and, under *Advanced*, that host's
  `host_vars` file, copied as YAML (comments kept; what the editor hides, such as values under keys like `token` or
  `password` and private keys, is replaced by `(hidden)`, and a file the editor withholds is not shown; SOPS files are
  never opened).
- **Certificates** and **IP lists**: the hub's certificate names (owner, expiry, failing, last error) and
  lists (version, entry count, warnings).
- **Commits**: the last 50 commits of the followed branch. A commit's row opens to its files (and *Revert* when editing is on).

**Deprecated flags.** In this release `--infra-repo`, `--infra-branch`, `--infra-ssh-key`, `--infra-admins`,
`--infra-auditors`, `--infra-oidc-issuer`, `--infra-oidc-client-id`, `--infra-oidc-identity-claim`,
`--infra-oidc-tenant` and `--infra-claims-absolute` still work exactly as before, and the server logs one warning for
each one in use that says what replaces it: `--infra-dir`; the admin list of `auth.roles` and `auth.auditors`;
`RACKBOOK_OIDC_ISSUER`, `RACKBOOK_OIDC_CLIENT_ID`, `RACKBOOK_OIDC_IDENTITY_CLAIM` and `RACKBOOK_OIDC_ALLOWED_TENANTS`, which pin the provider for the whole console. A later release
stops the server that still has them.

The status file's own `time` tells how old it is. When it is missing, unreadable or older than
three minutes the pages say *Status unavailable* with the reason and show none of its data, so a
stale report is never read as current. The repository's last sync time and error are shown too.
`/infra` is not part of the ledger and cannot be read or changed over `/mcp`; an agent can only leave an SSH public key for you to
check (see *What agents may write*). The API is under `/api/infra`
(docs/api.md). The Git runner is the ledger's guarded one (see *Rackbook never force-pushes*).

### Infra inside the data repository

The ledger repository can carry the hosts' Ansible tree under `infra/` (docs/design-infra-roles.md). Rackbook
treats `infra/` as infra **by path, whatever the flags say**, and the configured `--infra-dir` the same way:

- **Reading.** The ledger's activity, record history and change lists, the history and diff endpoints, the activity
  export and the MCP history tools never list a file under `infra/`. A commit that touches only `infra/` does not
  exist for them (`404` on its diff, absent from every list). A commit that touches records **and** `infra/` is shown
  with its record files only: the infra part of the diff is hidden from everybody there. (The commit itself, its
  subject and author, is still listed, because it changed records; the people who write such commits write them
  by hand, Rackbook never makes one.) Infra administrators and auditors see the infra files in the *infra* area of the
  activity, from `GET /api/activity/commit/infra/<hash>`, and on the `/infra` pages, when `--infra-dir` is set. With
  `--infra-repo` a data repository's `infra/` is not shown anywhere in Rackbook (only in git).
- **Writing.** No writer of the data repository may commit a file under `infra/` or `--infra-dir`: record edits,
  data types, the settings pages, the account and token files, the audit anchors, the command-line `rackbook` commands
  and anything else that commits go through one commit function that refuses it (`the infra directory is written
  only by the infra editors`). The paths are compared without regard to case. A collection whose `file` or `schema` is
  under `infra/` is refused when `rackbook.yml` loads. The infra editors (with `--infra-dir` and `--infra-write`) are
  the only exception, and only below the configured directory. `accept-remote` writes nothing: it only moves the
  clone to a tip an administrator checked.
- **Pausing.** With `--infra-dir` the infra editors pause with every other write while `rackbook.yml` does not
  load (`409 paused`); reading continues from the last good state.

### Who is an infra administrator with `--infra-dir`

With `--infra-dir` there is **one list of people**, the one in `rackbook.yml`, and no `--infra-admins` or
`--infra-auditors` (a server started with `--infra-dir` and either one refuses to start, and says why):

- **`admin` in `auth.roles` is an infra administrator**: root on every host. They write infra, reveal secrets and
  accept what needs a fresh sign-in (12 hours, whatever the sign-in method). **`auth.auditors` are infra auditors**: they
  read `/infra`, see host variables and infra commit diffs, and change nothing.
- **The lists are read live.** Taking someone out of `admin` ends their `/infra` access as soon as the server has the
  new `rackbook.yml`: after its next pull (with Git; `--pull-interval` or the webhook), or on the next request without
  Git. No restart. A person who is both is an administrator. While `rackbook.yml` does not load, the server keeps the
  last good configuration, and a person is an infra administrator (or auditor) only if they are in the last good `admin`
  list (`auth.auditors`) **and** in the same list of the file as it is now, which is read on its own even when the rest
  of the file fails to load. They can read `/infra` and use the console to fix things, but infra writes are off
  (`409 paused`). An entry in the current file that is not exact matches nobody; someone added to the broken file gets
  nothing; someone taken out of it is out at the next reload. If the current list cannot be read at all (broken YAML
  around it, a missing file, not a list), nobody is an infra administrator until the file is fixed with Git. Every
  other role stays capped at viewer.
- **Who counts.** A person's own session: single sign-on, a passkey or a local account. API tokens, MCP and OAuth
  grants, MCPHub and Cloudflare Access identities never count, whatever role they have (as with the old flags).
  A `group:<guid>` entry counts through the session's groups and lapses with `auth.session` (there is no separate
  `--infra-claims-absolute`). When Entra's group overage cut the list and the person is not otherwise listed, the login
  event carries `infra_overage: groups`, as with the old flags.
- **Admin entries must be exact.** `rackbook check --infra-dir <dir>` and the server refuse a `rackbook.yml` whose `admin`
  list or `auth.auditors` has a wildcard (`*`, `*@domain`, `local:*`, `mcphub:*`, any glob character), a group named
  by its display name, a `group:<guid>` when the issuer is not Microsoft Entra, or an `app-role:` entry, and the message
  names the entry, for example `auth.roles.admin: "*@example.org" is a wildcard: ...`. Allowed: exact e-mail or UPN,
  `local:<name>`, `oidc:<sub>` and, only when `auth.oidc.issuer` is Microsoft Entra, `group:<guid>` (the group's object
  ID). The `editor` and `viewer` lists keep their wildcards and `app-role:` entries. `rackbook check` applies this with
  `--infra-dir` **and** whenever the data repository has an `infra/` directory, so the ledger's CI needs no flag. A file that is refused behaves like any other invalid `rackbook.yml`: the server keeps the last good
  configuration and says what is wrong, and the roles editor refuses to save such an entry.
- **A local account without a second factor** (no authenticator and no passkey) that is in `admin` or `auth.auditors` is
  not an infra administrator or auditor at all: every `/infra` call, reads included, answers
  `403 fresh_signin_unavailable` with `reason: no_second_factor`, `/api/meta` carries `user.infraNoSecondFactor: true`
  and the page says to add a second factor.
- **No admin at all.** With `--infra-dir` and no `admin` entry the server starts and logs a warning; `/infra` then has no
  administrators. `rackbook check --infra-dir` prints the same as a warning.
- **Pins.** `rackbook.yml` is editable by many people, so with single sign-on configured the deployment must fix, by
  environment, what decides who a sign-in is: `RACKBOOK_OIDC_ISSUER`, `RACKBOOK_OIDC_CLIENT_ID` and
  `RACKBOOK_OIDC_IDENTITY_CLAIM` (the claim the identity comes from, `sub` for `identity: subject`), and, on Microsoft
  Entra or when `auth.oidc.allowed_tenants` is set, `RACKBOOK_OIDC_ALLOWED_TENANTS` (comma-separated tenant IDs). The
  four are enforced like the issuer and client id always were: a `rackbook.yml` that differs is refused at start and
  when pulled, and the console refuses to edit them (`pinned_by_deployment`). With `--infra-dir` the server refuses to
  start with single sign-on configured unless issuer, client ID and identity claim are pinned, if the identity claim
  may be user-controlled (the `IdentityClaimWarning` rule), or, on Entra, if the tenants are not pinned. A single
  sign-on session counts for `/infra` only if it was issued under the pins, so a session from a tenant that was later
  removed from `RACKBOOK_OIDC_ALLOWED_TENANTS` stops counting. With local accounts and passkeys only, nothing needs
  pinning. The `--infra-oidc-*` flags are ignored (with a warning) with `--infra-dir`.
- **Environment variables count as flags.** `RACKBOOK_INFRA_ADMINS` and `RACKBOOK_INFRA_AUDITORS` with `--infra-dir`
  refuse to start like the flags, and an old flag given by the environment gets its deprecation warning.

`rackbook check` prints, for example:

```
$ rackbook check --infra-dir infra
auth.roles.admin: "*@example.org" is a wildcard: with /infra in the data repository this list makes people root on every host, so each entry must name one person (an exact e-mail or account name, oidc:<sub>, or a group by its GUID) [config]
1 error(s)
```

### Infra administrators by one group or app role

(This section is about the old `--infra-admins` and `--infra-auditors` flags, which are deprecated; with `--infra-dir`
use a `group:<guid>` or `app-role:<value>` entry in `admin` instead.)

Instead of (or beside) naming each administrator in the deployment, `--infra-admins` accepts **at most one**
entry of the form `group:<id>` or `app-role:<value>`, in the syntax of `auth.roles` (the group id is a GUID on
Entra and is matched without regard to case; an app role value is exact and case-sensitive). `--infra-auditors`
takes its own, separate entry the same way:

```
--infra-admins "alice@example.org,app-role:Rackbook.InfraAdmin" \
--infra-auditors "group:7d1c0b52-0000-4000-8000-000000000001" \
```

Adding or removing an infra administrator is then a change in Entra, not a deploy. **Prefer an app role.** A group is
matched by the value the identity provider sends: on Entra that must be the group's object ID (a GUID, which Rackbook
requires there and refuses anything else at start), but group display names are not unique and users can often create
groups, so with any other provider a `group:` entry is only as safe as that provider's naming (Rackbook logs a warning
at start). An app role is named and assigned by the application's owners. A person is an infra
administrator through the entry only when **all** of these hold:

- they signed in with the console's OIDC login (a browser session);
- the session was issued under the pinned issuer, client and tenant (and identity claim), exactly as for a named
  administrator, so all three `--infra-oidc-*` pins must be set when there is an entry (Rackbook refuses to start
  otherwise). Note `--infra-oidc-tenant`: the pins are shared by every list, so if a non-Entra provider sends no `tid`
  claim, **nobody** matches, named administrators included, once the pin is set;
- the group or app role is among the values the session kept (at most 40 groups and 40 app roles, in token order,
  within the cookie budget). If the identity provider dropped the claim (Entra sends no groups past 200) or the list
  was cut before the value, the person is **not** matched: an overage fails closed. The sign-in event says so
  (`infra_overage`, see below).

It never counts for API tokens, OAuth or MCP grants, MCPHub, passkeys, Cloudflare Access or local accounts, and a
login named by its subject (`--infra-oidc-identity-claim sub`) matches the entry never, as for `group:` entries in
`auth.roles`. A named identity still works beside it and wins when both apply.

**The trade-off.** Whoever can change that Entra group or app-role assignment (Entra administrators, group owners)
can make anyone an infra administrator, and an infra administrator is root on every host: today only a change to the
infra repository or the deployment can do that. The owner accepted this on 2026-11-22
([docs/design-audit.md](docs/design-audit.md), section 6). Use a **dedicated group that only named owners can
change**, or an app role assigned by named Entra administrators, never a broad or self-service group, and keep the
group's owners and the people who may assign the role few. Prefer an app role (readable names, no group limits).

**Lifetime.** The entry counts for `--infra-claims-absolute` (default and longest 24 h, shortest 1 h) after the sign-in; it is a
deployment flag and `rackbook.yml` (`auth.session.*`) has no say in it. A person who is an infra administrator **only** through the entry is one for `--infra-claims-absolute` after
the sign-in, even if their console session goes on (for example because they hold their ledger role by name); then
`/infra` answers `403` until they sign in again, which reads the claims again. So a removal at Entra takes effect at
their next sign-in and at the latest `--infra-claims-absolute` after the last one. A write already admitted when the time passes
completes, and is recorded as admitted. The decision is made on every request from
the signed session cookie and the clock, and nothing about it is stored, so replaying an old cookie restores nothing.
A named identity has no such limit (it does not depend on claims). The write age (`--infra-write-max-age`) applies on top:
a write still needs a sign-in younger than that.

The account page shows, for such a person, that `/infra` access comes through a group or an app role and when it
lapses; the Roles tab of *Users* shows the entry each flag names (administrators only, `infraClaims` in
`GET /api/admin/roles`).

**Upgrade note.** The entries of `--infra-admins` and `--infra-auditors` are now parsed like `auth.roles`. A value that was
silently accepted before (a wildcard such as `*@example.org`, `local:x`, `oauth:`, `mcphub:`) now stops the server at start
with the entry named; `oidc:<sub>` and exact identities are unchanged.

**Audit.** The `login` event, the infra commit events and the infra events without a commit (refused writes,
secret reveals, re-encryption) carry `infra_via`: `identity`, `group` or `app_role`, how that person was an infra
administrator. A `login` also carries `infra_auditor_via` for `--infra-auditors`. When an entry is set, the person
was not matched, and the sign-in lost the groups or app roles that entry needs, the `login` has `infra_overage`
(`groups`, `app_roles` or both, comma-separated). These fields are shown in the Activity page and its export only to infra
administrators and infra auditors; a ledger administrator or auditor who is neither does not get them, so the list of infra
administrators does not leak.

**Deploy example** (an example only; the values are the infra deployment's own):

```
ExecStart=/usr/local/bin/rackbook serve --auth oidc … \
  --infra-repo /data/infra \
  --infra-admins "alice@example.org,app-role:Rackbook.InfraAdmin" \
  --infra-auditors "app-role:Rackbook.InfraAuditor" \
  --infra-oidc-issuer https://login.microsoftonline.com/<tenant>/v2.0 \
  --infra-oidc-client-id <the console's application ID> \
  --infra-oidc-tenant <the Entra tenant ID>
```

### Why the identity provider is pinned

Who a person *is* comes from the OIDC sign-in, whose settings (`auth.oidc`: issuer, client ID,
`identity_claim`, `allowed_tenants`) live in `rackbook.yml` in the ledger repository. Anyone who can
edit the ledger could therefore point the sign-in at an identity provider they control and present
a listed identity. For `/infra` that is not acceptable, so the provider is not taken from the
ledger: the issuer, client ID, identity claim and tenant (`--infra-oidc-issuer`,
`--infra-oidc-client-id`, `--infra-oidc-identity-claim`, `--infra-oidc-tenant`) come from the command
line, and every session records what it was issued under: the issuer, the client ID, the claim the
identity was taken from, and the ID token's tenant. A session issued under anything else (for example
after `auth.oidc` was edited and Rackbook restarted) is refused with `403` on every `/infra` path, and
Rackbook logs a warning at start when the ledger's settings do not match. Keep the values equal to the
console's own `auth.oidc` (`issuer`, `client_id`, `identity_claim`, `allowed_tenants`). Sessions
made by an older version carry no client ID and need one new sign-in after the upgrade.

### The remote console

The console runs a short, fixed list of actions **on one machine**, through the infra hub, from the *Console* tab of a host's page under `/infra`:
the status of a service, its last journal lines, the packages that can be upgraded, restart a service, update the package
lists, upgrade the packages, repair an interrupted package install, and reboot. There is no shell and nothing else can be asked
for. It is off unless `--infra-console` is given.

**Who may use it.** Only infra administrators (the `--infra-admins` list, or with `--infra-dir` the `admin` list of `auth.roles`); an
infra auditor, an API token or an MCP client cannot. A run also needs the **fresh sign-in** that infra writes and revealing a
secret need: the person signed in again in the last **12 hours**, by single sign-on, a passkey with user verification, or a local
account's password and second factor. A session that is older shows *Sign in again*, and the page renews it the way the person
signed in. Upgrading
packages, repairing them and rebooting also ask for a confirmation, and cannot be cancelled once they have started.

**What happens where.** An action happens on the machine and is **not in the infra repository**: nothing is committed, and the
next configuration run does not know about it (a service you restarted by hand may be started again, or a package you upgraded
may be held back, by what the repository says). Each action is recorded in three places under one reference
(`rb-<number>`): Rackbook's [audit log](#audit-log) (`console_started` before anything is sent, `console_finished` after), the hub
and the machine's own journal. If Rackbook cannot write the audit log, the console refuses to run. If Rackbook is stopped in an
orderly way while an action runs, it waits up to 30 seconds and records the end (`lost` when the action is still running then). Only
if Rackbook is killed or crashes does the audit log have the start and not the end; the machine's journal has the result.

**Setting it up.**

1. Make Rackbook's key, once: `rackbook console-key init --key-file /run/secrets/console.key`. It writes a file only its owner
   can read (never over an existing one) and prints the key's **pin** (`sha256//...`); `rackbook console-key pin --key-file ...`
   prints it again.
2. Put the pin where the machines look for it: `rackbookKeys` in the machine's `/etc/infra/console.json` (see
   `docs/fleet/console.md`), which the configuration repository's agent role writes. The machine then talks only to a Rackbook
   that holds this key.
3. Give each host its `age_public_key` in `inventory/host_vars/<host>.yml`, and make that key a recipient of the host's rule in
   `.sops.yaml`. Rackbook refuses a host whose key is missing, is not in the rule, or is also another host's `age_public_key`
   (`host_key`). To check that no other host holds the key, Rackbook reads every host's `host_vars` files, in any form Ansible
   loads (not group_vars or inline inventory variables). One host whose `host_vars` it cannot read as plain YAML (an Ansible Vault
   file, a symlink, a subdirectory, a merge key, a repeated key), or one inventory host name it cannot map to a file (a range
   such as `web[01:02]`, a `:port`), turns the console off for every host until it is fixed; the layout
   `host_vars/<host>/vault` does this.
4. Start Rackbook with `--infra-console --infra-console-socket <the hub's console socket> --infra-console-key-file <the key>`.

### Editing the infra repository

With `--infra-write`, infra administrators get four editors under `/infra`. Every save is **one
commit straight to the followed branch** (no pull request): the branch is applied to the machines,
so Rackbook checks the change itself first (below). No CI gate is assumed.

- **Variables**: the raw YAML of `inventory/host_vars/<host>.yml`, with a diff to review before
  anything is committed (see *How an editor saves* below). In a file that holds secret-looking values, each hidden part is shown
  as one line such as `api_token: (hidden-1)` (or `- (hidden-2)`, or `# (hidden-3)` for comments). Keep those lines as they are,
  where they are, and edit the rest: a save puts the hidden lines back byte for byte. A save that would remove, move or change a
  hidden part, or add a new value or comment that looks like a secret, is refused; make such changes in Git. A comment at the end
  of a hidden list or mapping is hidden with it when it is indented deeper than the key or stands where the list's dashes are. A
  plain `true`, `false` or empty value is never hidden for its key's name alone. The feature
  switches work the same way (a feature that holds a hidden value cannot be turned off here). A file with something hidden whose
  hidden parts cannot be told apart with certainty (for example one written as a single `{...}` mapping, with repeated keys, that is
  not valid YAML, is not a mapping or has more than one document, in which a hidden value also appears elsewhere, or that is larger than 512 KiB) is neither
  shown nor edited here. When a file is not one valid YAML mapping, every document and every line of it is searched; if nothing in it
  looks like a secret, it is shown and edited as it is, so that it can be repaired. A save is not refused because text you typed
  equals a hidden value (a refusal would confirm a guess); the file then holds that value in a visible place and, from the
  next load on, is neither shown nor edited here until that is changed in Git.
- **Feature switches**: a form generated from `features/<name>/feature.yml` (setting types, enum
  values, patterns, ranges, defaults, `required` and `required_when`; the format is the infra
  repository's `docs/feature-spec.md`). Saving a feature rewrites only its `features.<name>` entry; the
  rest of the file, comments and blank lines included, is byte for byte what it was. Settings marked
  `secret: true` are written to the host's SOPS file (see *Editing secrets*), never to `host_vars`;
  without `--sops-age-key-file` they are refused.
- **Groups**: a host × group table that adds or removes hosts under `all.children.<group>.hosts` in
  `inventory/hosts.yml`, again changing only those lines.
- **SSH keys** (`/infra/ssh-keys`): the fleet's root SSH key list. It edits `infra_ssh_admin_keys` and
  `infra_ssh_admin_hosts` in `inventory/group_vars/all.yml`, which the infra repository's role `ssh_admin_keys` writes into a
  managed block of root's `authorized_keys` on the listed hosts. The page lists each key with its name, short type, `from` and
  options (*Details* adds the SHA256 fingerprint, the full key, comment and exact type), adds a key from a pasted `.pub` line in a
  dialog opened by *Add a key* (the type and fingerprint are shown before the key goes into the list; closing the dialog keeps what
  was typed), removes a key, and ticks the managed hosts the list applies to. Beside a ticked host it says *Not saved* when the tick
  differs from the saved list, else *Applied*, *Waiting*, *Failed* or, when it is not known which commit failed, *Last run failed*, from the
  host's last report and the followed branch, or nothing when that does not tell: the hub or the repository is not current, the
  branch has moved since the list was read, the host is not managed, or its applied commit is unknown. A list that names no host is not written anywhere, and the page says so. Only those
  two variables change: every other value of `all.yml` is kept, and so are the other lines, comments and the text of every
  entry that did not change, when the lists are in block form (a one-line `[..]` list becomes block form). A layout the editor cannot edit that
  way, which would need the whole file re-encoded, is refused: edit it in Git. The checks are the role's own (`roles/ssh_admin_keys/filter_plugins/ssh_admin_keys.py`, `docs/ssh-admin-keys.md`
  section 1), run on the whole tree before the commit: the list is never empty (an empty list would lock everyone out), names are
  `[a-z0-9][a-z0-9-]{0,63}` and unique, a key is one `type base64 [comment]` line of type `ssh-ed25519`,
  `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256` or `sk-ecdsa-sha2-nistp256@openssh.com` that decodes (no RSA, no options in the
  line), no key twice, `options` only `no-touch-required` and `verify-required` and only on `sk-` keys, `from` only IP addresses and
  CIDRs with no host bits set, and every host is a managed host and listed once. The commit subject names what changed
  (`infra(group_vars/all): ssh admin keys +alice-laptop -old-key; hosts +beta`), never a key. `all.yml` can be written only
  by this editor, and `infra_ssh_*` stays refused in `host_vars`, `hosts.yml` and every other `group_vars` file (`vars.infra_key`,
  `ssh.location`), because the role reads them only from `all.yml`. Names, hosts and `from` are written double-quoted (an unquoted `yes` or `1:2:3:4:5:6:7:8` would not be text for Ansible, and one already in the
  file is refused, `ssh.plain_scalar`); a comment in a pasted key line is dropped, since the role writes the entry's name as the comment. Host
  names are checked against the group named `managed`, as the role does. Only the secret findings under `infra_ssh_*` count as this edit's own: other
  findings already in `all.yml` stay warnings, so a save needs no secret-scan confirmation for them. Infra auditors see the list read-only.
  A commit of this editor is not offered a *Revert* button. Removing
  a host from the list removes the managed block on it at the agent's next run: keep another way in.
  A key that an AI client proposed with `sshkeys_propose` (see *What agents may write*) is shown above the editor, to the person
  whose account the client uses and to nobody else. *Check and add* opens the same dialog with the key filled in, and *Add* stays
  off until the fingerprint that `ssh-keygen -lf` prints on the computer owning the key is pasted and matches. The dialog asks
  for it too when the line of a waiting key is pasted into *Add a key* by hand. The server does
  not check that paste: it guards against a person confirming a key they have not looked at, not against a program that controls
  the signed-in browser. The review before the save lists the new keys with their fingerprints and says who gets root where.
- **History**: each commit that only touched files these editors own gets a *Revert* button in its opened row, which
  commits those files back to how they were before it. It is refused (`409`) when a later commit
  touched any of the same files, for merge and first commits, and for commits that touched anything else.

**How an editor saves.** On the SSH keys and groups pages and a host's *Configuration* tab nothing is committed while you edit: a bar at the bottom counts the
unsaved changes and offers *Discard* and *Check and save*. The diff, the checks, the statement that the save is one commit straight
to the branch, the secret-scan confirmation and the final commit
button (also for a revert) open in a dialog, so the form cannot change between the review and the commit. On the *Configuration* tab
`host_vars` (under *Advanced*) and the feature switches write one file, so only one of them holds unsaved changes at a time. After a save the page
says which commit it made and, for each host it affects, whether the hub has heard that it applied it (*Waiting*, *Applied*,
*Failed*, *No report* or *Status unavailable*); hosts usually apply a change within a few minutes. A revert links to the hosts page
instead. A host's *Secrets* tab shows the result next to the control used.

Leaving a page or a host's tab with unsaved changes (also a secret value typed but not saved), or closing or reloading the tab, asks first.
Signing in again by single sign-on or with a local account leaves the page, whether you choose to or the session has run out:
the unsaved changes are kept in the tab's `sessionStorage` for up to 30 minutes and restored for the same person on the same
page, with the file version they were made on, so a file changed in between is a conflict and is not overwritten. Secrets are
never stored: not a value from the *Secrets* tab, not a secret feature setting, and not a `host_vars` text that looks secret (the
page says so before you sign in again, and asks before it leaves). Signing out from the user menu does not keep anything.

Only `inventory/hosts.yml`, `inventory/host_vars/*.yml`, (with `--sops-age-key-file`) `secrets/<host>.sops.yaml` and, through the SSH keys editor
alone, the two `infra_ssh_admin_*` variables of `inventory/group_vars/all.yml` can be written. `group_vars` are otherwise shown but never
edited here: they legitimately hold templating and connection variables (`ansible_connection`), which the
rules below refuse in a file Rackbook writes.

Who may write: the same people as the pages, plus a recent sign-in (`--infra-write-max-age`). The
Rackbook role in the ledger is irrelevant, and an API token, OAuth or MCP credential is always
refused, even of a listed person. Writes use a GitHub App token narrowed to the infra repository
with `contents: write`; reads keep using `contents: read`. The org is expected to enforce MFA in the
identity provider: a fresh sign-in is the second factor.

**Fresh sign-in.** Some actions on /infra will need more than a recent session: a *fresh sign-in*, which means the identity
provider itself authenticated the person within the last 12 hours, by the `auth_time` claim of the ID token. Any sign-in counts
when its `auth_time` says so, including one the provider renewed silently from its own session, so signing in once in the morning is
enough; to renew it, sign in again through the link below (`?fresh=1`), which forces the provider to ask. The sign-in link is `/auth/oidc/start?fresh=1`. Rackbook adds `prompt=login` and `max_age=600` to the request (and, when the current session is a single sign-on one whose
identity claim is `preferred_username`, `upn` or `email`, `login_hint` with that name (not the `#EXT#` name of an Entra guest), so the provider can fill it in; it does not bind who signs in), then reads the
`auth_time` claim of the ID token and refuses the sign-in (`not_fresh`; the session the person already had stays as it is) unless
that time is no earlier than a minute before the attempt began. `max_age` is not 0 because Microsoft Entra likely (not confirmed
on a tenant) ends the ID token's life at about `auth_time` plus `max_age`, which would make the token expired on arrival. So **the identity provider must return `auth_time`**. For Microsoft Entra it is an optional ID token claim:
add `auth_time` under *Token configuration* of the app registration; without it every fresh sign-in is refused. Whether a second
factor is asked again depends on the provider's own policy (for example Conditional Access); `prompt=login` makes it ask for the
first factor again, nothing more. What counts is whatever the provider counts as an authentication: device single sign-on or a
passkey may satisfy it without the person typing a password, and `auth_time` is then the time of that authentication. A gate
that needs a fresh sign-in answers `fresh_signin_required` to a single sign-on session and `fresh_signin_unavailable` to any other
identity (a local account, a token). Nothing uses the fresh sign-in yet, so this changes nothing today.

#### Editing secrets

The **Secrets** tab of a host's page (`/infra/hosts/<host>/secrets`, infra administrators only) edits
`secrets/<host>.sops.yaml` with SOPS when `--sops-age-key-file` is set; without it the tab says so. Rackbook has **its own
age key**, generated on the host and mounted read-only; it is not the administrators' key. The
coordinator adds the public key (shown on the tab, and logged at start) as a recipient of every
**host** rule of `.sops.yaml` and runs `sops updatekeys` on those files. It never goes into the
`secrets/admin.sops.yaml` rule: that file (the CI signing key backup) is admin-only, and Rackbook refuses
the name `admin` outright; until then the tab says the file cannot be
decrypted and offers nothing but the key names.

- **Which files.** Only `secrets/<host>.sops.yaml` of a host that is in the inventory **and** in the managed
  group, and only when `.sops.yaml` has a rule of its own for it (`path_regex: ^secrets/<host>\.sops\.yaml$`,
  the first rule that matches the path). Any other path, a broader rule only, and the host name `admin` are refused.
- **The list** shows key names only. It is read from the YAML itself and decrypts nothing.
- **Reveal** is a separate request for one key, answered with `Cache-Control: no-store`. It needs a recent
  sign-in like every write, is limited per person to 10 a minute, 30 an hour and 100 a day (counted in `--state-dir`, so a restart does
  not reset them; a refusal is audited and logged as a warning with the identity), is refused on a `--read-only` server, and is recorded in the audit log (who,
  which key, when; never the value). The value is returned exactly as stored, trailing newline included. The page shows it in the key's opened row for 30 seconds and keeps it out of any cache.
- **Set / replace** and **delete** are one commit each, through the same write path as the other
  editors (conflict rules, author, trailers). The value is sent in the request body and reaches `sops
  set --value-stdin` on its standard input, never as an argument; the commit subject names the key,
  never the value. Key names are `^[a-z0-9_-]+$` (not `sops`, not ending in `_unencrypted`), values
  non-empty UTF-8 text of at most 16 KiB, entered in a multi-line box with line breaks kept exactly; a
  PEM block whose BEGIN and END are on one line (lost line breaks) is refused.
- **Re-encrypt** (`POST /api/infra/hosts/<host>/secrets/reencrypt`, body `{base}`) is one commit that
  re-encrypts the file for exactly the recipients of its creation rule in `.sops.yaml` and gives it a new
  data key (`sops rotate --add-age/--rm-age`: every value and the MAC change; a removed recipient can no
  longer decrypt the new file). Use it after a host is reinstalled (new host key) or a key is rotated and
  the rule changed; the page offers it prominently when the file's recipients differ from the rule, and as a
  secondary action otherwise (it still makes a new data key). It needs a recent sign-in like every write.
  The rule in `.sops.yaml` is the authority: if a commit removes the escrow key from a rule, re-encrypting removes it from the file. It is refused when the file does not exist, when the rule has more than one `key_groups` entry, when no rule lists age recipients, when the rule does not
  list Rackbook's own public key (Rackbook would lock itself out), and when the file has non-age
  recipients (pgp, kms, ...). A file Rackbook's key cannot decrypt cannot be re-encrypted here: another
  key holder must add the key (`sops updatekeys`) first. The request is audited (`reencrypt`: who, file,
  outcome `reencrypted`; failures are recorded by the shared write path under the commit subject) and the commit subject is `infra(secrets/<host>): re-encrypt for the .sops.yaml recipients (new data key)`.
- **Feature secrets**: a `secret: true` setting of a feature is stored under the key
  `feature_<feature>_<setting>` in the host's SOPS file, in the same commit as the feature's other
  settings. Leaving its box empty keeps the stored value.
- **Checks.** The plaintext secret scan does not apply to `secrets/*.sops.yaml`; instead, after every edit
  the file must have SOPS metadata, every value `ENC[...]`, and exactly the recipients of its
  creation rule in `.sops.yaml`, or nothing is committed. A host with no file yet gets one made from the rule.
- **No plaintext on disk.** `sops` and `age-keygen` are started only by `internal/sops`, only for
  `decrypt --extract`, `set --value-stdin`, `unset`, `encrypt` (new file, from standard input), `rotate` and
  `age-keygen -y`, with an empty environment but the key file and a scratch `HOME`. The files they get are
  ciphertext, in a 0700 directory (`/dev/shm` when there is one) removed afterwards.

Never on `/mcp` and never for an API or OAuth token, like every infra write. Reverting a commit that
touched a SOPS file is refused (`not_editable`).

**The commit.** Subject `infra(<path>): <action>` (for example `infra(host_vars/alpha): enable beszel-agent`),
author the signed-in person (name and e-mail from the sign-in), committer `--committer`, and trailers:

```
Edited-by: me@example.org
Edited-via: rackbook (oidc)
Files: inventory/host_vars/alpha.yml
```

(`Reverts: <hash>` on a revert, `Secret-scan: confirmed-not-secret` after a confirmation.)

**Checks before the commit** (native, from the repository's own files; a failure is shown in the
console in the current language and nothing is committed):

- every YAML file parses, has one document, no duplicate keys, and `host_vars` / `group_vars` are mappings;
- the inventory has the shape `all.children.<group>.hosts.<host>`;
- every host in a group is also in the managed group (`--infra-managed-group`);
- if the inventory has an `infra_agent` group, it equals the managed group;
- every managed host has a `host_vars` file and `secrets/<host>.sops.yaml`;
- **host_vars are evaluated by Ansible as root on every machine, so**: no key or string value at any depth
  (block scalars included) contains `{{`, `{%` or `{#`, and no top-level key starts with `ansible_`
  (connection, privilege and interpreter variables), no top-level key starts with `infra_agent_`, `infra_console`,
  `infra_hub_` or `infra_ssh_` (the agent, the remote console and the hub are set by a PR in `group_vars`, the admin SSH keys on the SSH keys page; only `infra_hub_release`, which pins a release, may
  be set per host; refused as `vars.infra_key`);
- the same variable checks apply to every variable `inventory/hosts.yml` carries (`all.vars`, the `vars:` of every group at any
  depth, and every host entry that is a mapping), where what was already committed stays a warning and what an edit adds is refused,
  a revert included; a host is not added to a group whose `group_vars` set `infra_agent_*`, `infra_console*` or `infra_ssh_*` variables
  (`inventory.switch_group`);
- no anchors, aliases, merge keys (`<<`) or explicit YAML tags in a file Rackbook writes (they would hide
  values from the checks below);
- each `features.<name>` entry exists in `features/` and its settings fit `feature.yml`: known keys,
  types, enum values, whole-string patterns, `min`/`max`, 512 characters at most, no control
  characters, no `{{`, `{%` or `{#`, required settings (also `required_when`), no secret settings;
- `infra_ssh_admin_keys` and `infra_ssh_admin_hosts` in `inventory/group_vars/all.yml`, when either is set, follow the role's rules
  (`ssh.*` codes: see the API reference), and `infra_ssh_*` in any other `group_vars` file is an error (`ssh.location`);
- Rackbook's secret scan on `host_vars` and `group_vars` (a heuristic finding may be confirmed by the editor; the `key` of an SSH admin
  key entry that is a plain public key line is not taken for a token).

What an edit writes must pass every check, whatever state the file was in. Problems the repository
already had in files the edit does not write are shown as warnings and do not block it. Diffs and revert
previews hide secret-looking values and whole PEM blocks (a `host_vars` or `group_vars` file is hidden at least as much as its editor
hides it, as are `inventory/hosts.yml` and `group_vars/all.yml`, and one that cannot be masked shows only that it changed; so does a
change between a version that is not valid YAML and one with hidden values, and, when both versions come from Git, one where a hidden
text of 4 characters or more in one version is visible only in the other), and a revert of a file that holds such values is refused unless it leaves every hidden part exactly as it
is. A secret scan finding inside a hidden part that the edit leaves unchanged, at the same place as before, is a warning.

**Conflicts.** The editor sends the version of each file it loaded. Rackbook fetches, resets its
clone to the branch, and refuses the edit with `409 conflict` and a diff when a file changed since.
When only the push is rejected because the branch moved, the edit is replayed on the new tip (up to
three times) if the files it touches did not change, never by rewriting history: a push is always the
plain fast-forward push of the ledger's guarded Git runner (see *Rackbook never force-pushes*).

**Audit.** Actions that did not end in a commit (checks failed, conflicts, a push that failed, a refused
revert, a write refused for a stale sign-in or for the wrong person, a secret revealed) are logged and, with
`--state-dir`, written to the [audit log](#audit-log) (issue codes, never values). Commits are their own
record in Git; the audit log also holds one `commit` line for each commit Rackbook pushed.

## Built-in login (OIDC)

`--auth login` is the built-in login (`--auth oidc` stays as an alias). It enables whichever of single sign-on and
[local accounts](#local-accounts) are configured: SSO when `auth.oidc` names a provider (with
`RACKBOOK_OIDC_CLIENT_SECRET`), local accounts when a state key is given (`RACKBOOK_STATE_KEY` or `--state-key-file`,
and `--state-dir`). The server refuses to start only if neither is available. There is no `--auth local`.

Rackbook logs people in itself with OpenID Connect (the primary way to deploy
it; tested with Microsoft Entra ID, and any standards-compliant IdP such as
Keycloak, Authentik or Google works the same way). It keeps no database: sessions are signed
cookies and roles live in `rackbook.yml`. People who sign in this way are not offered passkeys
(see [SSO and passkeys](#sso-and-passkeys)).

```yaml
# rackbook.yml
auth:
  mode: oidc                          # oidc | cloudflare-access | none
  oidc:
    issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
    client_id: 00000000-0000-0000-0000-000000000000
    scopes: [openid, profile, email]
    identity_claim: preferred_username   # default; Entra: the UPN
    identity: claim                      # or subject: iss|sub, matched by oidc:<sub> role entries
    name_claim: name                     # default
    allowed_tenants: [<tenant-id>]       # checked against the tid claim
  session: {idle: 12h, absolute: 7d, claims_absolute: 24h}   # defaults
  roles:
    admin:  [owner@example.com]
    editor: ["*@example.com"]
```

```sh
export RACKBOOK_OIDC_CLIENT_SECRET='…'     # only ever from the environment (or set in the console, below)
export RACKBOOK_OIDC_ISSUER='https://login.microsoftonline.com/<tenant-id>/v2.0'   # the issuer of auth.oidc: required with the secret
export RACKBOOK_OIDC_CLIENT_ID='00000000-0000-0000-0000-000000000000'              # the client id of auth.oidc: required with the secret
export RACKBOOK_SESSION_KEY="$(openssl rand -base64 32)"   # or --session-key-file
rackbook serve --base-url https://ledger.example.com
```

**The client secret and its provider.** A client secret is a credential for one client at one issuer, and `rackbook.yml`
lives in the data repository, which other people can edit. So a secret never travels to a provider it was not entered for:

- `RACKBOOK_OIDC_CLIENT_SECRET` **requires** `RACKBOOK_OIDC_ISSUER` and `RACKBOOK_OIDC_CLIENT_ID`. The server refuses to
  start if `auth.oidc.issuer` or `client_id` in `rackbook.yml` differ from them, and a pulled `rackbook.yml` that differs is refused
  like one that does not load (the last good config stays and writes pause). The console shows both as "pinned by the
  deployment". The environment secret wins over a secret set in the console.
- Without the environment secret the client secret can be set in the console ([Sign-in & security](#the-sign-in--security-page),
  SSO tab). It is stored encrypted in `secrets.enc` **together with the issuer and client id it was entered for**; changing either
  clears it, and when a push changes them behind its back the stored secret is not used (no token request is ever made with it), SSO is
  off, administrators see a banner and a `settings_problem` (`oidc_secret_binding`) is written. A server with local accounts starts
  without any client secret, with single sign-on off and a warning.

**Upgrade note.** A deployment that sets only `RACKBOOK_OIDC_CLIENT_SECRET` no longer starts: add `RACKBOOK_OIDC_ISSUER` and
`RACKBOOK_OIDC_CLIENT_ID`, with the values of `auth.oidc.issuer` and `auth.oidc.client_id` in `rackbook.yml`, in the same change
that brings this version (the start-up error names the two values). The console's SSO fields are read from `rackbook.yml` on every use, so
changing them no longer needs a restart. `RACKBOOK_OIDC_IDENTITY_CLAIM` and `RACKBOOK_OIDC_ALLOWED_TENANTS` (comma-separated) pin the identity claim and the allowed tenants the same way; they need the issuer and client id pinned too, and `--infra-dir` requires them (see *Who is an infra administrator with `--infra-dir`*). SSO sessions made by an older version (their cookie lacks the client id and claim the check needs) end once, at the first start.

`--auth`, `RACKBOOK_AUTH` and the other flags still override the file, so v0.1
deployments keep working unchanged. `--base-url` is required and must be
`https`: the IdP redirects to `<base-url>/auth/oidc/callback`, session cookies are
`__Host-` cookies.
Behind a reverse proxy this is just the public URL. For local testing, serve
HTTPS directly with `--tls-cert` and `--tls-key` and use `https://localhost:<port>`
(see `examples/homelab-login/`); `--oidc-ca-file` adds a private CA for the IdP.

**Entra app registration.**

1. Microsoft Entra admin center, App registrations, New registration. Name it,
   choose "Accounts in this organizational directory only".
2. Redirect URI: platform **Web**, value `https://<your host>/auth/oidc/callback`.
3. Certificates & secrets: new client secret. Its *value* goes into
   `RACKBOOK_OIDC_CLIENT_SECRET`.
4. Token configuration: add the optional ID-token claims **email** and
   **preferred_username**. The `profile` scope delivers `name`, and `tid` is always
   present. (`preferred_username` is the UPN; `email` is often empty, which is
   why it is not the default identity. If you do set `identity_claim: email`, the
   login is refused unless the token has `email_verified: true`, which Entra does
   not send.)
   **The identity claim must be controlled by the identity provider**, never
   editable by users or by tenants you do not trust: whoever can set it to
   another person's address becomes that person. `preferred_username`/`upn` with
   `allowed_tenants`, or a verified `email`, are fine; anything else logs a
   warning at startup. `identity: subject` names logins by `iss|sub`
   (`oidc:<sub>` in `auth.roles`; it matches only such entries, not `*`, domains,
   groups or app roles). The ID token's `groups` and `roles` claims (bounded to what
   fits the cookie) serve the `group:<id>` and `app-role:<value>` entries, see
   [Roles from the identity provider's claims](#roles-from-the-identity-providers-claims).
5. Copy the Directory (tenant) ID into the issuer and into `allowed_tenants`, and the
   Application (client) ID into `client_id`.

**What a login does.** `/auth/login` shows the console's login page; "sign in" goes
through `/auth/oidc/start` (state, nonce and PKCE are created and kept in memory for
10 minutes, bound to the browser by the `__Host-rackbook_login` cookie) and returns to
`/auth/oidc/callback`. The callback refuses duplicate or missing parameters, an
unknown, expired or replayed state, a different browser, a wrong `tid`, an identity
claim that is not a string, and an identity with no role (a 403 page; logged). The
identity is the claim lowercased (ASCII only). The browser then goes back to the page
it came from; only same-origin paths are followed, so there is no open redirect.
`POST /auth/logout` ends the Rackbook session only, not the Microsoft one, so the next
login may need no password.

**Sessions.** The cookie `__Host-rackbook_session` (`Secure`, `HttpOnly`,
`SameSite=Lax`) holds `{identity, method, issued, last_seen}` signed with
HMAC-SHA256; the server stores nothing. It expires after `idle` without activity (the
cookie is refreshed at most every 5 minutes) and after `absolute` in any case (and after
`claims_absolute` when the role came from claims, see below). It does
not contain the role: roles are evaluated from `auth.roles` on every request, so
removing someone from Git locks them out within one pull interval (it does carry the
groups and app roles of the sign-in, because the entries that name them are matched on
every request). Rotating
`RACKBOOK_SESSION_KEY` logs everyone out. API calls without a session get
`401 {"error":"login_required","login":"/auth/login?return=…"}`; console pages redirect
to the login page. Users with no role are refused (a tenant-wide Entra app does not
open the ledger to the whole tenant), so configure `auth.roles`; without it every
authenticated user is an editor, and Rackbook logs a warning at startup.

### SSO and passkeys

People who sign in through the identity provider get **no passkey sign-in and no TOTP from Rackbook**:
their second factor is the provider's own (Entra, for one, supports passkeys itself). A passkey session
never asks the provider, so it could not see a disabled account; this closes that gap instead of limiting
how old a passkey may be.

- `auth.passkeys` is **ignored** while an OIDC provider is configured. It is not an error, so an older
  `rackbook.yml` still loads: the server logs a warning at start and `rackbook check` prints
  `warning: auth.passkeys is ignored while an OIDC provider is configured`.
- The passkey routes stay and refuse: `POST /auth/passkey/begin|finish`, `POST /api/account/passkeys/begin|finish`
  and `DELETE /api/account/passkeys/{id}`, `DELETE /api/admin/passkeys/{id}` answer `403 passkey_sso`; nothing
  is written to `.rackbook/passkeys.yml`. The login page offers no passkey button, and the console hides
  the passkey part of **My account** and the passkey column of **Users** for an SSO identity.
- `auth.passkeys_oidc_max_age`, a refusal named `passkey_needs_oidc` and a `last_oidc` field were planned
  and are not built; nothing needs migrating. A `passkeys_oidc_max_age` key in `rackbook.yml` is reported by
  `rackbook check` as a warning (`no longer used and is ignored`), never as an error.
- The passkey code stays in Rackbook for local accounts, which will use it as a second factor
  ([design](docs/design-local-accounts.md), sections 2.2 and 14). Without an OIDC provider (there is no
  built-in login then) nothing about passkeys changed: `auth.passkeys` with another `auth.mode` is
  still an error.

### Roles from the identity provider's claims

`group:<id>` and `app-role:<value>` entries in `auth.roles` and `auth.auditors` match the ID token's
`groups` and `roles` claims (arrays of strings). The claims are read **at sign-in** and kept in the signed
session cookie; the entries are read on every request.

**App roles.** `app-role:<value>` matches one value of the top-level `roles` claim, exactly and
**case-sensitively**, like Entra app role values (a `group:` entry folds ASCII case, group ids being
GUIDs; app role values are names that differ by case). The prefix `app-role:` itself is not case-sensitive.
Only the top-level `roles` claim is read, never Keycloak's `resource_access` or `realm_access`.

```yaml
auth:
  roles:
    admin:   ["app-role:Rackbook.Admin"]
    editor:  ["app-role:Rackbook.Editor", "group:<entra-group-id>"]
  auditors:  ["app-role:Rackbook.Auditor"]
```

Per provider:

- **Entra ID.** App registrations, your app, *App roles*, *Create app role*: display name, *Allowed member
  types* Users/Groups, **Value** `Rackbook.Admin`. Then Enterprise applications, your app, *Users and groups*,
  assign people (any plan) or groups (Entra ID P1 or higher; nested groups are not expanded). Assigned roles
  arrive in the ID token as `roles` without further configuration. Prefer them to `group:` entries: a
  role is a readable name and does not depend on how many groups a person is in.
- **Keycloak.** Client roles arrive under `resource_access.<client>.roles`, which Rackbook does not read. Add a
  mapper to the client (Clients, your client, *Client scopes*, `<client>-dedicated`, *Add mapper*, *By
  configuration*, **User Client Role**): *Client ID* your client, *Token Claim Name* `roles`, *Claim JSON Type*
  String, *Multivalued* on, **Add to ID token** on. (**User Realm Role** does the same for realm roles.)
- **Authentik.** Add a scope mapping (Customization, Property Mappings, *Scope Mapping*) whose expression returns
  the roles, for example `return {"roles": [g.name for g in request.user.ak_groups.all()]}`, add it to the
  provider's scopes and list that scope in `auth.oidc.scopes`.

**Too many groups, too many roles.** Only the first 40 values of each claim, at most 700 bytes, are kept (about
19 Entra group IDs), so that the cookie stays small. A list that is cut at that limit **keeps the values that fit**,
in token order: a prefix can only lower a role, never raise it. Entra sends no `groups` claim at all to a person in
more than 200 groups; the token has `_claim_names` with a `groups` entry (and often `hasgroups: true`) instead,
and Rackbook detects both. Only this Entra overage drops **all** groups (a `groups` claim that comes next to
those signals is not used either). In every case **the sign-in succeeds**: a person whose only role is a group
role is refused as having no role (`login_refused`, reason `no_role`), anyone else gets the roles their other
entries give. The `login` or `login_refused` audit event carries `"groups": "overage"` and, for the roles claim,
`"app_roles": "overage"`, and the server logs a warning. The same marker appears when the whole session
cookie would be too long (4096 bytes with name and attributes, which only happens with very long names and values
that JSON has to escape): claim values are then dropped, last first from the longer list, until it fits; if even
that is not enough the sign-in is refused (`login_refused`, reason `session_too_large`, with its own error page) rather
than looping. The way out is app roles, or, in Entra, *Token configuration, Add groups claim, Groups assigned to the
application*, which sends only the groups the app uses.

**How fast a removal takes effect.** Claims are read only at sign-in. Someone removed from a group or app role at
the provider keeps the role until their next sign-in, and `auth.session.claims_absolute` (default `24h`) bounds
that: a session whose role (or auditor capability) came from `group:` or `app-role:` entries ends after that
long, whatever `idle` and `absolute` say, if it is shorter than `absolute`. The decision is made at sign-in
from which entries granted the role: a role an identity entry also grants (an exact entry, `*@domain`,
`oidc:<sub>`, `*`) keeps the normal limit, even when a group entry matches too. A role that only the claims
give (including a group entry that grants more than the identity entries do) is a claims session. It must
be positive and at most `absolute`; `rackbook check` reports a value that is not, and a default of 24 h under
a shorter `absolute` simply gives way to it. Like `idle` and `absolute` it is read at start. **My account**
says where the role comes from (*account name*, *a group*, *an app role*) and, for a claims session, when it
ends at the latest. Removing someone *by name* in `rackbook.yml` applies at the next pull, unless a domain,
group or app-role entry also matches them. The limit is decided on **every request**, from what the signed cookie carries (the identity, its groups and app
roles) against the current config, with the sign-in's rule: if claims contribute to the role or the auditor capability,
the session ends `claims_absolute` after it was issued. Nothing is stored in the cookie about that decision, so a cookie
that is replayed or requests that race cannot escape it, and a config change takes effect at once: `admin: [alice@x,
group:ops]` losing `alice@x` ends a 30-hour-old session on its next request, and putting `alice@x` back restores the
normal limit. (The answer is cached in memory per session, claims and config version, for cost only.) While `rackbook.yml`
does not load, roles are capped at viewer and would hide what claims give, so a session that carries any groups or app
roles gets the claims limit (fail safe); one that carries none is unaffected. In a deployment whose provider sends groups, a broken `rackbook.yml` therefore signs out everyone whose sign-in is older than `claims_absolute`, even people who hold their role by name; they can sign in again, and fixing the file does not bring the old sessions back. **OAuth grants** made
through the built-in authorization server (MCP clients) keep the groups and roles of the sign-in that approved
them for `claims_absolute`, counted from the earlier of the approving session's sign-in and the approval (so a session that
signed in 23h59m ago gives its claims about a minute); a grant with no recorded sign-in time has none left. After
that the grant is evaluated by identity entries alone, like an API token, so a role removed at the provider cannot
outlive that bound by refreshing: a viewer by name falls back to viewer, and a person with no identity entry at all
ends the grant at the next refresh (`invalid_grant` with `reason: claims_expired` and a description in the caller's language). This applies to groups as well as app roles.

**`audit/identities.json` and `role_changed`.** For every person who has signed in, Rackbook keeps in
`<state-dir>/audit/identities.json` (mode 0600, replaced atomically through a temp file, fsync and rename)
their `name`, the last effective `role`, the `auditor` flag, the time of the last sign-in and its `method`.
It keeps **no groups and no claims**. At each sign-in the effective role and auditor flag are compared with the
stored ones, and a difference appends a `role_changed` event
(`{identity, from, to, auditor_from, auditor_to, cause: "sign_in"}`); someone seen for the first time has
nothing to be compared with, so no event. A sign-in refused for having no role is compared too (`to: none`),
without counting as a sign-in. After `rackbook.yml` changes (a pull), the new role is computed **lazily**, at a
person's next request: once for each session and each version of the policy (the memory is per process, so one
extra comparison follows a restart), the role is compared with the stored one, and a difference is written
once as `role_changed` with `cause: "config"`; the stored role then moves on, so the next sign-in does not repeat
it. People who never come back are not recomputed, because their claims are not kept. A session older than the person's last
sign-in is left to the newer one, nothing is compared while `rackbook.yml` does not load (roles are then capped at viewer),
and the cause `claims` of the design is `sign_in` here: the only time claims change is a sign-in. The file is bounded to
5 000 people; past that, those with the oldest last sign-in are dropped, and they are simply new at their next
sign-in. `GET /api/audit/identities` lists it, for administrators and auditors, who also see the
sign-in events it summarises (see [docs/api.md](docs/api.md)). Activity writes `role_changed` as a sentence in all three languages, for example
*role changed from Editor to Viewer (after a rackbook.yml change)*.

Logins, refusals and logouts go to the server log (stdout) and, with `--state-dir`, to the
[audit log](#audit-log). Starting a login or a
passkey ceremony is rate limited per client (the first `CF-Connecting-IP` /
`X-Forwarded-For` address when the request comes from a loopback or private proxy).

## Local accounts

Local accounts (a username, a password and a mandatory second factor) sign in **beside** single sign-on, not instead of
it: `--auth login` offers whichever of SSO and local accounts are configured. The design is
[docs/design-local-accounts.md](docs/design-local-accounts.md); all seven pieces are built (third-party notices: [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)). The sign-in settings below are
read from `rackbook.yml` and flags, and edited on the [Sign-in & security page](#the-sign-in--security-page); people are managed in [Users](#users-local-accounts) and
look after their own account on [My account](#my-account-a-local-account).

**What you need.** `--auth login`, `--state-dir`, `--base-url` (https, the relying-party ID of passkeys), a session key,
and a state key. The state key is 32 or more random bytes (`openssl rand -base64 32`), different from the session key.
It encrypts `<state-dir>/accounts/accounts.enc` and `<state-dir>/secrets.enc` (XChaCha20-Poly1305, a subkey for each file
by HKDF), MACs `<state-dir>/accounts/usernames`, and authenticates the admin channel. It lives **outside** the state
directory: in `RACKBOOK_STATE_KEY` (base64) or a read-only file given with `--state-key-file`. Back the state directory
up and, separately, the key; a lost key means starting over with `rackbook accounts discard-store`. With no state key
there are no local accounts and sign-in is single sign-on only; with neither, the server does not start.

```sh
openssl rand -base64 32 > /etc/rackbook/state.key && chmod 0400 /etc/rackbook/state.key   # outside --state-dir
rackbook serve --auth login --state-dir /var/lib/rackbook --state-key-file /etc/rackbook/state.key \
  --session-key-file /etc/rackbook/session.key --base-url https://ledger.example.com ...
rackbook accounts recover alice --grant-admin --state-dir /var/lib/rackbook --state-key-file /etc/rackbook/state.key
# prints a one-time link: https://ledger.example.com/auth/local/setup#<token>
```

**Signing in.** `/auth/login` shows the password form, the single sign-on button, or both, by `auth.login.mode`; the form
asks for the username, the password and the second factor (a 6-digit code, or a passkey) **in one request** and answers
every failure the same way ("Username, password or code is wrong"): an unknown name, a wrong password, a wrong code, a
disabled, removed, invited or reset account all give the same status and body after the same work, so a guess never learns
which part was right. The sign-in, setup and re-authentication pages are documents of their own under `/auth/` with a
Content-Security-Policy of their own (no `'unsafe-eval'`, no form posted elsewhere).

```yaml
auth:
  login:
    mode: dual          # dual | sso_first | sso_redirect | local_only: what the page shows
    sso_only: false     # the local endpoint refuses accounts that are not admins (they are always let in)
  local:
    password_min_length: 12   # 12..64
    invite_ttl: 72h           # 1h..14d
    reset_ttl: 24h            # 1h..7d
    reauth_window: 10m        # 1m..1h
  throttle: {max: 10, window: 15m}                             # 1..1000, 1m..24h; always on, per network
  lock: {enabled: false, duration: 30m, scope: ip_account}    # 1m..7d; ip | ip_account | account
  nist_cap: 100                                               # 10..100, never above 100
  twofa_limits: {totp_per_day: 10, passkey_path_per_hour: 10} # 3..20 each
  captcha:                                                    # off until enabled, see "The CAPTCHA" below
    enabled: false
    provider: image           # image | turnstile | recaptcha | hcaptcha
    site_key: ""              # public; the token providers need it
    login: true               # on the sign-in
    links: true               # on opening an invite or reset link
    trigger: after_failures   # always | after_failures (the sign-in; links are always)
    threshold: 3              # 1..100
```

- **Modes.** `dual` shows both; `sso_first` shows the SSO button with "Use a local account" behind a click;
  `sso_redirect` goes straight to the provider (`/auth/login?local=1` shows the form, the way in for administrators when
  the provider breaks); `local_only` shows the form. Without a configured SSO provider every mode is `local_only`.
- **`sso_only`** only means something when the page offers SSO, and it is turned off (with a `settings_problem`
  `sso_only_without_local_admin` event) while no active local administrator with a second factor exists, so a push to
  `rackbook.yml` cannot lock everybody out. Under it every failure is `403 sso_required`, and only an administrator whose
  password and factor verified gets in. Disabling or removing the last local administrator, and editing the last
  local `admin` entry out of `auth.roles`, is refused while it is on.
- **The throttle** refuses a network after `max` failures in `window` (a shared office address shares the limit; with the CAPTCHA
  on it makes the CAPTCHA required instead, see below). **Locks** are
  off by default; when on, reaching the throttle's `max` locks the scope's key: `ip` the network, `ip_account` the account on
  that network, `account` the account everywhere (anyone who knows the username can keep the owner locked out; the owner can
  still sign in with a passkey, and an administrator can unlock). A verified passkey goes past the throttle and the locks.
- **The NIST cap** (SP 800-63B, at most 100 consecutive failures; you can lower it to 10): at `cap - 1` an account becomes
  `restricted` (a password check only from one of its ten most recent known networks, or after a passkey) and at `cap`
  `passkey_only`. **Second-factor limits:** ten wrong codes behind a right password in 24 hours stop TOTP for the account; ten
  wrong passwords after a verified passkey in an hour stop the passkey path.
- **Hashing.** argon2id (64 MiB, t=3, p=4) in three slots, one reserved for re-authentication and known networks. Every name that cannot
  sign in (unknown, invited, reset-pending, disabled, removed, restricted) is answered after a real hash too, in the same slot and with the
  same parameters as a real check, always: there is no budget and nothing imitates timing, so load cannot tell the two apart. The cost is
  that an attacker with enough networks can fill the two general slots (roughly 20 to 40 hashes a second): new networks then get `503 busy`,
  while known networks and re-authentication keep the reserved slot (design, "Hashing capacity under attack"). Under `sso_only` the
  refusals do the same real work too (the code is checked and the result dropped). A refusal does no I/O at all: failure counters are in memory and the store and the audit log take them at a fixed 5-second tick, in one write each, whatever the interval held, so neither a request's time nor the machine's I/O says whether a name is an account (design 8.8, Non-interference). The slot class is the network's: a network with a successful sign-in has the reserved slot whatever name it types.
- **Aggregated audit events.** Refusals are written as one `login_refused` summary per network and tick, with a histogram of reasons. Nothing a person typed, no password, code or link, and no
  typed name that is not an account, is ever logged or audited.

**The CAPTCHA** (`auth.captcha`) is off until `enabled: true`; the throttle and the NIST cap always apply. It protects the sign-in
and opening an invite or reset link (there is no self-registration and no forgot-password).

- **Providers.** `image` (the default when enabled) draws digits on the server with authcore's `ImageGenerator`: self-hosted, no
  call to anyone, works where outside services are blocked, and no image is stored anywhere (its answer is sealed into the attempt
  token). Image CAPTCHAs are read by OCR software and have no audio version, so they slow automated guessing only a little and some
  people cannot solve them: prefer a token provider where outside services are allowed. `turnstile`, `recaptcha` (v2) and `hcaptcha`
  show the provider's widget and are checked at the provider's siteverify endpoint. The provider and the other settings are read on
  every request: switching needs no restart.
- **Trigger.** `trigger: always`, or `after_failures`: required for a network (or a typed name) that has `threshold` failures in the
  throttle window, so whether a CAPTCHA appears never says whether a name exists. Links always need it while it is on. Reaching the
  throttle's `max` makes it required for that network instead of refusing it: a shared office gets a CAPTCHA, not a `429`.
- **Attempts.** With the CAPTCHA on, the page first calls `POST /auth/local/attempt`, which returns a sealed token (bound to the
  network, valid five minutes, used once) and says whether a CAPTCHA is needed now for the network, with what to show. The attempt
  knows no username: whether a typed name needs a CAPTCHA is decided at the sign-in, which answers `401 captcha_required` (the same
  for every name, before any hash) and the page then asks for an attempt with a challenge. Single use is one fact in one registry:
  a nonce is used once, whatever took it (a sign-in without a CAPTCHA, an image reservation, a verified solve, a passkey ceremony
  of a re-authentication or a reset proof), so an attempt that was used cannot be used again on another path. The registry has fixed
  sizes and per-network quotas, and nothing is evicted to make room. A wrong or junk solve counts as a failed guess toward the throttle.
- **Junk solves never lock.** A wrong, junk or provider-refused solve counts toward the throttle (it keeps the CAPTCHA required for that
  network) but not toward a lock of scope `ip`: locks follow failed sign-ins only, so nobody can lock a shared network by sending junk.
  A token refused only because it was minted for another network or is garbage counts for nothing. A network may make 20 siteverify
  calls a minute and have 2 in flight (a shared address shares them, like the throttle; past them the answer is `503 busy` with no
  call to the provider).
- **The secret of a token provider** is never in `rackbook.yml` (a `secret` key there is refused) and never on a command line. It is
  stored encrypted in `secrets.enc`, or given in `RACKBOOK_CAPTCHA_SECRET`, which wins and makes the command below and the console refuse.
  Set it on the Sign-in & security page (below), or from the server's machine:

  ```sh
  read -rs S; printf %s "$S" | rackbook accounts captcha-secret set --provider turnstile --state-dir /var/lib/rackbook --state-key-file /etc/rackbook/state.key
  rackbook accounts captcha-secret clear --state-dir /var/lib/rackbook --state-key-file /etc/rackbook/state.key   # every stored one; --provider names one
  ```

  A secret belongs to a provider (`--provider turnstile|recaptcha|hcaptcha`; with the server running, the provider in force is the default) and is used
  only while that provider is the live one: a provider never runs with another's secret. `set` reads the secret from standard input (or `--secret-file`, mode 0600) and refuses a terminal, which would show it. With the
  server running it goes over the admin channel and applies at once; stopped, it works on `secrets.enc`. The audit events
  `settings_secret_set` and `settings_secret_cleared` name the secret and never hold it, and it is in no log, no audit event and no
  API answer (`rackbook accounts list` says only `has_captcha_secret`). A token provider that is enabled with no secret refuses every
  sign-in that needs a CAPTCHA (fail closed) and the start logs a warning. `RACKBOOK_CAPTCHA_SECRET` is read once, when `serve`
  starts, and removed from the process's environment; git and anything else the server runs never inherit it. If `secrets.enc` cannot
  be read (a damaged file, a wrong key, a restore from a backup) the server does not start, and the error says what to do: restore the
  file, or stop the server and run `rackbook accounts discard-store` (files no key opens) or `accept-restore` (older than the audit
  log), then set the secret again with `captcha-secret set`.
- **Verification.** The result must come from the host of `--base-url` (authcore's host pin); a success that names no host is refused.
  For Turnstile the widget is given `action: "login"` (or `"link"`) and `cdata` set to the attempt's id, and the server requires
  both back (`captcha_failed`, reason `binding`), beside the sealed attempt that binds a solve to one attempt. Errors of the provider
  (network, status, undecodable answer, timeout) fail closed with `503 captcha_unavailable` and a retry; there is no fallback to
  another provider. At most 32 siteverify calls run at once, and two for one network (`503 busy` beyond). A probe asks the provider every 30 seconds with a dummy
  token and counts only its own network errors, timeouts and 5xx answers: five in a row over two minutes write `captcha_outage`
  (`code: start`, then `end`). Nothing switches automatically.
- **Content-Security-Policy.** The sign-in page (and the link page) allow the origins of the configured token provider and nothing else,
  only while it is on: Turnstile `https://challenges.cloudflare.com` (scripts, frames); reCAPTCHA `https://www.google.com` and
  `https://www.gstatic.com` (scripts, both scoped to `/recaptcha/`), `https://www.google.com/recaptcha/` and `https://recaptcha.google.com/recaptcha/` (frames); hCaptcha `https://hcaptcha.com` and `https://*.hcaptcha.com`
  (scripts, frames, styles, connections). The image provider needs none. The re-authentication page and the console get none.
- **Audit.** `captcha_failed` (reason `wrong_answer`, `rejected`, `hostname_mismatch`, `hostname_missing`, `binding`, `expired` or
  `unavailable`; the provider's own short error codes in `detail`), aggregated per network and minute like `login_refused`;
  a refusal for lack of room is `login_refused` with reason `quota` or `busy`.

**Links and setup.** An administrator (or the command line) invites a person; the link `/auth/local/setup#<token>` has the
token in the URL fragment, 256 bits, single use, expiring. The page reads it, removes it from the address, and sends
nothing until the person presses *Continue*, which holds the link for that browser for 30 minutes (another browser gets
`invite_claimed`). Setup sets a password (12 characters or more, not common, without the username or the host name) and a
**second factor that is not optional**: an authenticator app (TOTP) or a passkey, in one audited change that makes the
account active and signs the person in. A reset link says what it deletes: `password` (the person proves their factor, then
sets a new password), `second_factor` (the person enters the current password, then enrols a new factor) or `all` (a new
invite). There is no e-mail and no "forgot password": a lost factor is an administrator's reset.

**Re-authentication.** `/auth/local/reauth` is the same one-step form for a person who is signed in; three failures end every
session of the account. A local account that did not fully authenticate within `auth.local.reauth_window` is answered `403
reauth_required` when it creates an API token, changes its own account or approves an OAuth/MCP client; a single sign-on session is
asked the same, at the provider, when it creates an API token or runs the OIDC test sign-in. Saving roles or the sign-in settings and
changing an account in **Users** need a fresh sign-in instead (`403 fresh_signin_required`). In **Tokens**, **Users** and **Sign-in &
security** the prompt is next to the button and opens a new tab; **My account** and the MCP approval go to the page and come back.

**Revocation.** Disabling, removing or resetting an account (any scope), and `recover`, revoke every API token it created and
every OAuth/MCP grant it approved. The block is the account store's own revocation list, written in the same audited change and
consulted by the token registry and the OAuth server on every use, so a revoked token or grant is refused at once whatever Git
does (write mode `pr`, a refused push). The record in `.rackbook/tokens.yml` is a direct commit made afterwards and retried every
minute; nothing waits for it. The offline command line records the revocations and the server applies them when it starts, before it
serves. Until a revocation that could not be resolved is done the account cannot be enabled or set up again.

A token or grant is refused by a second rule too, which needs no list: each account keeps `credentials_valid_after`, set by every
disable, remove, reset and `recover`, and any API token created by the account, or grant approved by it, before that time is refused.
That catches a token that was only in a pull request, or waiting for the Git lock, when the account was disabled. The token list in
the console shows such tokens as revoked.

**Restoring the store.** The revocation list is part of the account store, so `rackbook accounts accept-restore` (from a backup) loses
the revocations made after it, and `discard-store` loses the list altogether. `accept-restore` therefore refuses every API token and
OAuth grant that any local account made before the restore (`credentials_valid_after` of every account is the restore time) until they
are made again, and, when the audit log cannot be trusted, also records every API token as a pending revocation. After `discard-store`
no local account exists, so no `local:` token or grant has a role, and no username can be used again.

**The admin commands.** `rackbook accounts invite | reset | unlock | disable | enable | remove | end-sessions | recover`
talk to the **running server** over an admin channel (a Unix socket `<state-dir>/admin.sock`, mode 0600, on Linux and macOS;
a named pipe `\\.\pipe\rackbook-<16 hex of SHA-256 of the state directory>` on Windows that only the server's account and
Administrators can open and that a second server cannot take). The OS permission is defence in depth: access is by
possession of the state key, in a mutual handshake (the server proves it holds the key before the client sends anything) and
AES-256-GCM sealed frames with a counter, so a relay under the same account can neither read nor forge anything. A link is
printed to your terminal only, a command never takes a password, and each writes an event with `method: cli` and
`operator:<name>` (`--operator`, default the OS user). With the server stopped they take the state directory's lock and
work on the files directly, with the same output (pass `--base-url` for a full link).

| Command | What |
|---|---|
| `invite <username> [--name ...]` | makes the account and prints its setup link |
| `reset <username> --scope password\|second_factor\|all`, `reset --all` | issues a reset link: the account is `reset_pending` (no role), its sessions end, its counters and known networks clear; `--all` is for incident response |
| `unlock <username>` | clears locks and failure counters, lifts `restricted` and `passkey_only` |
| `disable`, `enable`, `remove <username>` | `disable`, `remove` and `reset --all` ask for confirmation (`--yes` skips it); offline, `disable` and `remove` apply the last-local-administrator guard when `--config` names rackbook.yml. Disable renews the session id and secret, so sessions end at once and an old cookie does not return on enable; remove leaves a tombstone, the name stays used |
| `end-sessions <username>\|--all` | renews the session id and secret |
| `recover <username> [--grant-admin]` | the lockout fallback: invites the account if it does not exist, else issues a full reset; `--grant-admin` also commits `local:<username>` to `auth.roles.admin` (online; offline it prints the line to add) |
| `captcha-secret set\|clear` | stores or removes the CAPTCHA provider's secret in `secrets.enc` (see [The CAPTCHA](#local-accounts)); `set` reads it from standard input or `--secret-file`, never from an argument |
| `list`, `rekey`, `accept-restore`, `discard-store` | offline repairs of the store, see below |

What the server does around the identity (since piece 3):

- **`--auth login` with a state key** opens the encrypted account store at start, with the full start sequence, and **refuses
  to start** when it cannot: a wrong or missing key (a state directory that holds account files and no key is refused
  too), a store that is missing, older than the audit log or edited, a log that was rolled back. The message names the code
  and the offline command that applies (`rackbook accounts accept-restore`, `discard-store`, `rekey`).
  `--audit-retention-months` keeps the exact months the account files need.
- **Sessions of method `local`** are the same signed cookie, with the account's session id (`sid`), the time of the last full
  authentication (`aat`) and the factor, and its MAC key is derived per account (`HKDF-SHA256(session key, salt = the
  account's session secret, info = "rackbook.session.local.v1" + sid)`). A session stops being valid when the account's
  session id or secret is renewed and when the account is disabled, removed, reset or not set up; a state key alone, or the
  session key alone, forges nothing. The only code that issues one is `login.Service.IssueLocal`, called after a verified
  sign-in.
- **`local:` entries** in `auth.roles` and `auth.auditors` (see [Roles](#roles)), evaluated for a local identity on every path:
  console sessions, API tokens (`created_via: local`) and OAuth grants and access tokens. Disabling an account stops its tokens
  at once and revokes them, so enabling it again does not bring them back (see **Revocation** above).
- **The role editor** offers the accounts by name, notes the entries that match nobody, and counts local admins in the
  last-admin rule (see [Editing roles in the console](#editing-roles-in-the-console)).
- **Audit.** Events carry `target` (the account an administrator or the command line acted on): `account_invited`,
  `account_link_opened`, `account_setup_completed`, `account_reset_issued`, `account_unlocked`, `account_disabled`,
  `account_enabled`, `account_removed`, `sessions_ended`, `login`, `reauth`, `login_refused`, `account_restricted`,
  `account_locked`, `account_revocations_applied`, `sign_in_degraded`, `settings_problem`, `captcha_failed`, `captcha_outage`,
  `settings_secret_set`, `settings_secret_cleared`. Every account change and every local sign-in **fails closed**: when the audit log
  cannot be written the answer is `503 audit_unavailable` and nothing changes.

The offline commands `rackbook accounts list | rekey | accept-restore | discard-store` work on the encrypted files with the
server stopped (`list` only reads). `rekey` moves everything to a new key, `accept-restore` takes a store that was restored
from a backup, or an audit log that was rolled back, and puts the affected accounts into a reset instead of trusting them,
and `discard-store` starts over after a lost key while keeping every username used (a username is never reused). Rolling
back the state directory *together with* the end of the audit log is not detected by the account store itself: enable the
daily audit anchor or keep a copy of the log elsewhere ([docs/design-local-accounts.md](docs/design-local-accounts.md), 4.7).

**Passwords of local accounts** need at least 12 characters (a setting, 12 to 64; at most 128), counted as characters, with no
composition rules and no expiry. A password is also refused when it is on the built-in deny list of the most common passwords (alone, with a few
digits or symbols added, or repeated), when it is weak by structure (fewer than 5 different characters, one unit
shorter than the minimum length repeated at least twice, the same word three times or more, or runs such as `123456` or `qwerty` making up more than half of it),
or when it contains the username or the host name. There is no breached-password list: a second factor is mandatory for every local account and sign-in is throttled, and the strength
rules only remove the first guesses ([docs/design-local-accounts.md](docs/design-local-accounts.md), 4.2 and 15).

### The Sign-in & security page

**Sign-in & security** under Settings in the sidebar (`/admin/signin`, administrators only: an auditor with no admin role, a viewer or an editor gets `403`;
an API token and an OAuth or MCP access token never reach it) edits everything above and the single sign-on provider, with no
restart. Its two tabs follow the design (docs/design-local-accounts.md, section 9):

- **Security**: the login mode and `sso_only` (with the local-administrator guard), local accounts (available or not, and why; the
  minimum password length; the invite, reset and re-authentication windows), the CAPTCHA (enabled, provider, site key, secret, where it applies,
  trigger and threshold, the image warning, the outage banner), the throttle, the lock with the warning of each scope, the NIST cap, the
  second-factor limits and **AI clients (MCP)**: the switch that commits admins' MCP changes directly
  ([What agents may write](#what-agents-may-write)).
- **SSO**: the provider of `auth.oidc` (issuer, client id, scopes, identity claim and mode, name claim, button label, allowed tenants), its
  client secret, the **Test sign-in** and, read-only, the outside issuers `/mcp` trusts (`auth.mcp.trusted_issuers`, edited in `rackbook.yml`).

**Saving** is a commit to `rackbook.yml` through the same path as the role editor (`yamledit`: comments, key order and layout stay; only the
lines of the keys that change are touched), after a diff of the file and the list of keys that change. With `write.mode: pr` it opens a
pull request, and nothing changes until it is merged. A stale draft is a conflict (reload and make the change again), a `rackbook.yml`
that does not load pauses the page, and saving needs a **fresh sign-in** (`403 fresh_signin_required`).
While there are unsaved changes a bar with **Check and save** stays at the bottom of the page; the diff and the keys that change are
reviewed in a dialog. Rarely used settings are folded; a block with a changed, wrong or refused setting, or a warning, stays open.
When a sign-in is too old (here, in **Tokens** and in **Users**), the prompt is next to the button pressed and opens the sign-in page in a new
tab: what was typed stays, and the person presses the button again. **My account** and the approval of an MCP client go to the page and
come back. Every change writes `settings_changed` (the area: `security`, `captcha`, `lockout`, `sso` or `mcp`, and the
keys with old → new); a change that arrives by a pull writes it too, with `cause: config`; the commit is its own `commit` line.
While the audit log cannot be written the page refuses changes (`503 audit_unavailable`).

**Recovery from a broken single sign-on configuration.** Saving the sign-in settings (and starting a test sign-in) from a single sign-on session needs a recent sign-in at the provider (design 6), so it needs a working live provider. If the provider is misconfigured or down, an administrator cannot save through an SSO session: sign in as a **local administrator** (`/auth/login?local=1`; a local session re-authenticates with its own password and second factor), or edit `auth.oidc` in `rackbook.yml` directly (a commit to the data repository, which the server reads on its next pull), and use `rackbook accounts recover <username> --grant-admin` if no local administrator exists.

**What it refuses**, so that a save cannot lock people out:

| Refusal (`error`) | When |
|---|---|
| `sso_only_no_local_admin` | turning `sso_only` on with no active local administrator who has a password and a second factor |
| `no_local_admin` | `login.mode: local_only`, or removing single sign-on, with no local administrator |
| `sso_test_required` | changing who may sign in through SSO (issuer, client id, identity claim or mode, scopes, tenants) with no local administrator, unless **Test sign-in** has succeeded, as an administrator, with these very settings |
| `captcha_secret_required` | enabling a token provider (Turnstile, reCAPTCHA, hCaptcha) with no secret stored, set or in the environment |
| `oidc_secret_required` | changing the issuer or client id without entering the client secret again in the same save; clearing the client secret while SSO is on |
| `pinned_by_deployment` | changing the issuer, client id, identity claim (`identity_claim`, `identity`) or allowed tenants that `RACKBOOK_OIDC_ISSUER`, `RACKBOOK_OIDC_CLIENT_ID`, `RACKBOOK_OIDC_IDENTITY_CLAIM` and `RACKBOOK_OIDC_ALLOWED_TENANTS` pin |
| `secret_from_environment` | setting or clearing a secret that `RACKBOOK_CAPTCHA_SECRET` or `RACKBOOK_OIDC_CLIENT_SECRET` provides |
| `secrets_unavailable` | setting a secret with no state key (secrets can then only come from the environment) |
| `pr_mode_repoint` | changing the provider through a pull request (the client secret is bound to the provider in force) |
| `mcp_disabled` | changing the MCP switch while no OAuth issuer is configured for MCP (`auth.mcp`) |
| `invalid_settings` | a value outside its bounds, a bad duration, a site key with other characters than letters, digits, `-` and `_`, SSO removed while `auth.mode: oidc` is in the file, or anything `rackbook.yml`'s loader refuses |

**Secrets are write-only.** The page and `GET /api/admin/signin` say only `has_captcha_secret` and `has_oidc_client_secret`, and where the secret in
use comes from. *Change* takes a new value, a blank field keeps what is stored, *Clear* removes it. A secret is never returned,
never logged, never in an audit event (`settings_secret_set` and `settings_secret_cleared` name it) and never written to `rackbook.yml`.
An environment secret shows as "set by the deployment", with no *Change* and no *Clear*.

The CAPTCHA secret is stored per token provider and used only while that provider is the live one, so entering the secret of the provider
you are switching to cannot break the one in force (while a pull request waits, or if a push fails), and switching to a provider that has none
stored needs one in the same save. The page lists the providers that have a stored secret (names, never values); *Clear* removes every one of them.
A secret an earlier build stored with no provider is not used: set it again for its provider. The environment's `RACKBOOK_CAPTCHA_SECRET` is
the deployment's and serves whichever provider is live.

**Test sign-in** signs the administrator in at the provider with the settings on the page, saved or not, through the same redirect URI
(`<base-url>/auth/oidc/callback`), and ends in a result (who signed in, with which role, whether they are an administrator) and never in a session:
nothing live changes, whether it succeeds or fails. The client secret of a test is the one typed for it, or the one in use when the issuer and
client id are the ones it is for. It also works while SSO is off (a first setup, a missing or misbound secret), vouches for the settings **with the secret it was made with**
(a save that changes who may sign in, or the secret, with no local administrator needs a test for exactly that), and the provider's connections (the live login's and a test's alike) never reach a link-local or cloud metadata address
(169.254.0.0/16, fe80::/10, fd00:ec2::/64, 100.100.100.200, 192.0.0.192, 168.63.129.16), checked when the connection is made, so a name that resolves
there or a DNS rebinding is refused too; private, loopback and Tailscale (100.64.0.0/10) addresses are allowed, and the environment's proxy is honoured
(with a proxy, the proxy decides what it reaches). A test lives ten minutes in memory.

**Banners** tell administrators, until they are resolved: `sso_only_without_local_admin` (sso_only is on and no local administrator exists, so
it is treated as off), `oidc_secret_binding` and `oidc_pin_mismatch` (SSO is off), a CAPTCHA provider outage, and an audit log that cannot be
written. Console demos of every state: `MOCK_LOGIN=1 MOCK_SIGNIN=<flags> npm --prefix web run dev:mock` (the flags are listed at the top of
`web/dev/mockSignIn.ts`).

### Users (local accounts)

**Users → Local accounts** (`/admin/users/local`, administrators only; an API token, an OAuth or MCPHub access token, a viewer, an editor and an auditor
with no admin role never reach it) lists the accounts with their state (invited, active, restricted, passkey only, reset pending, disabled, removed), role,
which second factors they have (never their secrets), last sign-in, a running lock or an exhausted authenticator, the pending link, and the pending revocations. What
an administrator can do is what `rackbook accounts` does, by the same code, with the administrator as the actor of the audit events (`target`, a `change:` id):

- **Invite** a username (`^[a-z][a-z0-9._-]{0,31}$`, never used before, a removed name stays used) with a display name and, optionally, a role, which is saved
  as `local:<username>` in `auth.roles` through the role editor's write path (if that fails the invite stands and the list offers *Assign a role*). The **link** (an invite or a reset)
  is shown once, to the administrator who made it: it is not in the list, the audit log or the server log, and nothing is e-mailed. Copy it and pass it on yourself.
- **Reset** (password, second factor, or a *full reset*, which says that whoever opens the link takes the account over), **Disable**, **Enable**, **Remove**
  (a tombstone stays, so the name is never used again), **End sessions**, **Unlock** (clears the locks and counters and lifts *restricted* and *passkey only*).
  Disable, remove and reset end the sessions and revoke the account's API tokens and OAuth grants.
- **Revocations** are first recorded as pending in the same change and then carried out: a revocation that cannot be made yet (tokens.yml unreadable) stays listed in the account's opened row
  with *Retry now*, is retried every minute and at start, and keeps the account from being enabled until it is done.
- **What it refuses.** Disabling, removing or resetting **yourself**, and disabling, removing or resetting the **last active local administrator** while local accounts are the
  only way in as an administrator (`sso_only` in force, or no single sign-on), are refused (`not_yourself`, `last_local_admin`); the command line is the way out of a lockout
  (`rackbook accounts recover`). Every change needs a **fresh sign-in** (`403 fresh_signin_required`, the same as saving roles and the sign-in settings; creating an API token
  needs one within `auth.local.reauth_window`, `403 reauth_required`) and fails closed (`503 audit_unavailable`) while the audit log cannot be written.
  The API is in [docs/api.md](docs/api.md#local-accounts-users-and-my-account-apiadminaccounts-apiaccountlocal).

### My account (a local account)

**My account** (`/account`) for a signed-in local account shows its details, last sign-in, warnings (a wrong second factor since the last sign-in, *restricted*, *passkey only*, only one
second factor) and the notices of what an administrator did to it (reset, disabled, enabled, unlocked; *Dismiss* records that they were seen). Behind a recent authentication it can
**change the password** (the strength rules of the design, with the `weak` and `common` messages), **add or replace the authenticator app**, **add, rename and remove passkeys**
(up to ten; **the last second factor can never be removed**, because the second factor is mandatory), and **sign out everywhere**, with "Also revoke my API tokens and app connections"
ticked by default and the list shown. A new password, a replaced or removed factor and signing out everywhere end every session of the account; the browser that made the change keeps
its own. Sessions are stateless cookies, so the page describes this session rather than listing the others. A person who signs in through single sign-on keeps the page they had: identity,
role, sign-in method and authorised MCP clients; nothing local appears there, and the local endpoints answer them `403 local_only`.
Console demos of every state: `MOCK_LOGIN=1 MOCK_ACCOUNTS=<flags> MOCK_ACCOUNT_KIND=local npm --prefix web run dev:mock` (the flags are listed at the top of `web/dev/mockAccounts.ts`).

## Audit log

With `--state-dir`, Rackbook keeps an append-only audit log in `<state-dir>/audit/`: one file per month
(`audit-2026-11.jsonl`, UTC), one JSON object per line, mode 0600, and `head.json` beside them. Without
`--state-dir` there is no audit file: the same events only go to the server log, as before.

**What is recorded.**

- Sign-ins: `login` and `logout` (identity, name, method, the effective role at sign-in, client address), and
  `login_refused` with a `reason`: `no_role`, `tenant`, `claims`, `session_too_large` or `passkey_failed`. A sign-in whose groups or
  app roles could not be used whole carries `"groups": "overage"` or `"app_roles": "overage"`.
- `role_changed`: a person's effective role or auditor flag differs from the one Rackbook stored for them:
  `from`, `to`, `auditor_from`, `auditor_to` and `cause` (`sign_in`, or `config` after a `rackbook.yml` change).
  The stored values are in `audit/identities.json` (see [Roles from the identity provider's claims](#roles-from-the-identity-providers-claims)).
- Writes that did not end in a commit on `/infra`: `write_refused` (with the `area` and a `code` such as
  `conflict`, `forbidden`, `validation_failed`).
- Secrets: `secret_revealed`, `secret_reveal_refused` and `reencrypted`: who, which host and file, never a value.
- An SSH key proposed over MCP: `ssh_key_proposed` (area `infra`): who, and the name, fingerprint and client in `detail`.
  Renewals, refusals, expiry and dismissals are not recorded; saving the key is the usual `commit`.
- The remote console: `console_started` (written first, and without it nothing is sent), `console_finished` and `console_refused`: who, which host and action, the reference `rb-<number>`, never the output.
- `commit`: written after Rackbook's own push to the data repository (`area: ledger`) or the infra repository
  (`area: infra`) succeeded. It holds the full commit hash, the repository name, the record and who made the
  change (for an API token, the token's name is in `detail`). A write that opens a pull request, or fails, is not
  a commit line.

A successful write is not copied into the log: the commit is the record, and the `commit` line only says who
made it. The client address comes from the same rules as the rate limits (`--trusted-proxy`), not from the
proxy's address.

| Flag | Meaning |
|---|---|
| `--audit-addr` | How much of the client address is kept: `truncate` (default: IPv4 without the last octet, IPv6 only the first 48 bits), `full` or `none`. `full` still keeps an IPv6 client as its /64, because the same function that rate-limits clients groups it that way. |
| `--audit-retention-months` | Delete month files older than this many whole months before the current one. `0` (default) keeps everything. The current month is never deleted. |

Both are server flags, not `rackbook.yml` keys: the data repository can be edited by people who must not be
able to shorten the retention or widen the addresses, so the deployment decides.

**The chain.** Every line carries `seq` (1, 2, 3, ...) and `prev`, the SHA-256 of the line before it, and
`head.json` holds the `seq` and hash of the last line. Take out, change or reorder a line and the next one no
longer fits; cut lines from the end and `head.json` no longer matches; a new month starts from the last line of
the month before. Anyone who edits a line without rebuilding everything after it, and `head.json`, is caught.
This does not protect against someone with root on the host: they can rewrite all the files and `head.json`
together. It makes quiet edits visible; it does not make them impossible.

**Crashes.** Each line is written with one `write` and then `fsync`. A crash can leave a last line without its
newline (the server moves it to `audit/torn-<seq>.jsonl` and continues from the last complete line) or
`head.json` one line behind (the server brings it up to date). Both are repaired at start and are not
tampering. Any other mismatch is logged as an error; the server still starts and keeps appending, and
repairs nothing. The first thing it appends is a `chain_problem` event for each problem (the kind in `code`, the
broken `seq` and what `head.json` said before, in `detail`), so the evidence is inside the chain before
`head.json` moves on. The problem stays listed, and the server reports the log as not OK, until an
administrator acknowledges it (see [Activity](#activity)).
A last line cut short while `head.json` does not show a crash is set aside in `torn-<seq>.jsonl` too, and recorded
as a `chain_problem` event (code `edited`, with the file name); auditing continues. Only if the partial line cannot
be set aside, or a failed write cannot be undone, does the server write nothing more: it logs an error and reports
the log as failed, because appending would glue a line onto a partial one.

**Checking.** `rackbook audit verify --state-dir <dir>` reads the log and prints what it found: the number of
lines and files, and each problem (`edited`, `missing`, `reordered`, `cut_from_end`, `head_mismatch`,
`anchor_mismatch`, `anchor_ahead`, `anchor_invalid`, `anchor_unreadable`) with the `seq` it starts at. `--repo <clone>` also checks the
[daily anchors](#the-daily-anchor) in that clone of the data repository. A problem the server already wrote down is listed as `recorded at seq N` and still counts;
once acknowledged it is also listed as `acknowledged at seq N`, and still counts. It never changes a file. It exits 1 on any problem, and 0 when the chain is intact; a torn
last line or a `head.json` one line behind alone are warnings and exit 0. `--json` prints the report as JSON.

**Retention.** With `--audit-retention-months`, old month files are deleted at start and once a day. Before a
file goes, `head.json` records the first file kept and the `prev` of its first line, so `verify` starts there and
does not report the deleted months as missing. Nothing is deleted while the chain has a problem that is not yet recorded in it. After a recorded chain
problem, retention keeps the month that holds the `chain_problem` event and every later month until an
administrator acknowledges the problem on the Activity page (older months are still deleted); once it is
acknowledged, that month is deleted like any other when its turn comes. The acknowledgement is a
`chain_problem_ack` line in the chain itself (`detail: through:<seq>`), so it can be audited too. Each skipped
run logs a warning with the reason. If a start or crash left months behind that `head.json` already says are gone,
they are not a problem, and the next retention run deletes them.

### The daily anchor

Off by default, and optional. It narrows the one thing the chain cannot do: someone with root on the host can
rewrite every audit file and `head.json` together, and nothing inside the log would show it. With

```yaml
audit:
  anchor: daily      # absent or "off": no anchor is written (any other value is a `rackbook check` error)
```

Rackbook appends one line to `.rackbook/audit-anchors` in the data repository, at most once per UTC day and
only if the log has moved on since the last anchor:

```json
{"day":"2026-11-20","seq":812,"hash":"sha256:…","at":"2026-11-20T03:05:12Z"}
```

`seq` is the head of the audit log and `hash` the hash of that line. The file is committed through the normal
write path (`audit: anchor seq 812`, made by `rackbook-audit-anchor`, method `system`; no sign-in can produce
that identity), so it is a Rackbook commit like any other and gets its own `commit` line in the log, after the
anchored `seq`. A background job tries shortly after start and then every hour; a failed push leaves nothing
behind, is logged, and is tried again at the next check. Reading never waits for it (a write of the anchor
queues behind other writes as any write does). It decides "already anchored today" only from an anchor that is
valid and matched the log; it writes nothing while the audit log has a problem nobody has acknowledged, other
than an anchor that cannot be one (an anchor would vouch for a log that is not intact); and it does nothing but
log a warning without `--state-dir`, without Git, or on a `--read-only` server. The setting is read from the
current config, so a change that arrives by pull takes effect without a restart. Lines that are not anchors
are never rewritten: Rackbook only appends, and reports them.

**Checking the anchors** happens at start, after each pull and in `rackbook audit verify --repo <clone>`, and
does not depend on the setting: a leftover file still catches tampering after `anchor` is switched off.

- *Against the log.* Each anchor whose `seq` is still in the kept log must name the hash of the line at that
  `seq`. A line that differs is an `anchor_mismatch`; an anchor beyond the end of the log (it was cut or reset)
  is an `anchor_ahead`. An anchor that cannot be one is an `anchor_invalid`: its day is more than a day in the
  future, or its day or `seq` does not come after the one before it.
- *Against Git history.* The server checks every commit on the tracked branch that touches
  `.rackbook/audit-anchors`, and for each of its parents (so on every side of every merge, not one line of
  history: a merge that takes a forged side is not hidden by Git's default history simplification) that the file
  is the parent's with lines appended and nothing else. A commit that changed or removed a line is an
  `anchor_rewritten`, and the problem carries that commit's hash. A human merge that combines two sides each
  with their own new lines also differs from one parent and is flagged: the server's own history is
  fast-forward only and does not make such merges. After the first check (at start) only the commits not
  reachable from the last checked one are read; if that commit is no longer an ancestor of the tip, everything is
  checked again. The position is kept in memory only, so every start checks the whole history. `rackbook audit
  verify --repo` checks the same on the clone's checked-out HEAD when the clone is a Git repository.
- Every wrong anchor is a problem of its own (its fingerprint is the anchor line and what was found), so
  acknowledging one never hides another, and the same condition is recorded once however often the check
  runs. At most 20 are recorded per pass, then one `anchor_more` entry; the rest follow on the next passes.
  They go through the same banner and acknowledgement as any chain problem.
- *Order.* An anchor is out of order (`anchor_invalid`) if its day or `seq` does not come after the previous
  anchor **that matched the log**. A line that did not match (ahead, mismatch, future) never becomes that
  baseline, so a forged line does not make the real anchors after it invalid.
- *Retention.* With `--audit-retention-months 0` (keep everything) no anchor is ever skipped. With a retention,
  an anchor is skipped (and counted) only if all of these hold: its `seq` is below the first line kept; its day is
  on or before the first day of the cutoff month (now minus N months; the writer can anchor the last line of the
  month before just after midnight on the 1st, so the 1st itself is allowed); and it comes before the newest
  anchor that matched the log (not simply the last line of the file). `head.json` is not consulted, and neither is
  which month files are present beyond where the kept log begins: both can be forged. What a deletion that looks
  like retention can still hide is at most the lines retention itself would drop, plus the first day of the
  cutoff month. `rackbook audit verify --repo` skips nothing unless it is given `--retention-months` with the
  server's number. `--repo` reads the clone without following a symbolic link: `.rackbook` and the file are
  opened relative to the clone with `os.OpenRoot`, and a link in place of either is refused.
- *A check that cannot be done is a problem, not a pass.* If the anchor file at the tip is not a regular file (a
  symbolic link, a directory), the history check fails or git's answer does not fit what was asked, or a version
  of the file is above 4 MiB, the server records an `anchor_unreadable` problem with a reason (`not_regular`,
  `history_error`, `history_desync`, `too_large`, `read_error`), shown in the banner and acknowledged like any
  other. It is recorded once per reason and tip (its fingerprint). A reason that git or the disk can cause for a
  moment (`history_error`, `read_error`: a timeout, a failed command) only warns the first time; the second
  failure in a row of the same reason is recorded, whatever the tip is (the tip may move while git is in trouble),
  and a success starts the count again. The others are no accident and are recorded at once. `rackbook audit
  verify --repo` exits 1 when the history check or the read fails, and also for a directory that is no Git
  repository (`anchor_unreadable`, reason `not_repository`): with `--no-history` it checks only the file as
  checked out, prints a note that the history was not checked, and does not fail.
- A commit that leaves the anchor file as a directory, a symbolic link or a submodule is an `anchor_rewritten`
  too. The history check reads each commit's entry with `git ls-tree -z` (the runner allows that for this one
  state file only) and the blobs by object id with `git cat-file --batch`, checking that each answer is the
  object asked for and consuming exactly its size, a few commits at a time: it does not hold the history in
  memory.

**Direct push only.** The anchor is a commit of its own, so `rackbook check` refuses `anchor: daily` with
`write.mode: pr` (it would open a pull request every day, and nothing would be anchored until someone merged
it).

**What it protects, and what not.** Rewriting an audit line older than the last anchor now needs the anchor to
change as well. Changing the anchor file by a new commit is still possible for anyone who can push to the data
repository, including whoever holds the server's push credentials. What the anchor gives is that such a change
stays in Git history, visible to anyone with a clone or on the Git host, and that Rackbook flags it
(`anchor_rewritten`, `anchor_mismatch`). Rewriting the history itself is flagged as a rewritten remote
(`history_rewritten`). The most recent day stays open: lines written after the last anchor are protected only by
the chain. It says nothing about what the log did not record, and it does not stop anything: it makes quiet
changes visible to people who look. The anchor commits touch only `.rackbook/`, so Activity shows them to
admins and auditors, never to viewers or editors.

**Migration.** Earlier versions wrote the `/infra` audit to `infra-audit.jsonl` in `--state-dir`. At the first
start with the audit log, its entries are copied into the log with their original times (`audit/migrated` marks it
done). If a start is cut short in the middle, the next start finishes the copy without repeating lines. The old
file stays where it is and is no longer written to.

## Activity

The **Activity** page (`/activity`) is one timeline of everything that changed: the commits of the data
repository, the commits of the `--infra-repo` repository and the audit log. Each row says when, who, what, and
whether Rackbook can vouch for it; a commit opens its diff. The filters (person, area, collection, record, from,
to) are in the URL, so a link reproduces the view; "Load more" pages through older entries.

**Who may see what.** Every request needs a role; what a role shows is decided in one place
(`canSee` in `internal/api/activity.go`):

| Area | What it holds | Who sees it |
|---|---|---|
| `ledger` | commits of the data repository that touch ledger files (never a file under `infra/` or `--infra-dir`) | every role |
| `ledger`, state | commits that touch `.rackbook/` (tokens, passkeys, audit anchors) | admins, auditors |
| `audit` | sign-ins, refusals, `role_changed`, `write_refused`, acknowledgements, chain problems | admins, auditors |
| `infra` | commits of the infra repository (with `--infra-dir`: the commits of that directory of the data repository) and the infra audit events (secret reveals, re-encryption) | `--infra-admins` and `--infra-auditors`, signed in with the console login |

Without `area`, a request returns every area its caller may see. Naming an area the caller may not see is a `403`.
The client address of an audit event is shown to admins and auditors only. The JSONL export is for admins and
auditors; it holds the areas the caller may see. *Auditors* are on the list `auth.auditors`
(see [Auditors](#auditors)); they see this page read-only: no *Acknowledge* button, no secrets, no writes.

**Verified.** Anybody with push access can write any author and any `Edited-by` trailer, so a commit's
trailers prove nothing. A commit is **verified** only when Rackbook itself made it: after its own push it writes a
`commit` line, with the full hash and the signed-in identity, to the audit log. For verified commits the person comes
from that line (and the API token's name, if one was used). Every other commit shows the Git author and trailers as
written, marked **unverified**, and the `identity` filter never matches it. Without `--state-dir` there is no audit
log, so every commit is unverified. `commit` lines are not rows of their own; they only verify a commit. A cache of
them, `audit/index.json`, is updated as the log grows; it can be deleted at any time and is rebuilt from the chain.

**API.**

| Request | Meaning |
|---|---|
| `GET /api/activity` | `since`, `until` (RFC 3339 or `YYYY-MM-DD`; a date for `until` includes that whole day, UTC), `identity`, `area` (`ledger`, `infra`, `audit`; repeat it or separate with commas), `collection`, `id` (needs `collection`; commits with that exact `Record` trailer), `limit` (default 50, at most 200), `cursor`. Answers `{"items": [...], "cursor": "...", "areas": [...], "audit": true}`; `cursor` is absent on the last page. `collection` leaves out infra and audit rows, which belong to no collection. |
| `GET /api/activity?format=jsonl` | Admins and auditors. The same filters, no cursor: every match, one JSON object per line, as `application/x-ndjson` with `Content-Disposition: attachment`. It stops at 50 000 rows, or when its work budget is spent, with a last line `{"truncated":true}`. |
| `GET /api/activity/commit/{area}/{hash}` | What a commit changed (`ledger` or `infra`): the files with status and unified patch. The patches together are capped at 256 KiB (a file that crosses it says `truncated`), at most 200 files. Files under `.rackbook/` are left out for everyone but admins and auditors, and a commit with nothing else is a `404`. In the infra repository SOPS and vault files, and anything under `secrets/`, are listed as changed without a patch, and values that look like secrets are hidden in the others. A `.yml`, `.yaml` or `.json` file anywhere, any file in `inventory/host_vars/` or `inventory/group_vars/`, and a file with exactly the content of one of these in the same commit (a rename) is judged as a whole, before and after the commit, by the rule of the editor. With something hidden on either side, its patch is made with the masking of the editor, so a value that spans lines stays hidden; it is listed without its patch (`hidden`) when it cannot be masked (a playbook or JSON file that holds something secret-looking, for example), when a text of 4 characters or more hidden on one side is visible only on the other (a renamed key), or when it is larger than 1 MiB before or after. With nothing hidden it gets git's patch. At most about 8 MiB of such files are read for one commit; the rest say `truncated`. In every other file the hiding works line by line |
| `GET /api/audit/status` | Admins and auditors: `{"enabled", "ok", "problems": [...], "lastSeq"}`: the recorded chain problems nobody has acknowledged. |
| `POST /api/audit/ack` | Admins only (an auditor gets `403`), signed in (not with an API token), not on a read-only server: `{"through": <seq>}` acknowledges the recorded problems whose `chain_problem` line has that seq or a lower one. `409` when there is no audit log or nothing waits to be acknowledged. |

**Paging.** The three sources (data repository, infra repository, audit log) are read as three streams, each in
its own order, and merged by taking the newest of their heads. The cursor holds, per stream, where it has got to:
for a repository the commit its walk is pinned to and how many commits of the walk were consumed (so pages stay
stable while new commits land, and a commit whose committer date is older than its parent's is not lost); for the
audit log the seq it has come down to. The `since`, `until`, person and record filters are applied to what a stream
reads, never as limits on the walk. Each source is read by one git process per request, streamed and killed once the page is full. Every request
has a work budget per stream (2 000 commits; `scanned` in the answer says how much was looked at); when it runs
out, the page ends (it can hold no row at all) and the cursor carries on from there, so keep following `cursor`
until it is absent. The console goes on by itself for three empty pages in a row and then asks ("keep searching").
With `since`, a git walk may stop early: git's `--date-order` puts a commit before its parents and otherwise
orders by date, so once a walk has seen 200 commits in a row dated more than a day before `since`, it gives up.
This is a heuristic bound: a commit dated more than a day earlier than the 200 commits that follow it in the
walk can be missed by a `since` filter. Without `since` there is no early stop. The
result is ordered by time, newest first, except where a repository's commit dates go backwards along its history or
audit lines were written with an old explicit time: such a row comes at its position in its stream, not at its
date. Nothing is lost or shown twice. Cursors are signed (HMAC-SHA256 with a key the server makes at start, bound to the signed-in person), so they
cannot be made up, used by somebody else, or told apart from a commit lookup; they do not survive a restart. One that
fails the check, or from before a history rewrite was accepted, is `400` with `"error": "cursor_invalid"`; the
console then starts again from the first page with a notice.

**Acknowledging a chain problem.** While the audit log has a recorded problem nobody has acknowledged, admins see a
red banner on every page (auditors see it too, without the button), with the kinds of problem and the first
affected line. *I have checked — acknowledge*
(after a confirmation) records a `chain_problem_ack` line by the admin. The problem stays in the log and in
`rackbook audit verify` (marked acknowledged, and verify still exits 1); it stops showing the banner and stops
keeping its month from the retention.

## Record history, restore and deleted records

On a record page, **History** (folded until opened) is the version timeline of that record: one entry for each commit that changed
it, newest first, with the time, the person, the commit subject, and the change **field by field** against the
commit's parent: fields added, removed and changed, with the old and the new value (nested fields are named by
path, such as `ports[2].proto`; a long value is collapsed). A commit that created the record, deleted it or renamed it
(its key fields changed, so its id did) says so. Who made a commit is shown as in [Activity](#activity), **Verified** or
**Unverified**, and a commit made by a restore says *Restored from* and the commit it came from (the Activity page
shows that too).

**What is read, and from where.** A version is read from the collection file *as it was at that commit*, with the
collection's file path, key and type definition of that commit, not today's, so a collection file that moved or a key
that changed does not break the older versions. Only what history needs is taken from an old `rackbook.yml` (each
collection's file, list path, type and key); it is not parsed like today's file, touches no file (no branding) and
ignores fields it does not know. If it cannot be read, the collection is taken as it is today and the version says
`approximate`. The commits are those with the exact `Record: <collection>/<id>` trailer, together with those that
changed the collection's file and the record's content in it without naming the record (a hand edit, or one from before
the trailer); those show as unverified. A commit whose collection file is the very blob of its parent's is not read at
all, even if it names the record, unless the commit changed the collection's key fields in `rackbook.yml`: then the
record's id changed and it is reported as a rename. Hand edits made before the collection file was moved to its
present path are not shown (the walk follows the file's present path; commits that carry the `Record` trailer are
still found). `approximate` is also reported for a single version and by the restore dialog, and the console shows a note.

*What it costs.* Nothing is parsed by commit but by blob. A commit is resolved to the ids of its `rackbook.yml`,
collection file and type with one `git ls-tree`, the blobs are read by id, and what is parsed from a blob is kept in
small caches shared by all requests (12 collection files, 64 `rackbook.yml` and type files, 2 048 resolved
commits), so each distinct file is parsed once. A request walks at most 1 000 commits (most are skipped without
reading anything) and works at most 0.7 s; when that is used up the page ends, possibly with no version, and the
cursor goes on (each page says `scanned`; the console goes on by itself for up to 15 s through pages with no version, showing how many commits it looked at, and then asks). Reading follows the paging model of Activity: the first page pins the current tip, the cursor holds the
commit the walk is pinned to and how many commits of it were consumed, and a page has at most 50 versions. A file that
is too large (8 MiB), cannot be read or does not parse at a commit makes that version `unreadable`: it is listed
without changes, and the request goes on.

Nothing hidden elsewhere is shown here: ids that hold a secret are shown redacted, `.rackbook/` is never read, and a
value is hidden when the secret scan flags it with the type of that commit or with today's type (a value that both
types declare public, such as a public key, is shown; one that either flags is hidden). Only when neither type can be
read is it scanned with no type at all. That holds in the timeline, in
the single version, in what *Restore* sends back to the editor and in the summaries of deleted records. A hidden value is
shown as `(hidden)`, and a change between two hidden values is still a change. The old values are read through
`git rev-parse <commit>:./<path>` and `git cat-file blob <object id>` only: the guarded runner allows `cat-file`
only with a bare object id and `ls-tree` only as `ls-tree -z <commit> -- <paths>`, never an option or a name.

**Restore this version** (editors; not on the current version) is done by the server: it reads the record at the
commit itself (the browser never gets the hidden values) and writes it as **one new commit** through the ordinary
edit path, so the current schema, references and the secret scan check it exactly as for a `PUT`. The commit has the
subject `ledger(<collection>): restore <id>`, the usual trailers, `Record:` and `Restored-from: <full commit hash>`; it
is a Rackbook commit like any other, so the audit log vouches for it. History is never rewritten. The console asks
first and shows what would change from the current record to that version. If the old version needs the secret-scan
confirmation, the editor is asked again, as for any write. If the old content no longer fits the current schema or
references, or its key fields give another id than the record's, nothing is written: the server answers `409
restore_needs_edit` with the old content and the console opens it in the editor, to be fixed and saved as an ordinary
edit. A collection without a key always needs this step (ids are positions there). The 409 gives the old content
without the values the scan flags and says where they were (`hiddenPaths`, JSON pointers); its `errors` are rebuilt
from where and which rule failed, never the validator's message, which quotes values. The console opens the form with
the old content and lists each hidden value: it will not save until, for each, a new value was entered, or *keep the
current value* (from the current record, which the edit form shows anyway) or *leave empty* was chosen. `hash` is the
current record's hash, so a change made in the meantime is the usual conflict.

**Deleted records.** On a collection's page, *Deleted records* lists the records whose last change removed them: the
id (redacted if needed), when, by whom (verified or not), a few fields of the last version, and *Restore*, which
brings the record back as an add with `Restored-from`. The notice shown after deleting a record offers the same
*Restore*. A record that was deleted and added again is not listed; a
rename is not a deletion. Finding them reads the collection file's whole history, so the result is kept, with the
summary fields already hidden and redacted in each entry, so that serving the list reads nothing from Git except
checking, once per commit, that the commits it names are on the tracked branch (an entry that is not drops the cache and
rebuilds it). With
`--state-dir` in `<state-dir>/history/deleted-<collection>.json` (`0600`), without it in memory. The cache is keyed by
the commit the history was read to and extended from there with only the new commits; if that commit is no longer an
ancestor of the tip (the history was rewritten), or the secret scan, the collection's type, key or list fields changed
since it was made, it is built again (the scan's fingerprint covers its built-in rules, extra patterns and allow list), and deleting the file is always safe. A first build is
spread over requests, 200 commits or 0.7 s each: until it is finished the answer says `"complete": false` with what is known,
and the console asks again. The cache holds commit hashes, times, ids (redacted where needed), the author and subject of the deleting commit and a few summary fields without hidden values.

| Request | Meaning |
|---|---|
| `GET /api/c/{collection}/{id}/history` | `limit` (default 20, at most 50), `cursor`. `{"id", "versions": [...], "cursor"?, "audit"}`. A version has the fields of an Activity row (`time`, `hash`, `short`, `subject`, `identity`, `name`, `via`, `verified`, `token`, `restoredFrom`) and `change` (`created`, `changed`, `deleted`, `renamed`), `renamedFrom`/`renamedTo`, `recordHash` (the record's hash at that commit, `""` when deleted), `unreadable`, `approximate` and `changes`: `[{"path", "op": "added"\|"removed"\|"changed", "old", "new", "hidden"?, "truncated"?}]` (at most 200 per version, a value is cut at 8 KiB). Every role may read it. Cursors are signed like Activity's, bound to the record and the person; `400 cursor_invalid` when one no longer fits. |
| `GET /api/c/{collection}/{id}/history/{commit}` | One version: `{"id", "commit", "recordHash", "data", "hidden", "exists", "current", "changes"}`; `changes` go from today's record to that version (what a restore would change). `404` when the commit is not on the tracked branch or the record did not exist in it. |
| `POST /api/c/{collection}/{id}/restore` | `{"commit": "<hash, 7 or more digits>", "hash": "<current record hash>", "confirm_not_secret": false}` (`confirmNotSecret` is accepted too). Editors, with the gates of `PUT` (read-only mode, role, token narrowing, same-origin, PR write mode). `200` as a `PUT` plus `"restoredFrom"`. `hash: ""` is for a record that does not exist now and makes it a `201` add (it needs create permission too); `400` for an empty hash when the record exists, `409 conflict` for a hash that does not match. `404` for a commit that is not on the tracked branch, or in which the record did not exist; `409 already_current`; `409 restore_needs_edit` `{"data", "hidden", "hiddenPaths", "commit", "errors"}`; `422 secret_suspected` / `secret_detected` as for any write. |
| `GET /api/c/{collection}/deleted` | `limit` (default 50, at most 100). `{"records": [{...commit fields of the deleting commit..., "id", "last", "deletedAt", "summary": [{"field", "value"}]}], "complete", "more"}`; `last` is the commit that still had the record (pass it to restore). A record whose id is `deleted` cannot be fetched with `GET /api/c/{collection}/deleted`, which is this list. |

## Expiry tracking and modules

Rackbook can list what is about to expire (certificates, client secrets, API
tokens, domains, contracts). Design and module contract: [docs/modules.md](docs/modules.md).

- A collection opts in by marking schema properties: `"x-rackbook": {"expires": true}`
  on the date field, and optionally `{"revoked": true}` on a field whose
  non-empty value retires a record. A date is `YYYY-MM-DD` or an RFC 3339
  time; empty means never expires; any other value (for example `待补`) is
  an unknown date, listed only on request.
- `GET /api/expiring?days=30`, the MCP tool `expiry_list` and the console page
  **到期** list the expired and expiring records; `/api/meta` shows each
  collection's `expiryField` and `revokedField`.
- Modules are separate programs (`rackbook-entra` reads Microsoft Entra ID,
  `rackbook-notify` sends reminders, `rackbook-certs` reads certificates from
  files and TLS addresses and updates their records) that use only the public
  API with an API token; the server contains no code for any upstream system.
- Certificates are set up in the console: each record can be checked by a file
  on the module's host, online, or both, and the list is searched and filtered
  by state. It is not an uptime monitor. See
  [docs/modules.md](docs/modules.md), section 8.
- `rackbook-notify` greets the mail server with this host's name (or
  `smtp.helo`), because some relays offer no STARTTLS to a client that says
  `localhost`, and it never sends mail without STARTTLS.
- The optional `modules:` block in `rackbook.yml` is an allow list: a token
  named there may only create and update records of one collection, every record
  it writes must carry `source: <module name>`, it may only update records
  that already have that source and only the listed `fields`, and it can never
  delete. The server enforces this on every write.
- `direct_push: true` lets that module's creates and updates commit straight to
  the branch instead of opening a pull request per run; it counts only while the
  token's creator is an admin, like a token's `write_mode: push`.

```yaml
# rackbook.yml
modules:
  entra:
    type: entra
    token: entra-sync
    collection: credentials
    fields: [kind, self_signed, purpose, expires, not_before, kid, ids, revoked]
    direct_push: true
```

- Administrators manage the modules in the console (**模块**): last run and
  failures, pause, "run now", and the settings that are safe to edit in a
  browser (send and sync times, thresholds, recipients, excluded apps, record
  naming). Each save is one Git commit that changes `modules.<name>.settings`
  in `rackbook.yml`. The modules ask the server for their settings and report
  every run, so start them **every hour** (a systemd timer with
  `OnCalendar=hourly`); they act only when a configured time has passed. Run
  history is kept in `--state-dir`. See [docs/modules.md](docs/modules.md),
  section 7.

## Console language

The console speaks `zh-CN`, `zh-TW` and `en-US`; switch it from the user menu (or the language
button on the sign-in page). A person's language is, in order: the one they saved while signed in
(kept per identity in `<state-dir>/preferences.json`), the one chosen in this browser (kept in its
local storage), the best match of the browser's `Accept-Language`, then `i18n.default`:

```yaml
i18n:
  default: zh-CN   # zh-CN (default), zh-TW or en-US; used when the browser matches none
```

The block is optional; an unsupported value is a config error. Without `--state-dir` saved choices
live in memory until a restart. With `--auth none` everyone shares one identity (or none), so the
console keeps the choice in each browser and does not save it on the server. Saving a language also works with `--read-only`.
If `preferences.json` does not parse, it is logged and treated as empty; the file is moved to
`preferences.json.corrupt` before the next save.

The console's own words are translated by Rackbook. What the ledger says is yours to translate,
as described next; record values you type (names, notes) are shown as written.

To add a language: copy `web/src/i18n/en-US.ts` to `web/src/i18n/<tag>.ts` and translate it (the
compiler rejects a missing or extra key, `npm run check:i18n` a key of the wrong kind), then list
the tag in `LOCALES`, `LOCALE_NAMES` and the loaders in `web/src/i18n/index.ts` and in `Supported`
in `internal/locale`, so that `Accept-Language` can match it. Server-side text has its own short tables:
the authorization error page (`pageLangs` in `internal/oauthserver/errorpage.go`) and
`rackbook-notify` (`langs` in `cmd/rackbook-notify/message.go`, `NotifyLanguages` in `modsettings`,
the list in `web/src/components/modules/SettingsForm.tsx`). `npm run check:i18n-dom` loads every
page in each language, switches, and fails on text left in the old one.

### Ledger text in several languages

Stored values stay stable English codes (`static`, `TCP 443`, `US`). Only what people read changes
with the viewer's language. The text in the usual places (`title`, `description`, a oneOf entry's
`title`, the `title` of a collection in `rackbook.yml`) is in the default language (`i18n.default`).
Other languages go next to it, under `i18n`. A reader gets the entry for their language, else the
standard text, so nothing is ever empty. Old files with no translations work as before.

```yaml
# rackbook.yml
title: Kazuha Hub 网络台账
i18n:
  default: zh-CN
  en-US: {title: Kazuha Hub network ledger, description: Devices, addresses and services}
  zh-TW: {title: Kazuha Hub 網路台帳}
collections:
  devices:
    title: 设备
    group: 网段规划
    file: ledger/devices.yml
    schema: schemas/device.json
    i18n:
      en-US: {title: Devices, description: All devices, group: Network plans}
notes:
  - title: Docker 地址池规则
    file: ledger/networks.yml
    path: docker.rule
    i18n: {en-US: {title: Docker pool rule}}   # the note text itself comes from the file and is not translated
rules:
  - ref: {from: services.device, to: devices.name, message: 设备不存在, backref_title: 服务,
          i18n: {en-US: {message: Unknown device, backref_title: Services}}}
  - same_set: {left: {...}, right: {...}, message: 设备与清单不一致, i18n: {en-US: {message: Devices differ from the inventory}}}
```

| Where | Keys under each language |
|---|---|
| top level `i18n` | `title`, `description` |
| `collections.<name>.i18n` | `title`, `description`, `group` |
| `notes[].i18n` | `title` |
| `ref` rule `i18n` | `message`, `backref_title` |
| `same_set` rule `i18n` | `message` |

The languages are `zh-CN`, `zh-TW` and `en-US` (the tag exactly). An unsupported language or an
unknown key is a config error. Facet `values` hold codes; their display names come from the schema.

In a schema, a field's choices can carry labels, other languages and icons:

```json
"ipv4_type": {
  "type": "string",
  "title": "IPv4 类型",
  "oneOf": [
    {"const": "static", "title": "静态"},
    {"const": "dynamic", "title": "动态"}
  ],
  "x-rackbook-i18n": {
    "en-US": {"title": "IPv4 type", "description": "…", "enum": {"static": "Static", "dynamic": "Dynamic"}},
    "zh-TW": {"title": "IPv4 類型", "enum": {"static": "靜態"}}
  },
  "x-rackbook-enum-icons": {"static": "pin", "dynamic": "refresh-cw"},
  "x-rackbook-enum-colors": {"static": "green"}
}
```

- A choice list is either a plain `enum` of strings (still valid) or a `oneOf` where every entry
  has a string `const`, an optional string `title` (the default-language label) and nothing else.
  They mean the same; the `oneOf` form carries the labels. It works on a string property, on the
  `items` of an array of strings and on the properties of row objects.
- `x-rackbook-i18n` is keyed by language. Each entry may have `title`, `description` and `enum`
  (code → label). It is allowed on any property and, with `title` and `description`, on the schema
  root. A language Rackbook does not have, or a label for a code that is not in the list, is ignored
  when reading.
- The label of code C in language L is `x-rackbook-i18n[L].enum[C]`, else the `oneOf` title of C,
  else C itself.
- `x-rackbook-enum-icons` maps a code to a lucide icon name in kebab-case (`circle-check`, `clock`).
  The console shows the icon next to the label, never instead of it, and shows nothing for a name it
  does not know.
- The type editor writes the `oneOf` form as soon as a choice has a label in any language, and the
  plain `enum` when none has. Switching removes the other keyword; keys it does not know stay.

Two more field types: `country` (format `country`, an ISO 3166-1 alpha-2 code in capitals such as
`US`, `CN`, `SG`) and `subdivision` (format `subdivision`, ISO 3166-2 shape `US-CA`, `CN-GD`). Both
also accept the placeholder `tbd` for "not known yet"; the console shows it as 待补 / 待補 / TBD.

When a value is refused because it is not one of the choices, the message says what to do. If
the value is a label in any language, or a code in other letters, it reads
`"静态" is not allowed; use code "static"`; otherwise `"xyz" is not one of: static, dynamic, nat`.
`rackbook check` prints that message; the console words it in the viewer's language. Labels, translated text and icon names are
scanned for secrets like titles and descriptions; the language tags and codes that key them are not.

### Text the server writes

- **Validation problems** (`/api/check`, a refused write, the type editor's plan) carry a `keyword`
  and its `params` next to the English `message`; the console words them in the viewer's language
  and names fields and codes by their labels. Other clients can do the same or show `message`
  (docs/api.md, `GET /api/check`).
- **The authorization error page** of the built-in OAuth server (an unknown client, a redirect URI
  it did not register) is in the person's saved language, else the browser's, else `i18n.default`.
- **Reminder mail and webhooks** from `rackbook-notify` use the module's own `language` setting
  (`zh-CN`, `zh-TW` or `en-US`; the older `en` and `zh` still work; default `en-US`), never the
  reader's: one message goes to every recipient. A stored `en` or `zh` is kept as written, so an older
  `rackbook-notify` still reads it; upgrade the module before picking one of the new tags in the console.
- Protocol errors meant for programs (OAuth `error_description`, the API's `message`) stay English.

## Branding and the sign-in button

By default the sign-in page says "使用单点登录" and shows the Rackbook mark; it never names
an identity provider. To use your own wording and logo, add two optional blocks to
`rackbook.yml`:

```yaml
branding:
  name: Kazuha Hub              # product name: sign-in page, header, tab title (default: Rackbook)
  logo: branding/logo.svg       # sign-in page and header
  favicon: branding/favicon.svg # browser tab icon (default: the Rackbook icon)
auth:
  oidc:
    label: 使用 Kazuha Hub SSO 登录   # text of the sign-in button
```

Put the image files in your data repository (for example in `branding/`) and give their
paths relative to the folder that holds `rackbook.yml`, like the schema files. A logo is
`.svg` or `.png`; a favicon is `.svg`, `.png` or `.ico`. Each file must be at most 256 KiB,
must really be that type (a PNG starts with the PNG signature, an SVG is XML whose root
element is `<svg>`), and must be inside the repository: absolute paths, `..` and symbolic
links that lead out are refused. A bad file is a config error, reported by `rackbook check`
and when the server loads or pulls the config. The files are read when the config loads
and served from memory at `/branding/logo` and `/branding/favicon` (also before sign-in,
GET only, revalidated with an `ETag`). `examples/homelab-login/` shows all of it.

**Why an SVG logo is safe.** The console only ever shows the logo through an `<img>` tag,
and browsers never run scripts inside an SVG loaded that way. If someone opens the image
address directly, the response is served with its exact content type,
`X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none';
sandbox`, so the page can still not run script or load anything. Only people who can
write to the data repository can change these files.

## Secret scanning

Rackbook runs Git with hooks disabled, so a pre-commit hook in your data
repository (gitleaks and the like) never sees its commits. Without a check of
its own, a password pasted into a record would be committed and pushed into
history. Rackbook therefore scans what it is about to write, before anything
touches the disk or Git. It is on by default, deterministic, and never runs
anything from the data repository.

It covers every write path: records created or updated through the console and
API, the MCP write tools and `rackbook add` / `set`; data type changes (defaults,
examples, constants, enum values, titles and descriptions in schemas, and the
rackbook.yml entry written for the type); the names and labels in the passkey and
token state files (public keys, ids and hashes are exempt); and the edits made
when a delete clears references. Every string in a record is scanned, including
nested values and field names. `rackbook check` and `/api/check` report what is
already in the repository, so CI catches hand-committed secrets.

**In plain words.** Before Rackbook saves anything, it reads the text for
things that look like passwords and keys. If it finds a real key or a known kind
of token (an SSH private key, a GitHub token, a password inside a URL and so
on), it refuses to save, and nothing you type can override that. The rule is one
sentence: **block-tier formats are refused in every string, always; schema
annotations, placeholders and `confirm_not_secret` only silence the confirm
tier.** If it only
*suspects* a password, for example a line like `root密码：...` or a field called
`password`, it stops and asks you to confirm that it is not one; your name is
recorded in the commit when you do. It cannot catch a secret that has no
recognisable shape and no label ("Hunter2Hunter2 is what we use"), so it does not
replace a scanner in CI. If it flags something harmless, either tick the
confirmation, mark a public field (such as an SSH public key) in the schema, or
add an `allow` entry in `rackbook.yml`; the sections below show how.

### Two tiers

| tier | what | what happens |
|---|---|---|
| **block** (deterministic) | key material and known token formats: PEM and OpenSSH private keys (also base64-encoded, as in a kubeconfig `client-key-data`), `AGE-SECRET-KEY`, GitHub, GitLab, npm, Hugging Face, Tailscale, SendGrid, Slack, AWS, Google, Stripe, OpenAI and Anthropic tokens, JWTs, URLs with a password, key-bearing URL query parameters (`?api_key=...`), private JWKs, and your `extra_patterns` | always refused; only the allow list (by value hash) overrides it |
| **confirm** (heuristic) | a keyword assignment in any language, `key:` / `privkey:` plus 32 or more hex characters (`hex-key`: it could as well be a node key, fingerprint or hash), the whole value of a secret-named field, `Bearer` tokens and high-entropy tokens in free text | refused until the editor confirms it is not a secret; `rackbook check` reports it as a warning |

A block-tier refusal is `422 {"error":"secret_detected","findings":[...]}`, an
MCP tool error with the same findings, or exit code 1 from the CLI. A confirm-tier
hit is `422 {"error":"secret_suspected","findings":[...]}`:

- **Console:** the save is held with "这看起来像密钥/密码", and the editor must tick
  "不是密钥" to save.
- **API and MCP:** retry the same request with `"confirm_not_secret": true`. It is
  accepted for editor and admin sessions and for OAuth/MCP identities with write
  rights, but never for a write that becomes a pull request from an API token,
  and never for a block-tier finding.
- **CLI:** repeat the command with `--confirm-not-secret`.
- Every confirmation is recorded as a commit trailer, `Secret-scan:
  confirmed-not-secret by <user> (<rule ids>)`; a commit of `records_apply` adds
  ` record <collection>/<id>`, one line for each confirmed record. `rackbook
  check` leaves out the warnings of a record whose last commit confirmed it, so a
  confirmed value stops warning until the record changes again. In a commit with
  several records, only the named ones count as confirmed.
- Data types and state files have no confirmation flow: only block-tier findings
  refuse there, and heuristic ones show up as warnings in `check`.

A finding gives the rule, tier, collection, record id, the JSON pointer of the
field and at most the first 4 characters of the match; never the secret.

### Rules

`private-key`, `private-key-base64`, `age-secret-key`, `github-token`,
`github-pat`, `gitlab-token`, `npm-token`, `huggingface-token`,
`tailscale-key`, `sendgrid-key`, `slack-token`, `aws-access-key-id`,
`google-api-key`, `stripe-live-key`, `openai-api-key`, `azure-account-key`,
`jwt`, `url-credentials`, `url-query-secret`, `private-jwk` (block);
`secret-assignment`, `hex-key`, `bearer-token`, `high-entropy` (confirm). The IDs are stable.

Text is normalised before it is matched: NFKC (so full-width `：` `＝` and
letters match as `:` `=` and ASCII) and zero-width characters removed. The
assignment keywords are `password`, `passwd`, `pwd`, `pass`, `secret`, `token`,
`api key`, `private key`, `passphrase`, `psk`, `密码`, `口令`, `密钥`, `令牌`,
`秘钥`, `凭据`, `凭证`, `授权码`, `パスワード`, `비밀번호` and a few more. The
separators are `:`, `=`, `is`, `was`, `是`, `为`, `為`, `→`, with up to three plain
words in between ("the root password for the db is X"). The value is the next
token when it is at least 8 characters long and is not a placeholder, a path, or
a reference (`op://...`, `vault:...`, `env:NAME`, `${NAME}`, `secrets/x#key`);
after a word separator or in-between words it must also look like a credential
(a digit, a symbol, or inner capitals). A reference is scanned again after its
prefix, so `op://ghp_...` is still caught. High-entropy tokens are free-text
tokens of 20 or more characters with at least three character classes and
Shannon entropy of at least 4.0 bits per character.

```yaml
# rackbook.yml
secret_scan:
  enabled: true                 # default; false logs a startup warning
  extra_patterns:               # your own block-tier rules; group 1, if any, is the secret
    - {id: corp-token, pattern: 'corp_(tok_[a-z0-9]{12,})', description: internal token}
  allow:                        # a known false positive, as precisely as you can
    - rule: secret-assignment
      collection: devices
      field: /notes             # JSON pointer, covers everything below it
      value_sha256: 3b4c...     # sha256 of the matched value (see below)
  disable_rules: [hex-key]
```

An `allow` entry needs a `rule` and at least one of `collection`, `field` or
`value_sha256`; `value_sha256` must come with a `collection` (a value-only entry
would let the same secret in everywhere). A private key is matched and hashed as
the whole `BEGIN` to `END` block. The matched value is the whole match, except for
the keyword rules (the value after the separator), `hex-key` (the text after the
`:` or `=`), `url-credentials` (`user:password`) and extra patterns with a capture
group (group 1); quotes and a trailing `,` or `;` are not part of it, and it is
the normalised text. Compute it with `printf %s 'the value' | shasum -a 256`. An
invalid pattern or an unknown rule ID is a config error.

### Public fields, placeholders and free text

Free text has no exemptions: notes, descriptions and any other unannotated string
are scanned in full, with no "near a fingerprint" or "stored in 1Password"
leniency. The only ways out are:

1. **A schema annotation** on a property that is public by design:

   ```json
   "ssh_key": {"type": "string", "x-rackbook": {"public": "ssh_public_key"}}
   ```

   Kinds: `ssh_public_key` (`ssh-ed25519 AAAA...` and the other OpenSSH public
   key algorithms), `fingerprint` (SHA256 or MD5), `nodekey` (`nodekey:`,
   `machinekey:` or `discokey:` plus 64 hex), `age_recipient` (`age1...`),
   `pem_public_key`, `jwk_public` (no private members; its other members are
   scanned), `hex_id`, `uuid` (a standard UUID, alone or as `<label>=<uuid>`
   such as `entra_app_id=…`, where the label must not be named like a secret)
   and `secret_reference` (`op://...`, `vault:...`,
   `env:NAME`, `${NAME}` or a path without spaces). Only an annotated field whose
   whole value has the strict format of its kind is exempt from the confirm tier;
   any other value in it is scanned as text, and block-tier formats are refused
   in it as anywhere else. On an array, or on its `items`, every item is checked.
   `hex_id` and `fingerprint` cannot tell a 32-byte key from an id, so a field
   named like a secret may only be annotated `secret_reference`; any other kind
   on it is a config error (reported by `check`, refused by a type change).
2. **Exact placeholders** (`待补`, `TBD`, `-`, `***`, `n/a`, `none`, or an empty
   string), matched as the whole value.
3. **The allow list** above.

A field named like a secret (`password`, `passphrase`, `secret_key`, `api_key`,
`client_secret`, `signing_key`, `private_token`, `access_token`, `密码`, anything
ending in `_secret`, `_password` or `_token`, ...) counts its whole value, spaces
included, and so does every string, number, boolean and map key inside it
(`wifi_password: 98765432` is caught), unless it is an exact placeholder or an
annotated `secret_reference` (only `env:NAME` and `${NAME}` are environment
reference shapes; `$HUNTER2` is not special).

### Limits

This is a safety net, not a guarantee. It is pattern based: a natural-language
secret with no keyword at all ("Hunter2Hunter2 is what we use") is out of scope,
and it is no replacement for an entropy-based scanner such as gitleaks or
trufflehog over the whole repository in CI. Known false positives: `api_key=${API_KEY}`
and similar placeholders in free text, `nodekey` / host-key hex in unannotated
fields, public keys in notes, long camel-case identifiers, and `sk-` hostnames;
annotate the field, add an allow entry, or confirm. A record id built from a
secret is shown redacted everywhere (findings, check output, commit subjects,
`Record:` trailers) as 4 characters and 8 hex digits of a hash; the hash only
tells ids apart and is not secure.

## Windows

Release archives for Windows (amd64 and arm64) are zips containing
`rackbook.exe`. The test suite and a smoke test of the built binary run natively
on Windows Server (amd64) and Windows 11 (arm64) on every push to `main`, at
release, and on a pull request that carries the label `verify-all` (see
Development), not on every pull request. Every command works there: `check`, `export`, `list`, `get`, `add`, `set`, `rm`,
`token`, `mcp` and `serve` (console, API, MCP, Git-backed writes and pull
requests).

- Git for Windows must be on `PATH` for anything that uses Git (`serve` with a
  repository, `--commit` / `--push`). Rackbook runs Git with
  `core.autocrlf=false` so files are committed byte for byte.
- Put `* text=auto eol=lf` in a `.gitattributes` at the root of your data
  repository (or clone with `core.autocrlf=false`). Otherwise a Windows clone
  checks files out with CRLF and the server reports the clone as modified.
  Note that this attribute normalises line endings on commit: a file that was
  committed with CRLF is stored as LF after its next edit. Use it only for data
  repositories whose files are LF already (the usual case).
- Paths in `rackbook.yml` are relative, with `/` or `\`; drive letters, UNC
  paths, rooted paths and `:` in a name are refused.
- Not exercised on Windows (skipped or relaxed in the tests, with a message):
  committing symbolic links, file and directory permission bits (`chmod`, so the
  mode checks), tests that make a directory read-only to force a write error, and
  file names with a newline in them. The race detector is not available on
  Windows arm64, so the tests there run without `-race`.
- Windows has no mode 0600. The files that hold secrets (`secrets.enc`, the
  state key file, the OAuth signing key) rely on the access rights the state
  directory inherits, which for a directory under the user's profile means that
  user, Administrators and SYSTEM. Keep the state directory there, not in a
  shared folder.
- Durability: a directory cannot be fsynced on Windows. Rackbook fsyncs the
  file's contents and renames with write-through (`MoveFileEx` with
  `MOVEFILE_WRITE_THROUGH`) and then flushes the renamed file
  (`FlushFileBuffers`). Microsoft documents write-through only for a move done
  as copy and delete, not for a rename on one volume, where it rests on how NTFS
  behaves, so this is the nearest thing to a directory fsync and not a proof of
  one. It covers the replace-by-rename writes (the account store, `secrets.enc`,
  `head.json`) and the key file of `rekey --generate`, which is hard-linked
  rather than renamed and flushed the same way. A file created in place, such as
  a new audit month file, has its directory entry flushed by NTFS's own journal,
  which is lazy.

## Development

```bash
make build        # web console (npm) + Go binary with the console embedded
make test         # go test -race over every package
npm --prefix web run dev:mock   # console against a mock API built from the example
```

CI (`.github/workflows/ci.yml`) runs the same Makefile targets, so a local run
checks what CI checks:

```bash
make go-lint       # gofmt, go vet, staticcheck, actionlint
make test          # CI splits it: make test-shard SHARD=1..3 TESTFLAGS=-count=1, RACKBOOK_REQUIRE_SOPS=1
make web-check     # console lint, typecheck, check: scripts and build (after npm --prefix web ci)
make web-i18n-dom  # every page in every language pair, in headless Chrome (CI: one pair per job, I18N_DOM_SHARD=1/4 .. 4/4)
make ci            # all of the above
```

Tests run in parallel (`t.Parallel`). A test stays serial when it changes
process-wide state: environment variables, package-level variables, a fixed
port, or when it measures time or memory. `make web-i18n-dom` runs each
language pair in its own dev server and Chrome at the same time, on ports
`PORT` (default 5199) to `PORT + 7`; `I18N_DOM_JOBS=1` runs them one by one.

Pull request CI runs the tests on Linux only. The same tests run natively on
Linux, macOS and Windows (amd64 and arm64) on every push to `main` and at
release (`.github/workflows/verify-main.yml`, `verify.yml`). A release that
changed only the hub, the agent, `docs/` and Markdown files in the repository
root since the last published release (`scripts/release-plan.sh`) runs these
tests on Linux only, because the hub and the agent are Linux-only programs;
every archive is still built for every platform and smoke-tested natively, and
the release notes say which platforms were tested. A pull request that
touches anything that differs by operating system (file modes, sockets, paths,
locking, signals, fsync) should carry the label `verify-all`: that runs the
whole matrix on the pull request, again on every push to it while the label is
on, and the run is skipped without the label.

On a pull request CI skips the jobs the change cannot affect
(`scripts/ci-changes.sh` decides from the changed files); a push to `main`
runs everything, including `cross-compile`, `docker` and `fuzz`, which pull
requests run only when platform code, the image or the secret scanner change.

## Versioning and compatibility

Rackbook follows [Semantic Versioning](https://semver.org/).

- While the version is 0.x, a minor release (0.y → 0.y+1) may contain
  breaking changes.
- From 1.0 on, breaking changes happen only in a major release.

A change is **breaking** if it is incompatible for any of:

- the `rackbook.yml` format;
- the HTTP API;
- MCP tool names, arguments or result shapes (a rename keeps the old name as a
  deprecated alias for at least one minor release);
- the on-disk data layout.

Every breaking release ships migration notes in its release notes.

Release plan (details in `docs/design-v0.2.md`, "Versioning"):

- **v0.5.0**: the modules panel.
- **v0.6.0**: the built-in authorization server (`docs/oauth-server.md`) and
  the MCP surface (`docs/mcp-surface.md`).
- **v0.6.1**: record documents. It and GitHub App authentication were
  planned for v0.6.0 and moved here (owner, 2026-11-18); the App moved on to v0.7.2.
- **v0.7.0**: the console, configured text and server-side text in zh-CN, zh-TW and
  en-US, with English codes in the data.
- **v0.7.1**: read-only `/infra` pages for an Ansible + SOPS repository and its
  infra hub status (`--infra-*` flags, OIDC admins only, never on MCP).
- **v0.7.2**: GitHub App authentication for the ledger and the infra repository
  (`--github-app-id`, `--github-app-key-file`; replaces the SSH deploy keys, which
  keep working when no App is configured).
- **v0.7.3**: the infra editors (host_vars, feature switches, groups, history with revert),
  one commit per edit straight to the infra branch, behind a pinned identity provider
  (`--infra-oidc-issuer`, `--infra-oidc-client-id`, required from this version) and a recent sign-in
  (`--infra-write`, `--infra-write-max-age`). Secrets editing (SOPS) is a later phase.
- **v0.7.4**: the secrets editor (decision 25): key names, audited reveal, set and delete of the
  hosts' SOPS values and secret feature settings, with Rackbook's own age key
  (`--sops-age-key-file`); `sops` and `age` in the container image.
- **v0.7.5**: re-encrypt a host's SOPS file for its `.sops.yaml` recipients with a new data key.
- **v0.7.6**: the sidebar's collapse button in its header; read-only text of the type editor in the reader's language.
- **v0.8.0**: tagged but never published: its release failed on macOS and Windows.
- **v0.8.1**: the v0.8.0 release, with those fixes: the hash-chained audit log, Activity, record history
  with restore, auditors, roles from the identity provider and the role editor, and local accounts beside
  single sign-on ([design](docs/design-local-accounts.md)). Its release notes list the upgrade steps.
- **v0.8.2**: tagged but never published: the Windows archive check found no `unzip` on the runner.
- **v0.8.3**: Go 1.27.5 for two `net/http` security fixes; the deprecated MCP tool names say v0.9.0.
- **v0.16.0**: the hub and the agent that apply the configuration on the machines are built and released
  here ([docs/fleet](docs/fleet/README.md), from KazuhaHub/infra-hub v0.15.0). The number jumps so that their
  tags never repeat one that infra-hub used ([design](docs/design-fleet-merge.md)); there is no v0.9.0 to
  v0.15.0 of Rackbook. Nothing changes in Rackbook itself, except that the deprecated MCP tool names say v0.17.0.
- **v0.16.1**: a security fix in the hub and the agent: the agent no longer decrypts a bare 32 byte challenge, which a
  hostile hub could have used to read a SOPS data key ([changelog](docs/fleet/CHANGELOG.md)). Upgrade the hubs first.
  Nothing changes in Rackbook itself.
- **v0.16.2**: the remote console, phase 1, in the hub and the agent: a fixed list of actions that an administrator can run
  on a machine through Rackbook ([docs/fleet/console.md](docs/fleet/console.md)). Off until a machine has a `console.json`
  and a hub has a socket; upgrade the hubs first. Nothing changes in Rackbook itself yet.
- **v0.17.0** (planned): one record per file storage; the deprecated MCP tool names are removed. Both were
  planned for v0.7.0, then v0.8.0, then v0.9.0, and moved again when v0.16.0 became the hub and agent release.

## Verifying releases

Every release archive, `checksums.txt`, the hub and agent binaries with their
`SHA256SUMS`, and the container image carry a
signed build provenance attestation (GitHub Artifact Attestations), and the
image is also signed with cosign (keyless, by digest). Both are tied to this
repository's release workflow.

```sh
# Release archives (tar.gz, zip) and checksums.txt
gh attestation verify rackbook_0.2.3_linux_amd64.tar.gz --repo KazuhaHub/rackbook \
  --signer-workflow KazuhaHub/rackbook/.github/workflows/release.yml
sha256sum --check --ignore-missing checksums.txt

# The hub and the agent (Linux only; from v0.16.0)
gh attestation verify infra-agent-linux-amd64 --repo KazuhaHub/rackbook \
  --signer-workflow KazuhaHub/rackbook/.github/workflows/release.yml
sha256sum --check --ignore-missing SHA256SUMS

# Container image: provenance attestation
gh attestation verify oci://ghcr.io/kazuhahub/rackbook:0.2.3 --repo KazuhaHub/rackbook \
  --signer-workflow KazuhaHub/rackbook/.github/workflows/release.yml

# Container image: cosign signature (cosign v3 or later; v2 reports
# "no signatures found" for this signature format)
cosign verify ghcr.io/kazuhahub/rackbook:0.2.3 \
  --certificate-identity-regexp '^https://github\.com/KazuhaHub/rackbook/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Verify by digest (`ghcr.io/kazuhahub/rackbook@sha256:...`) when you pin the
image. A release is published only after the test suite passed natively on
Linux, macOS and Windows (amd64 and arm64 each). The hub and the agent are
Linux programs: their tests run on Linux only, on both architectures.

Releases are immutable. GoReleaser creates a **draft** release with every
archive and the hub and agent binaries. The image is pushed only after that, and a final job publishes the
draft once the archives and the image are attested and signed. If any step
fails, the release stays a draft (not visible as a release) and can be
re-run. A published release's assets can never change.

## License

[Apache-2.0](LICENSE)

---

## 中文说明

Rackbook 是一个以 Git 为核心的基础设施台账：设备、内网地址、服务端口、网段规划、
站点、端口规范、待办等，以 YAML 文件的形式放在 Git 仓库里，作为唯一的真实来源。

- `rackbook check`：按 JSON Schema 校验每条记录，并检查配置里声明的跨表规则
  （主键唯一、引用存在、与 inventory 分组一致等），适合放进 CI。
- `rackbook serve`：网页控制台（简体中文、繁体中文、英文），可搜索、筛选、排序；设备详情页用标签页列出它的内网地址和
  服务端口等相关记录（带数量、搜索、分页，适用于所有记录的“通用”条目单独一页）；列表里的枚举、
  布尔、日期、标签单元格可直接修改；新增 / 编辑 / 删除表单按 Schema 校验（可搜索下拉、标签多选、
  已有值提示、端口列表），保存即提交到 Git（作者为编辑者）并推送；有未保存的改动时离开会先询问，
  “校验问题”可直接定位到出错的字段。
- `rackbook mcp`：MCP 服务，让 AI 读取台账。工具名统一为 `<族>_<动作>`（`ledger_info`、`collections_list`、
  `records_query`、`records_get`、`history_list` 等；`serve` 下有写权限的调用方另有 `records_create`、
  `records_update`、`records_delete`、`records_apply`，均支持 `dry_run` 与 `idempotency_key`）。`records_apply` 用于相互关联的记录
  （如一台设备和它的地址、服务）：一次提交 1 到 50 条新增和修改（不含删除），条目之间可以按任意顺序互相引用，全部写入（一个提交或一个拉取请求）或全部不写；
  只要有一条需要拉取请求，整批就进同一个拉取请求；被拒绝的条目会逐条列出原因。历史恢复仍按单条记录进行，撤销整批请对该提交执行 `git revert`。v0.2 的旧工具名（`list_records`、
  `get_record`、`search`、`create_record` 等）从 v0.6.0 起作为已弃用别名继续可用，v0.17.0 移除。
  开启了基础设施编辑器（`--infra-write`，`--infra-dir` 或 `--infra-repo` 均可）、未开 `--read-only` 且使用内置授权服务器时，
  还有 `sshkeys_propose`：控制台角色为 `admin` 的人、用经内置授权页批准且带写权限的客户端，可以让 AI 提交一把 SSH 公钥。
  它什么都不改：公钥只在服务器内存里等一小时（每人最多 5 把），由本人在“SSH 公钥”页粘贴所属电脑上的指纹核对、选择主机并保存。
  基础设施内容仍然不能通过 `/mcp` 读取或修改。管理员此前批准的写权限授权不需要重新批准即可看到这个工具。
- `rackbook export`：导出 Markdown、`llms.txt`、JSON。

写入时只替换被修改的那一条记录所在的行，注释、空行和原有格式保持不变，Git diff 一目了然。

快速试用：

```bash
rackbook check --config examples/homelab/rackbook.yml
rackbook serve --config examples/homelab/rackbook.yml --no-git   # 打开 http://127.0.0.1:8080
```

部署：推荐使用 `auth.mode: oidc`，对接任意 OIDC 身份提供方（Microsoft Entra ID、Keycloak、
Authentik、Google 等）。在 IdP 注册应用，重定向地址为 `<base-url>/auth/oidc/callback`；
`RACKBOOK_BASE_URL`（公网 https 地址）、`RACKBOOK_OIDC_CLIENT_SECRET`（同时必须设置 `RACKBOOK_OIDC_ISSUER` 与
`RACKBOOK_OIDC_CLIENT_ID`，值与 `rackbook.yml` 的 `auth.oidc` 一致）、`RACKBOOK_SESSION_KEY`
都从环境变量读取；角色写在 `rackbook.yml` 的 `auth.roles`（admin / editor / viewer，可按身份、
`*@域名`、`group:<id>`、`*` 匹配），没有匹配角色的人无法进入。`identity_claim` 必须由 IdP 控制
（不能由用户自行修改），否则改用 `identity: subject`。服务器用带写权限的 deploy key 克隆数据仓库，
前面放反向代理或 Cloudflare 终结 TLS，并用 `--trusted-proxy` 指明代理地址；compose 示例见上文 “Deployment”。
`/mcp` 与 `/.well-known/oauth-protected-resource*` 使用各自的 Bearer 令牌，不需要在前面加登录。

`auth.mcp.name`（可选，最多 100 个字符，不含控制字符、不可见字符和行分隔符）是 Rackbook 提供给 MCP 客户端的显示名称：
作为受保护资源元数据里的 `resource_name` 和 MCP 服务器标题（`serverInfo.title`，机器名仍是 `rackbook`），由会显示它们的客户端使用。
不填则为 `branding.name` 加 " MCP"（与登录页显示的一致），没有品牌名称时为 "Rackbook MCP"；除非你自己在这里填写，否则不会使用站点 `title`，
因为元数据在登录前是公开的。配置重载后服务器上的元数据立即改变，但可能被缓存最多 5 分钟（`Cache-Control: max-age=300`）；
`serverInfo.title` 只在启动时读取，重启后才改变。

没有 MCPHub、Entra、Keycloak 时，Rackbook 可以自己当授权服务器（`auth.mcp.builtin_issuer`，v0.6.0）：
符合 MCP 授权规范（OAuth 2.1，PKCE S256，`resource` 绑定，客户端元数据文档或动态注册，刷新令牌每次轮换）。
用户在控制台里对每个 MCP 客户端授权一次，之后客户端一直可用（包括 Rackbook 重启后），直到被撤销、用户失去角色，
或 90 天没有使用。必须同时给 `--state-dir`（保存授权记录 `oauth-grants.json` 和自动生成的签名密钥，
同一目录只能有一个服务器在用）和 `--base-url`（令牌的签发者）。每个机制的大白话说明见
[docs/oauth-server.md](docs/oauth-server.md)；Claude Code、MCP Inspector、VS Code、Cursor 的连接方法见上文
“Built-in authorization server”。授权记录在“我的账户”和管理员的“已授权客户端”页，可随时撤销，立即生效。

通过 MCP 的写入默认开拉取请求。控制台“登录与安全”页的“AI 客户端（MCP）”里有一个开关“管理员通过 MCP 的修改直接提交”：
打开后，它在 `rackbook.yml` 的 `auth.mcp.direct_push` 里加上 `{roles: [admin], collections: ["*"]}` 这一条，管理员新增和
修改的记录直接写入分支，不经过拉取请求，管理员登录并授权过写入的每个 AI 客户端都适用（API 令牌仍按各自的写入方式）；关闭时只删掉这一条。删除始终要开拉取
请求。手写的其他条目只列出、不改动，开关关闭后仍然有效；`write.mode: pr` 时这个开关不起作用。

可选：Cloudflare Access（`auth.mode: cloudflare-access`，见上文 “Alternative: Cloudflare Access”），
Rackbook 校验 `Cf-Access-Jwt-Assertion` 并用其中的邮箱作为提交作者；此时才需要为 `/mcp` 配置 Access 的 Bypass 策略。

会话是 HMAC 签名的 Cookie，不存数据库；角色每次请求都按 `auth.roles` 重新计算，没有角色的账号会被拒绝（403）。
通过单点登录进来的人没有 Rackbook 的通行密钥登录，也没有 TOTP：第二重验证由身份提供方负责，`auth.passkeys` 在配置了
OIDC 时被忽略（启动日志和 `rackbook check` 会给出警告）。角色可以来自身份提供方的用户组（`group:`）或应用角色
（`app-role:<值>`，对应 ID 令牌的 `roles` 声明，区分大小写）；声明只在登录时读取，由声明得到的角色的会话最长
`auth.session.claims_absolute`（默认 24 小时）。每次登录和 `rackbook.yml` 改动后的下一次请求都会与 `audit/identities.json`
里记录的角色比较，不同就写一条 `role_changed` 审计事件。API 令牌只沿用创建者按名称（或 `*@域名`）得到的角色。

登录页不会出现任何身份提供方的名字。可在 `rackbook.yml` 里用 `auth.oidc.label`（按钮文字，如“使用 Kazuha Hub SSO 登录”）
和 `branding.name` / `branding.logo` / `branding.favicon`（图片放在数据仓库里，SVG 或 PNG，不超过 256 KiB）定制，见上文 “Branding and the sign-in button”。

Rackbook 永远不会 force push，也不会改写或删除远端分支和标签。若发现远端历史被他人改写，
会暂停所有写入（返回 503 `history_rewritten`）、继续只读提供最后一个可信提交，并在控制台显示红色横幅；
管理员确认后用横幅按钮或 `rackbook serve --accept-remote <提交>` 恢复。

到期跟踪：在集合的 Schema 里给日期字段加 `"x-rackbook": {"expires": true}`（可选再给“已吊销”字段加
`{"revoked": true}`），Rackbook 就能列出已过期和即将到期的记录：`GET /api/expiring`、MCP 工具
`expiry_list`、控制台“到期”页。日期格式 `YYYY-MM-DD`，留空表示永不过期，`待补` 之类视为日期未知。
自动录入由独立的模块程序完成（`rackbook-entra` 读取 Entra ID，`rackbook-notify` 发送提醒，`rackbook-certs` 从文件和 TLS 地址读取证书并更新记录），
证书在控制台的模块页里设置：每条记录可以读取本机文件、在线检查，或两者都用，列表可搜索并按状态筛选（见 [docs/modules.md](docs/modules.md) 第 8 节；它不是可用性监控）。
它们只通过公开 API 和 API 令牌工作。`rackbook.yml` 的 `modules:` 是白名单：列出的令牌只能在指定集合里
新建记录并更新自己的记录，每条记录必须带 `source: <模块名>`，只能改 `fields` 里列出的字段，且不能删除；
服务器在每次写入时强制检查。`direct_push: true` 让模块的新增和更新直接提交到分支而不是每次开一个 PR
（同样要求令牌创建者仍是管理员）。管理员在控制台“模块”页查看每个模块的运行情况和失败、暂停、立即运行，
并修改发送/同步时间、阈值、收件人、排除的应用等设置；每次保存是一次 Git 提交，写入 `rackbook.yml` 的
`modules.<名称>.settings`。模块每小时由定时器启动一次，向服务器取设置，到点才运行，所以定时器要改成
`OnCalendar=hourly`。运行记录保存在 `--state-dir`。详见 [docs/modules.md](docs/modules.md) 第 7 节。

基础设施放在台账仓库里（`--infra-dir`）：台账仓库可以把 Ansible 目录放在 `infra/` 下，用 `--infra-dir=infra`（数据仓库内的一个目录）代替单独的 `--infra-repo`，
只用一份克隆、一个 GitHub App 安装；不能与 `--infra-repo` 同时使用，也不需要 `--infra-branch`、`--infra-ssh-key`，需要数据仓库是 Git 克隆（不是 `--no-git`）。
加上 `--infra-write` 后，基础设施编辑器只在该目录下提交，走和其他写入相同的提交路径与同一个 GitHub App。
无论是否设置参数，数据仓库里 `infra/` 与 `--infra-dir` 下的提交和差异都按路径算作基础设施内容：台账的活动、记录历史与变更列表、导出和 MCP 历史工具都不会列出其中的文件；
只改 `infra/` 的提交对它们不存在，同时改了记录和 `infra/` 的提交只显示记录部分的差异（基础设施部分隐藏），仅基础设施管理员和审计员能在“基础设施”区域和 `/infra` 页面看到。
记录编辑、数据类型、设置页、令牌与账号文件、审计锚点、命令行等任何数据仓库的写入者都不能提交 `infra/`（或 `--infra-dir`）下的文件，提交函数会拒绝（比较不区分大小写）；唯一的例外是设置了 `--infra-dir` 与 `--infra-write` 的基础设施编辑器，且只限该目录。
使用 `--infra-dir` 时只有一份名单：`auth.roles` 的 `admin` 就是 `/infra` 的管理员（每台主机的 root），`auth.auditors` 就是 `/infra` 的审计员，在服务器拿到新的 `rackbook.yml` 后（下一次拉取，或无 Git 时的下一次请求）生效；本人的单点登录、通行密钥或本地账号才算数（令牌、MCP、MCPHub、Cloudflare Access 不算）。`admin` 与 `auth.auditors` 里的条目必须确切：`rackbook check --infra-dir` 与服务器会拒绝通配符（`*`、`*@域名`）和按显示名称指定的用户组，只允许确切身份、`oidc:<sub>`，以及仅当 `auth.oidc.issuer` 是 Microsoft Entra 时的 `group:<guid>`，不允许 `app-role:`；`rackbook check` 在使用 `--infra-dir` 或数据仓库里有 `infra/` 目录时都会检查。使用单点登录时，必须用环境变量固定 `RACKBOOK_OIDC_ISSUER`、`RACKBOOK_OIDC_CLIENT_ID`、`RACKBOOK_OIDC_IDENTITY_CLAIM`（Entra 或多租户时还有 `RACKBOOK_OIDC_ALLOWED_TENANTS`），否则拒绝启动。没有第二重验证的本地管理员账号不算基础设施管理员，所有 `/infra` 请求都会返回 `no_second_factor`。同时给出 `--infra-admins` 或 `--infra-auditors` 会拒绝启动；旧参数在本版本仍可用，每个都会记录一条弃用警告。
“落后于 main”在使用 `--infra-dir` 时比较主机已应用提交与最新提交各自 `infra/` 目录的树哈希，而不是提交 ID，因此记录编辑不会让主机显示为落后。

基础设施视图与编辑（v0.7.3）：给 `serve` 加 `--infra-repo`（一个 Ansible + SOPS 仓库的 git 克隆）后，管理员可在 `/infra`
查看主机清单与各机器的 host_vars、功能开关、基础设施中心（infra-hub）上报的应用状态、证书、IP 列表和最近
50 个提交。`auth.auditors`（审计员）是和角色分开的一份名单，写法与角色列表相同：名单里的人能查看并导出“活动”里的审计部分
（登录记录、拒绝、`.rackbook/` 的提交和审计日志状态），没有角色时按只读（viewer）处理，有角色则保持原角色；审计员不能确认审计链问题、
不能查看密钥、不能写入，管理员也不会自动成为审计员。`/infra` 里对应的是 `--infra-auditors`：与 `--infra-admins` 同样固定
身份提供方、只认控制台 OIDC 登录会话，只能读（看不到密钥，也不能改和还原）。能用 `/infra` 的人由 `--infra-admins` 指定（不是 `auth.roles`，也不来自台账里的 `rackbook.yml`），
必须是用控制台 OIDC 登录的会话，并且登录所用的身份提供方必须正是 `--infra-oidc-issuer` 与 `--infra-oidc-client-id`
固定的那一个（签发方、客户端 ID、身份声明 `--infra-oidc-identity-claim` 和租户 `--infra-oidc-tenant` 都来自命令行，不来自台账里可被改动的 `auth.oidc`）；API 令牌、MCP、OAuth 令牌一律 `403`。`--infra-admins`（以及各自独立的 `--infra-auditors`）除了具体身份，还可以再带**最多一个** `group:<id>` 或 `app-role:<值>`：在 Entra 里改这个用户组或应用角色就能增减管理员，不必重新部署；它要求签发方、客户端和租户都已固定，只对 OIDC 浏览器会话有效（令牌、OAuth、MCPHub、本地账号永远不行），用户组或应用角色被截断时视为不匹配；仅靠它得到的权限在登录后 `--infra-claims-absolute`（默认且最长 24 小时，最短 1 小时，只在命令行设置、不读 `rackbook.yml`）失效，需重新登录。代价是：谁能改这个 Entra 用户组或应用角色的分配，谁就能让任何人成为每台主机的 root，所以应使用只有指定负责人能修改的专用用户组，或由指定 Entra 管理员分配的应用角色（详见上文 *Infra administrators by one group or app role*）。
加上 `--infra-write` 后，管理员还能编辑 host_vars、按 `feature.yml` 生成的功能开关表单和主机分组，并在提交历史里还原某次提交：
每次保存就是一个直接提交到主分支的提交（作者是登录的人，带 `Edited-by`、`Edited-via`、`Files` 尾注），提交前由
Rackbook 自己检查（YAML、重复键、清单形状、受管主机的 host_vars 与 SOPS 文件、功能设置、密钥扫描；host_vars 里不许有模板语法和 `ansible_*`、`infra_agent_*`、`infra_console*`、`infra_hub_*`（`infra_hub_release` 除外）、`infra_ssh_*` 变量（`vars.infra_key`），`inventory/hosts.yml` 里的 `vars:` 与主机条目同样检查（回退也一样），不能把主机加入 group_vars 设有 `infra_agent_*`/`infra_console*`/`infra_ssh_*` 的组，不许有锚点、别名、合并键；group_vars 除 `all.yml` 里的 `infra_ssh_admin_keys`/`infra_ssh_admin_hosts`（只能在“SSH 公钥”页编辑）外不可编辑），写入需要最近
`--infra-write-max-age`（默认 12 小时）内登录过。密钥（SOPS）的编辑见 v0.7.4：加上 `--sops-age-key-file`（Rackbook 自己的 age 密钥，镜像里自带固定版本的 `sops` 与 `age`）后，每台主机多一个“密钥”页，只列键名；“查看”单独请求、不缓存、限速并写审计（不含值）；设置、删除各是一次提交；功能里 `secret: true` 的设置写入 `feature_<功能>_<设置>`。状态文件（`--hub-status-file`）超过 3 分钟
没更新时显示“状态不可用”。详见上面的 *Infrastructure view and editors*。

控制台语言：支持 `zh-CN`、`zh-TW`、`en-US`，在用户菜单（或登录页的语言按钮）切换。登录后的选择按身份保存在
`<state-dir>/preferences.json`；否则依次用本浏览器的选择、`Accept-Language`、`rackbook.yml` 的 `i18n.default`
（默认 zh-CN）。数据里存的始终是稳定的英文代码，只有显示文字跟随语言；Schema 的 `title`、`description` 可在
`i18n` 下附上其他语言的译文。详见上面的 *Console language*。

本地账户（v0.8.1）：与单点登录**并存**，不是替代。每个账户有用户名、密码和必需的第二因子（验证器 App 的
6 位验证码或通行密钥）。需要 `--auth login`、`--state-dir`、`--base-url` 和会话密钥，外加一个状态密钥：32 字节
以上的随机值（`openssl rand -base64 32`），与会话密钥不同，放在 `--state-dir` **之外**（`RACKBOOK_STATE_KEY` 或
`--state-key-file`），用来加密 `<state-dir>/accounts/accounts.enc` 和 `<state-dir>/secrets.enc`。状态目录和密钥要分开
备份；密钥丢了只能用 `rackbook accounts discard-store` 从头开始。没有状态密钥就没有本地账户，只有单点登录。
第一个管理员用 `rackbook accounts recover <用户名> --grant-admin` 创建，它会打印一次性设置链接。角色写作
`auth.roles` 里的 `local:<用户名>`。没有邮件、没有“忘记密码”，丢失的因子由管理员重置。控制台里有“登录与安全”页
（登录设置、单点登录和 CAPTCHA 的密钥）、“用户 → 本地账号”（邀请、重置、停用、删除）和“我的账户”（改密码、
验证器应用、通行密钥、会话）。保存角色或登录设置、创建 API 令牌等敏感操作要求最近登录过（`auth.local.reauth_window`，
默认 10 分钟），单点登录的人回到身份提供方重新登录。详见上面的 *Local accounts* 和
[docs/design-local-accounts.md](docs/design-local-accounts.md)。

审计日志与活动：给了 `--state-dir` 时，登录、拒绝、`/infra` 操作和 Rackbook 自己推送的每个提交都写进
`<state-dir>/audit/` 下按月分的文件，每行带上一行的 SHA-256，形成哈希链；`rackbook audit verify` 和服务器启动时
都会检查有没有被改、被删、乱序或截断。`--audit-addr full|truncate|none`（默认 `truncate`）决定记录多少 IP 地址，
`--audit-retention-months`（默认 0，全部保留）决定保留几个月，两者都只在命令行设置，台账里改不了。主机上的
root 能整条重建哈希链；`audit.anchor: daily` 每天往数据仓库的 `.rackbook/audit-anchors` 写一行锚点，让这种重建可以
被发现。控制台的“活动”页（`/activity`）把台账提交、基础设施提交和审计日志合成一条时间线，可导出 JSONL；管理员可在
横幅里确认已记录的审计链问题。详见上面的 *Audit log* 与 *Activity*。

记录历史：每条记录的“最近修改”标签页按字段列出每个版本的变化，可以“恢复此版本”（走正常的写入检查，生成一个带
`Restored-from:` 的提交）；另有“已删除的记录”页。被密钥扫描判定为敏感的值在历史里显示为“（已隐藏）”。详见上面的
*Record history, restore and deleted records*。

版本与兼容性、各版本内容和发布签名的验证方法见上面的 *Versioning and compatibility* 与 *Verifying releases*。
