# Local accounts beside SSO, and sign-in security settings

Status: design, **built** (2026-12-06). Decided by the owner on 2026-11-22, reviewed six times, then restructured the same day to follow
the owner's own products, Passwall-Sub-Panel (PSP) and StockAnalysisPrediction-Report-Portal (RP). All seven pieces of
section 13 are built (the audit and state foundations, the local identity, local sign-in and setup, the CAPTCHA, the Sign-in &
security page, and My account with the Users administration, 2026-11-28 to 2026-12-06). Builds on [design-audit.md](design-audit.md) (the audit log, phase 2a) and
[design-v0.2.md](design-v0.2.md) (the built-in login). Section 14 records the owner's last answers; nothing is
open.

What this adds:

1. **Local accounts** (username, password, mandatory second factor) **beside SSO**, not instead of it. As in PSP,
   RP, GitLab, Gitea, Grafana and Mattermost, a deployment can offer both. Two settings decide how: `login_mode`
   (what the sign-in page shows) and `sso_only` (what the local endpoint accepts).
2. **A "Sign-in & security" page** in the console, where admins set the login mode, the CAPTCHA, the throttle and
   lock, and SSO. Changes take effect without a restart.
3. **Passkeys and TOTP for local accounts only.** SSO identities get their second factor from the identity
   provider; Rackbook offers them neither a passkey sign-in nor TOTP.

The standing rules hold: no database (Git, plus files in `--state-dir`), Git history is never rewritten, secret
values never appear in Git, a diff, a log or the audit log, and the ledger never decides who may use `/infra`.

References to PSP and RP below are to the owner's clones and say where an idea comes from; Rackbook does not
depend on either.

---

## 1. What exists today

- **Modes.** `auth.mode` (or `--auth`, which wins) is `none`, `cloudflare-access` or `oidc`
  (`internal/config/login.go`). With `oidc`, Rackbook's built-in login signs people in through one OIDC provider.
- **Sessions** are stateless: the cookie `__Host-rackbook_session` is signed (not encrypted) with HMAC-SHA256 under
  `RACKBOOK_SESSION_KEY` (`seal` in `internal/login/session.go`), 12 h idle and 7 days absolute by default. The role
  is evaluated from `auth.roles` on every request.
- **Passkeys** exist in code as an alternative to OIDC sign-in, stored in `.rackbook/passkeys.yml`. They were never
  enabled in this deployment and no such file exists.
- **Pending logins** are kept in a 10 000-entry store that evicts the oldest entry when full
  (`internal/login/pending.go:64`), and RP keeps its image CAPTCHAs in authcore's bounded `MemoryStore`
  (`rp/internal/captcha/captcha.go:99,130`). Minting entries costs an attacker nothing, so neither design may hold
  state an attacker can push out (8.7).
- **Roles** are evaluated on three paths, all through `Policy().Evaluate` in `internal/auth/auth.go`:
  `Authenticator.Evaluate` (sessions), `Authenticator.RoleForVia` (an API token's creator, e.g.
  `internal/api/tokens.go:68`) and `Authenticator.EvaluateSubject` (OAuth grants in
  `internal/oauthserver/token.go:75`, OAuth access tokens and API tokens in `internal/mcpauth/mcpauth.go:233` and
  `:265`).
- **The audit log**: `audit.Log.Record(Event)` returns nothing; in its failed state later events are dropped.
- **The state dir** holds the audit log, token last-use, preferences, OAuth grants (`oauth-grants.json`) and keys.
- **Security headers**: one Content-Security-Policy for every path (`securityHeaders`, `internal/api/api.go:295`).
- **Rate limits.** `clientip.Of` names the client (IPv6 bucketed by /64). The audit log keeps the same /64 for an
  IPv6 client even with `--audit-addr full`.
- **CAPTCHA.** `github.com/KazuhaHub/authcore/captcha` (authcore is already a dependency) has a `TokenVerifier` for
  Turnstile, reCAPTCHA and hCaptcha and a digit-image `Generator` with a pluggable `Store`. Rackbook uses it as RP
  does (`rp/internal/captcha/captcha.go`), without splitting the package, because RP imports it whole.
- **`/infra`** accepts only OIDC sessions under the issuer, client, claim and tenant pinned by deployment flags
  (`internal/auth/infra.go`).

---

## 2. The model: local accounts and SSO together

### 2.1 Two settings, as in RP

RP separates what the sign-in **page** shows from what the sign-in **endpoint** accepts
(`rp/internal/app/login_mode.go:3-21`): a mode is a rendering hint, and anyone can POST to the endpoint whatever the
page drew. Rackbook adopts both axes.

| Setting | Values | Default | Effect |
|---|---|---|---|
| `auth.login.mode` | `dual`, `sso_first`, `sso_redirect`, `local_only` | `dual` | presentation: password form and SSO button together; SSO first with the password form behind a click; straight to the provider; password form only |
| `auth.login.sso_only` | `true`, `false` | `false` | enforcement: the local endpoint refuses accounts that are not admins |

Both **fail safe** (`rp/internal/app/login_mode.go:51-75`):

- When no SSO provider is **configured and enabled**, any mode degrades to `local_only`: there is nothing to
  redirect to, and an admin could not undo it from inside the product. "Configured and enabled" means the OIDC
  settings are complete, a usable client secret is present (9.3) and the provider is not switched off; it **never**
  means "healthy". A discovery failure, a timeout or an outage at the provider changes nothing here, so a passing
  problem at the IdP cannot open local sign-in to non-admins.
- `sso_only` is inert unless the page actually offers SSO (so it is inert under `local_only`, and without a
  configured and enabled provider). Refusing passwords only means something when there is a visible way in that is
  not a password.
- When local accounts are unavailable (section 11: no state dir or key), the page shows SSO only and the local
  endpoint is off.

**Admins are always exempt from `sso_only`.** That is the break-glass path when the identity provider breaks, in
place of a secret bypass URL. Who is an admin is decided by the role (`auth.roles`), not by a name. Turning
`sso_only` on is refused unless a **local admin exists** (`rp/internal/app/captcha_api.go:330`, `login_mode.go:94`):
an `active` local account whose `local:` identity holds the admin role and has a password and a second factor.
Otherwise an organisation whose admins all sign in through SSO would have no way in when the provider broke.

**The same guard at load time.** `rackbook.yml` can also change by a push, which skips the console. At every load the
server checks the guard itself: if `sso_only` is on but no `active` local admin with a second factor exists (none was
ever made, or the last one was disabled, removed or lost the admin role), `sso_only` is **treated as off**, admins see
a banner saying why, and the rest of the config loads normally. The config is not refused, because refusing it would
also block the unrelated changes in the same push. Every setting a pull changes writes `settings_changed` with
`because: config` and the commit, as phase 2a does for `role_changed`.

**One switch, not two.** PSP has a separate `disallow_user_local_login` that applies "regardless of LoginMode"
(`psp/internal/ports/repos.go:1240-1244`, enforced at `psp/internal/transport/http/handler/auth_local.go:381-386`).
It reads the flag alone (`auth_local.go:50-56`), so with no SSO offered it refuses every non-admin and leaves them no
way in. RP's `sso_only` covers the same need and degrades safely. Rackbook therefore folds PSP's switch into
`sso_only` and has no second one.

### 2.2 Second factors

- **Local accounts:** a second factor is **mandatory**, TOTP or passkey, both always available (owner decision 5).
  Local accounts keep the passkey as a second factor even when SSO is configured; the owner's rule "no passkey
  sign-in when SSO is configured" applies to SSO identities (confirmed, section 14).
- **SSO identities:** none from Rackbook. Their second factor is the identity provider's (as in PSP, where only
  local-password accounts are gated: `psp/internal/service/authpolicy/authpolicy.go:44-50`). Rackbook offers SSO
  identities neither a passkey sign-in nor TOTP.

PSP never gates when no second factor can be enrolled panel-wide (`authpolicy.go:55-60`), because a requirement that
cannot be met is a lockout. Rackbook has no setting that turns off both methods, and TOTP needs nothing outside the
server, so a factor can always be enrolled and the mandatory rule never becomes a lockout. That fail-safe is
therefore not needed. If passkey enrolment is ever made switchable, the switch stops **new** enrolments only;
existing passkeys keep working as factors, so no account falls back to the password alone (PSP's alternative,
`authpolicy.go:73-79`, lets a passkey-only account sign in with the password and then enrol TOTP, which is one
sign-in with a single factor; Rackbook avoids that).

### 2.3 What else follows from "both"

- **`--auth`.** The built-in login is `--auth login` (`oidc` stays accepted as an alias). It enables whichever of
  SSO and local accounts are configured. There is no `--auth local` and no "refuse to start with OIDC". The server
  refuses to start only if neither SSO nor local accounts are available.
- **`/infra`** stays OIDC-only and pinned by deployment flags (`--infra-oidc-issuer`, `--infra-oidc-client-id`,
  `--infra-oidc-tenant`, `--infra-oidc-identity-claim`, `--infra-admins`). None of it is a console setting, and
  editing SSO in the console cannot change who reaches `/infra` (9.4). Local accounts never reach `/infra`.
- **Outside OAuth issuers** (`auth.mcp.trusted_issuers`, including MCPHub). Like Grafana and Authentik, Rackbook
  trusts only issuers an admin has configured explicitly, in any mode. They are an admin setting on the SSO tab
  with the warning "every identity this issuer vouches for can reach the ledger with the role its entries give
  it". They are not refused when local accounts are on.
- **Role entries.** `local:<username>` entries and SSO entries (`*@domain`, `group:`, `app-role:`, `oidc:`) live
  side by side in `auth.roles` (section 7).

---

## 3. Threat model

| Threat | Defence | What is left |
|---|---|---|
| **Phishing** | SSO: the provider's business. Local accounts: a mandatory second factor; passkeys are origin-bound and offered first. | Password + TOTP of a local account can be relayed in real time. |
| **Online password guessing** | A throttle that is always on, an optional lock, an optional CAPTCHA, and the **NIST SP 800-63B §5.2.2 cap**, which admins can lower but not raise past 100 (section 8). Password and second factor are checked in **one step** with one undifferentiated answer (5.6). | Up to the cap per holder sign-in, at the throttle's pace, and with the CAPTCHA's cost when it is on. |
| **Lockout of a legitimate user** (NAT neighbours, botnets, targeted DoS) | Locks are off by default; the CAPTCHA replaces refusals where it is on; a verified passkey goes past the throttle and the locks; stateless attempts that cannot be evicted; reserved capacity for known networks (section 8). | Depends on the settings; 8.9 says exactly what, per setting, and the console's help text says it too. |
| **An admin (or a push) repoints SSO** to a provider they control | Changing the issuer, client or identity claim is a sensitive action, a commit, and an audited `settings_changed`; the stored client secret is bound to (issuer, client id) and never sent to another issuer, and an environment secret pins both; old SSO sessions end by the settings generation; `/infra` is pinned by the deployment and unaffected (9.3, 9.4). | An admin can already change `auth.roles`; repointing SSO gives them no new access and no longer leaks the secret. |
| **Someone with push access to the data repository** | Settings are in `rackbook.yml`, so push access is admin, as it already is for `auth.roles`. Hard bounds stay in code (the NIST cap ≤ 100, argon2id parameters, lock ≤ 1 week, throttle bounds), and secrets are not in Git. | By design. |
| **The identity provider fails or is compromised** | Local admins remain (break-glass, 2.1). A compromised provider can sign in anyone matching SSO entries, as today. | |
| **An offline copy of the state dir** | Accounts and secrets are encrypted, `usernames` is MACed, the admin channel is mutually authenticated and encrypted, all under the state key, which is not in the state dir (section 4, 11.3). A planted or torn file stops the server instead of rolling anything back (4.3). | A copy *with* the key gives argon2id hashes, TOTP secrets, session secrets and the stored provider secrets. Response in 5.10. |
| **Rolling back the store together with the end of the audit log** | The start compares the store with the log (4.3, 4.4), so an old store beside the current log is a gap. | **Not detected by the account store itself:** someone who can write the state directory can, without the key, put back an older copy of `accounts.enc` *and* cut the audit log back to the same point with `head.json` rewritten to match; the store and the log then agree. The daily anchor (`audit.anchor: daily`, [design-audit.md](design-audit.md) 3.1) catches the cut log once the anchored day is inside the cut, and so does any copy of the log kept outside the state directory (a log collector, `GET /api/activity?format=jsonl`). Run one of them (4.7). |
| **A stolen session cookie** | `Secure`, `HttpOnly`, `SameSite=Lax`, `__Host-`; fresh authentication for sensitive actions; three failed re-authentications end every session of a local account; *Sign out everywhere* and *Disable* end sessions at once. | Reading and ordinary edits until expiry or revocation. |
| **A forged local session** | MACed under a key derived from the session key **and** a per-account secret in the encrypted store (section 6). | Someone with both keys and the store holds everything already. |
| **An insider admin** | A reset replaces only what it names; only a separate, warned *full reset* hands over an account (5.8). Every reset revokes tokens and grants, ends sessions and is shown to the holder. All in the hash-chained audit log. | A full reset lets an admin act as the victim; the victim notices and the log tells the story. |
| **A leaked invite or reset link** | 256-bit, single-use, expiring, in the URL fragment; nothing happens until *Continue*; a 30-minute hold; a CAPTCHA on the link when enabled; a `password` or `second_factor` reset link alone is not enough. | Whoever presses *Continue* first wins on an invite. |
| **Account enumeration**, including which names are admins | Usernames are not secret. Refusals before the name is looked up take no hash and look the same for every name; after it, unknown and non-active accounts get the same answers and the same argon2id time; under `sso_only` every failure is `sso_required`, and only verified admins get through (5.6, 8.8). | The variance of one argon2id run. |
| **Resource exhaustion** | CAPTCHA before any hash; stateless attempt tokens; a solved set that only verified CAPTCHAs can fill, with partitions and no eviction; hashing slots with a reserved one; bounded siteverify concurrency; an image budget (8.7). | A botnet that solves CAPTCHAs can make sign-in from **new** networks slow (8.9). |
| **A weak CAPTCHA** | The console warns that the image CAPTCHA is solved by OCR and has no audio version, and recommends a token provider. | With the image CAPTCHA, the throttle and the NIST cap are the real bound. |
| **Flooding the audit log** (kept forever) | Refusals and CAPTCHA failures are aggregated per bucket per minute (section 10). | |

Out of scope: root on the running host (it holds the keys in memory), a compromised browser, and the data
repository's own access control.

---

## 4. Where things live, and why

| What | Where | Why |
|---|---|---|
| Non-secret settings (login mode, `sso_only`, CAPTCHA provider, trigger and site key, throttle, lock, the NIST cap, 2FA limits, OIDC issuer, client id, claims, label, tenants, trusted issuers) | `rackbook.yml`, `auth.*`, in the data repository | Versioned, reviewable and audited like `auth.roles`; edited in the console as ordinary commits (as phase 2a's role editor does); hot-reloaded on save and on pull |
| Provider secrets (CAPTCHA secret, OIDC client secret, the latter bound to its issuer and client id, 9.3) | `<state-dir>/secrets.enc`, encrypted under the state key | Secrets never go into Git |
| Local accounts | `<state-dir>/accounts/accounts.enc`, encrypted under the state key | The same |
| Usernames ever used | `<state-dir>/accounts/usernames`, MACed | Survives a lost key (4.5) |

### 4.1 The state key

32 random bytes: `RACKBOOK_STATE_KEY` (base64) or `--state-key-file`, separate from the session key, loaded by a
`LoadKey(name, env, file)` with its own messages ("local accounts and secrets set in the console need the state
key: set RACKBOOK_STATE_KEY (base64, 32 or more random bytes) or pass --state-key-file", "set only one of …", "…
decodes to N bytes, need at least 32", "the state key must differ from the session key"). Subkeys by HKDF-SHA256
with distinct `info`: `rackbook accounts v1`, `rackbook secrets v1`, `rackbook usernames v1`, `rackbook admin
channel v1`, `rackbook attempts v1`. Each encrypted file has a plaintext header `{"v": 1, "alg": "AES-256-GCM",
"kid": "<8 hex>"}` used as additional authenticated data, a fresh 96-bit nonce, and the ciphertext; everything else
is inside the AEAD. (Built with XChaCha20-Poly1305 and a 192-bit random nonce instead of AES-256-GCM and 96 bits, see
"As built, piece 2".)

- **Why separate from the session key:** rotating the session key logs everyone out; it must not destroy accounts.
- **Provisioning:** `openssl rand -base64 32`, kept with the deployment's other secrets (the infra repository's SOPS
  vault, or an `.env` outside the data volume), passed in the environment or as a read-only file from outside the
  state dir.
- **Without the key** (or without `--state-dir`), local accounts and console-set secrets are unavailable: the page
  is SSO only, and provider secrets come from the environment. The **Security** tab says so.
- **State dir mode:** with the key set, the server refuses to start unless the state dir is (or can be made) 0700.

### 4.2 The account store

Small (tens of accounts), decrypted once at start and kept in memory. Per account:

| Field | Notes |
|---|---|
| `username`, `name` | `local:<username>` is the identity |
| `state` | `invited`, `active`, `restricted` and `passkey_only` (sign-in restrictions, 8.4), `reset_pending`, `disabled`, `removed` (a tombstone) |
| `created`, `created_by` | |
| `password` | PHC string, `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>` |
| `totp` | secret (20 bytes), `last_step`, `added` |
| `passkeys` | up to 10: credential id, public key, user handle, name, added, backup-eligible flag, AAGUID |
| `sid`, `session_secret` | 128-bit session id and 256-bit secret, renewed together; renewing them ends every session |
| `consecutive_failures` | failed password checks since the last success, all networks (8.4) |
| `totp_failures`, `passkey_path_failures` | 8.4 |
| `reauth_failures` | failed re-authentications since the last success (5.7) |
| `locks` | active locks of scope `account` (8.3) |
| `good_buckets` | up to 10 address buckets with a successful sign-in in the last 30 days; cleared on every reset, on disable and on *sessions ended*; the holder's own change that ends the sessions keeps only the network the request comes from, and only if it is already known; three failed re-authentications leave them untouched (see "As built, piece 7") |
| `pending` | an invite or reset: SHA-256 of the token, kind, scope, expires, issued by; the hold |
| `pending_revocations` | API token names and OAuth grant ids still to revoke (5.11) |
| `last_login`, `last_second_factor_failure` | time and address, shown on *My account* |
| `notices` | admin actions on the account not yet shown to the holder |

The store also holds its `change` id, `audit_seq`, `audit_month` and its own copy of all usernames (4.5).

**Passwords.** argon2id, m = 64 MiB, t = 3, p = 4, 16-byte salt, 32-byte tag (RFC 9106, second recommended
setting), in fixed hashing slots (8.7). Constants; stored in each hash, so raising them rehashes at the next
sign-in. **Password rules** (NIST SP 800-63B): at least 12 characters (12 to 64, a setting), at most 128;
NFKC-normalised; no composition rules (no "must have a digit or a symbol"), no expiry. A password is refused if it:

- is on the embedded **deny list** of the most common passwords (`internal/accounts/commonpasswords.txt`, a few hundred
  entries; there is no breached-password list), or is such an entry, or the **base word** of one, with a little added: all
  the digits and symbols before it, after it and between copies, together, are **fewer than min(max(8, the length of the word), 12)**,
  or the same word repeated (`password1234`, `Password2024!`, `Monkey2024!@`, `!!password`, `passwordpassword`,
  `password password`, `password1234password`). A base word is an entry that is only letters once the digits and symbols at
  its ends are cut off, with at least 4 letters (`password123456` gives `password`; `1q2w3e4r5t6y` gives none). With more
  padding than that the password is not "a common password with something added" and this rule leaves it alone
  (`4829 1734 9921 0562 hello` is accepted), so that long random digits around a word are not refused for the word;
- is **weak by structure**, rule code `weak`, when any of these holds on the NFKC-folded, case-folded form (characters are
  Unicode characters, never bytes, so `你好世界你好世界` is 8 characters, 4 of them different):
  - it has **fewer than 5 different characters**;
  - it is **one unit repeated at least twice, the unit having fewer characters than the configured minimum length** (the
    `password_min_length` setting, 12 by default, so 11 characters at most, 19 when the minimum is 20): the unit is at most
    half the length and the last repetition may be cut short (`abcabcabcabca`, `k7!qZk7!qZk7!qZ`). A unit as long as the
    minimum is itself a password that passes the length rule, so a passphrase or a random string typed twice is accepted;
  - **the same word, three times or more**, with any separators and nothing else (`tiger-7 tiger-93 tiger`; a word is a run
    of at least 3 letters, so `9x!27x#4x@81` is not a repeated word);
  - **runs make up more than half of it**: a run is at least 4 characters that rise or fall by one in the Unicode code point
    order (`1234`, `dcba`) or follow the neighbouring keys of a keyboard row in either direction (`qwer`, `rewq`; rows
    `1234567890`, `qwertyuiop`, `asdfghjkl`, `zxcvbnm`, and the AZERTY and QWERTZ variants). Runs may be of both kinds and a
    character in two runs counts once. `ertyuiopasdf` (12 of 12) and `abcdwxyz9q!m` (two runs of 4, 8 of 12) are refused;
    `abcwxy9q!m2z` (runs of 3 are not runs) and a passphrase with `abcd` somewhere in it are not;
- contains the username or the host name (names of three characters or more).

The thresholds (5 different characters, repeated units shorter than the minimum length and at most half the length, 3 copies of a
word of 3 letters or more, runs of 4, more than half, padding fewer than min(max(8, word length), 12), base words of 4 letters) are constants, not settings. They are chosen to refuse what a guessing program tries
first and to leave passphrases alone: ordinary words, sentences (also typed twice) and Chinese or other non-Latin text do not come near
them. Leet-speak variants (`p4ssw0rd`), names, dates and a deny-list word inside a longer phrase are not looked for.

**What the strength rule relies on.** It is not a breached-password check, and does not claim to be. Two other things carry
the weight: a **second factor is mandatory** for every local account (2.2), so a guessed password alone signs nobody
in, and the **throttle** (8.2, with the NIST cap of 8.4) bounds online guessing. A password that falls to a list of
breached passwords therefore still needs a TOTP code or a passkey, at a rate the throttle limits. The rule only removes the
passwords that would be among the first guesses.

### 4.3 Writing: one writer, audit first, and start

Every write of the account store, change or counter, goes through **one writer**: a single mutex held from building
the new state to the directory `fsync` (on Windows, to the write-through rename: see below). The in-memory state is replaced only after a write has landed, so a counter
write always encrypts the last *committed* state and can never persist an unaudited change. Every file is written
as `*.tmp`, `fsync`ed, renamed into place, and the directory `fsync`ed, so a named file is always complete.

*Windows.* A directory cannot be opened and fsynced there (the call fails with "Access is denied"), so on Windows the
directory `fsync` is not done anywhere (`fsutil.SyncDir` does nothing). In its place the file's contents are still `fsync`ed
and the rename is `MoveFileEx` with `MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH` followed by a `FlushFileBuffers` of the
renamed file (`fsutil.Rename`). Microsoft documents `WRITE_THROUGH` for a move done as a copy and a delete, not for a rename on
one volume, where it rests on how NTFS behaves; the flush of the file is there for that reason. Together they are the nearest
thing to a directory `fsync`, not a proof that the directory entry is on disk. The key file of `rekey --generate`, which is
hard-linked into place, is flushed the same way after the link. A file that is created in place and not renamed, such as a new audit month file, has its directory
entry written by NTFS's journal, which is lazy: a power cut right after can lose the entry although the contents were
`fsync`ed. Everything below that says "the directory `fsync`" means this on Windows.

- **Counters** (failure counts, locks, `good_buckets`, `last_login`, `last_second_factor_failure`) keep the store's
  current `change` and `audit_seq` and carry no `change:` id. A failed attempt writes **nothing**: its counters live in
  memory (the cells of 8.6) and the store takes them, as absolute values, at a fixed tick (5 seconds), in one write, with
  the interval's audit records appended in one `Audit.RecordBatch` (one write, one `fsync`). A change that moves a
  counter (a sign-in, an unlock, a reset) zeroes the account's cell inside the same write (epochs, 8.6). The audit records of the interval are written **first**, the store after them, so that the store never holds a transition (a restriction, a lock) whose
  event is not in the log; if the log cannot take the batch, the events stay queued, the store is not written and the service is degraded until a
  tick writes both (a batch whose lines were written but could not be made durable, `ErrNotDurable`, is not queued again: the lines are in the log; the
  store is still not written) (the counters stay in memory, which is authoritative). The tick also runs the monthly checkpoint, as a counter write does. The durability
  window of a counter is therefore one tick; a restart inside it loses at most that interval's failures, and never
  invents any. Only one process may own `accounts/` at a time: `rackbook.lock`, held by `serve` and by every offline
  command, is what guarantees it, and the in-memory counters rely on it (there is no second lock on the directory).
- **Changes** are the events of section 10 that carry `change:`. Each:
  1. builds the new state with a fresh random `change` id and writes it to `accounts.enc.pending`;
  2. appends its audit event, carrying `detail: ["change:<id>"]` and the ids needed to re-apply it, with
     `RecordSync`; on error deletes `accounts.enc.pending`, changes nothing and answers `503 audit_unavailable`;
  3. puts the event's `audit_seq` and `audit_month` into the state, encrypts it **once** into `accounts.enc.next`,
     renames that over `accounts.enc`, deletes `accounts.enc.pending`, and only then answers and replaces the
     in-memory state.

**At start**, in this order (`E` is the last change event in the log, found from the store's `audit_seq` on):

1. Delete every `*.tmp` in `accounts/`.
2. Load `accounts.enc`. A wrong key or a file that does not decrypt: stop. Missing while the log has change
   events: stop (`code: missing`). Missing with no change events: create an empty store.
3. If the store's `audit_month` file is gone and retention does not explain it, or its `audit_seq` is past the end
   of the log: stop, "the audit log was rolled back or truncated" (`code: audit_truncated`; 4.4).
4. **`accounts.enc.next`**: if it decrypts **and** its `change` is `E`'s, rename it over `accounts.enc` and reload.
   Otherwise move it aside as evidence (`accounts.enc.next.evidence-<time>`).
5. **`accounts.enc.pending`**: if it decrypts, its `change` is exactly `E`'s and the store lacks `E`, finish step 3
   from it and reload (`account_store_problem`, `code: recovered`). If it decrypts, names `E`, and the store already
   has `E`, delete it silently (a crash between the rename and its deletion). If it decrypts and its `change` is in
   no event, delete it (never audited or answered). Anything else is moved aside as evidence.
6. **Gap check**, always, after any rename: if the store's `change` is not `E`'s, it lacks audited changes: a
   **gap**, stop (4.4). This includes a store lacking `E` beside a missing, torn or undecryptable `.pending`, which
   a crash cannot produce, so it is treated as tampering or a restore: a keyless attacker who plants garbage stops
   the server but cannot roll back a password change.
7. After a clean start, delete any remaining `.pending` and `.next`. Evidence files stay until `accept-restore` or
   an operator removes them; **Users** shows that they exist.

`secrets.enc` is written the same way, with its own `settings_secret_*` events (section 10).

### 4.4 Gaps and `accept-restore`

A gap is never accepted silently, and is not replayed (that would need secrets in the audit log). The server stops
with "the account store is older than the audit log" until the operator runs `rackbook accounts accept-restore`,
which:

- prints every change event after the store's `change`;
- **re-applies the restrictive ones**, which need no secret: `account_disabled`, `account_removed`,
  `sessions_ended`, `factor_removed`, `account_reset_issued`, `account_invite_revoked`, and every revocation listed
  (API token names, re-revoked in `.rackbook/tokens.yml` if still active; OAuth grant ids, revoked again in
  `oauth-grants.json`);
- puts every account named by any change event after the store's `change` into `reset_pending` with scope `all`;
- renews `sid` and `session_secret` of every account and clears every `good_buckets`;
- records `account_store_restored` with the seqs covered.

**The audit log rolled back or truncated** (start step 3): refused unless given `--accept-audit-truncation`, which
records `account_store_problem` (`code: audit_truncated`, `detail: ["store_seq:<n>", "log_end:<m>"]`), puts every
account into `reset_pending` with scope `all` and renews every session secret. **The store's month was pruned**
(possible only if the retention pin was bypassed, 4.6): refused unless given `--reset-all-accounts`, which does the
same.

### 4.5 Usernames are never reused

Three records, unioned at every start: `<state-dir>/accounts/usernames` (one per line, then
`mac:<HMAC-SHA256 under the usernames subkey>`; a bad MAC stops the server), the store's own list, and the `target`
of every `account_invited` event in the retained audit log. An older, validly MACed copy cannot bring a name back.
`discard-store` keeps the file and, because the old key is lost then, prints the list, asks the operator to confirm
and MACs it again under the new key; `rekey` re-MACs it.

### 4.6 Retention and the checkpoint

The start check needs the store's `audit_month` file. At the first write in a new month, and whenever retention
would be held back, the store is written as a change with a `RecordSync` event `account_store_checkpoint`.
`--audit-retention-months` never deletes the month of the store's `audit_month`; with the checkpoint that holds a
month back by at most about one month past the configured retention, and every delayed prune logs a warning.

### 4.7 Backup and restore

- Back up the state dir and, **separately**, the key.
- Restoring both from the same backup is consistent and is not detected. Cookies issued after the backup are refused,
  but older cookies work again: after any restore run `rackbook accounts end-sessions --all` and review **Users**.
- **What this does not catch.** If the state directory is rolled back together with the *end of the audit log*, `head.json`
  rewritten to match, the store and the log agree and the account store cannot tell: it only compares the two. That needs
  write access to the state directory (and the old files), but not the key. Two things catch it from outside: the daily audit
  anchor in Git (`audit.anchor: daily`), and any copy of the log kept elsewhere. Enable one when local accounts are on.
- Lost key: `rackbook accounts discard-store` moves the stores aside, re-MACs `usernames` and records
  `account_store_problem` (`code: discarded`); everyone is invited again under new usernames, and the provider
  secrets are entered again in the console.
- Key rotation: `rackbook accounts rekey --new-key-file`, recorded as `account_store_rekeyed`.

---

## 5. The flows

Endpoints are under `/auth/local/` (no session needed) and `/api/account`, `/api/admin/accounts` (a session needed;
API tokens and OAuth tokens are refused). Every account change and every local sign-in **fails closed** when the
audit log cannot be written (section 10).

### 5.1 Invite

1. An admin, re-authenticated (section 6), opens **Users → Invite**: username, display name, role (optional),
   validity.
2. `POST /api/admin/accounts {username, name, role}`. Usernames match `^[a-z][a-z0-9._-]{0,31}$` and must not have
   been used (4.5). The store gets an `invited` account with a pending invite (SHA-256 of a 32-byte random token,
   expiry `auth.local.invite_ttl`, default 72 h, 1 h to 14 days). Audit `account_invited`.
3. A chosen role is saved as `local:<username>` in `auth.roles` through the phase 2a role editor. If that commit
   fails, **Users** shows "no role" with *Assign*.
4. The link is shown once: `https://<host>/auth/local/setup#<token>`. Nothing is e-mailed; there is no
   self-registration and no "forgot password".

### 5.2 Opening a link (invite or reset)

1. On load the page reads the token from the fragment and removes it with `history.replaceState`. **Nothing is sent
   yet**; the page says what the link is for and shows *Continue* (and the CAPTCHA, when it is enabled for links).
2. *Continue* sends `POST /auth/local/setup/open {token, captcha}`. The server checks the CAPTCHA, the hash, the
   expiry and the account state, then **holds** the link for this browser for 30 minutes (a change;
   `account_link_opened`). Another browser during the hold gets `invite_claimed`.
3. Once held, the link dies at the hold's end unless setup is finished.
4. An invite continues with 5.3, a reset with 5.8.

### 5.3 First setup (invite)

A password (4.2), then a second factor: a passkey (5.5) or TOTP (5.4). One change sets both, makes the account
`active`, consumes the token and makes a new `sid` and `session_secret`. Audit `account_setup_completed` and
`login`.

### 5.4 TOTP enrolment

RFC 6238: HMAC-SHA1, 6 digits, 30-second period. A 160-bit secret; the `otpauth://` URI is drawn as a QR code by the
page itself, with the base32 secret for typing in; a current code confirms it. Verification accepts the current step
and one either side (±30 s) and refuses any step at or before `last_step`. One TOTP per account. No recovery codes
(owner decision 4): a lost factor is an admin reset.

### 5.5 Passkey enrolment

WebAuthn with the relying-party ID of `--base-url`, resident key required (so sign-in can use a discoverable
ceremony that reveals nothing about the account), user verification `preferred`, or `required` when passwordless
sign-in is on. Up to 10 passkeys per account. Only the holder adds factors.

### 5.6 Sign-in: one step, one answer

The password and the second factor are checked **in the same request**, and a failure never says which part was
wrong, so a guess never learns that the password alone was right.

1. When the CAPTCHA is enabled, the page first gets an **attempt** (`POST /auth/local/attempt`), a stateless token
   (8.7), which says whether a CAPTCHA is needed now. A passkey ceremony uses a discoverable challenge carried in the
   same token.
2. One request, `POST /auth/local/login`: the attempt token and CAPTCHA solve when needed, the username, the
   password, and **either** a 6-digit code **or** the passkey assertion.
3. **Before the name is looked up** (8.1): the flood ceiling; the CAPTCHA when needed (the server opens the attempt,
   checks that its nonce is unused, verifies the solve, and only then records the nonce, 8.7; an unsolved required
   CAPTCHA answers `401 captcha_required`); the throttle; the locks of scope `ip` and `ip_account`. These refusals
   do not depend on whether the account exists, so they answer **without hashing**, after a fixed delay of 250 ms,
   with "too many attempts, try later" (no time given), the same for every name. A verified passkey assertion
   (step 4) goes past the throttle and the locks.
4. With a passkey assertion it is verified next, before any hash: it must be valid and belong to the named account.
   Nobody can guess with it, which is why it goes past the throttle and the locks (8.2, 8.3).
5. **The name is looked up** (an in-memory read). A lock of scope `account` is checked now, from the store for an
   existing account and from the name table for any other name, with the same answer and fixed delay as step 3.
   Unknown, `invited`, `reset_pending`, `disabled` or `removed`, or an account whose `restricted` or `passkey_only`
   state refuses this attempt: a **dummy argon2id, always** (8.6), in the same slot and with the same parameters as a
   real check, then the same answer as a wrong password. Here the timing would otherwise show the account's state.
   Otherwise the password, by argon2id, in a slot (8.7), and then the code.
6. **`sso_only`** (2.1), when active, is checked only **after** the password and the second factor verified. Until
   then every outcome, for unknown names, non-admins and admins alike, is the same `403 sso_required` ("use your
   organisation's sign-in"): a wrong password, an unknown name and a non-admin's correct credentials cannot be told
   apart. Only an admin whose credentials verified is let through. The cost of this order: under `sso_only` every
   local attempt costs one argon2id run (no cheap refusal for non-admins), bounded by the throttle, the hashing slots
   and the CAPTCHA; an admin who mistypes sees "use your organisation's sign-in" rather than "wrong
   password"; and non-admins' attempts count as guesses toward their counters like any other.
7. Any other failure: `401 sign_in_failed`, "username, password or code is wrong", whatever failed. It adds to the
   counters of 8.2–8.5.
8. Success clears the counters, adds the bucket to `good_buckets`, rehashes the password if needed, issues the
   session (section 6) and writes `login`.

**Passwordless passkey sign-in** is an admin setting, off by default (owner decision 1); device-bound passkeys are
not required. When on, a user-verified passkey signs a local account in without the password.

### 5.7 Re-authentication

The same one-step form, in the reserved hashing slot, with one answer. `reauth_failures` is per account, in the
store; a success resets it, and **three failures end every session of the account** (`sessions_ended`, `reason:
reauth_failed`); the account's known networks are **left untouched** by it (a stolen cookie gains nothing from the list, and the holder must not be locked out by someone else's failed attempts). A failure also counts toward `consecutive_failures`. SSO identities re-authenticate through the
provider.

### 5.8 Admin reset

**Users → Reset**, re-authentication required; not on yourself.

| Scope | Deleted at once | What the person must do with the link |
|---|---|---|
| `password` | the password | set a new password, then **pass an existing factor** |
| `second_factor` | TOTP and passkeys | **enter the current password**, then enrol a new factor |
| `all` (*Full reset*) | everything | set a password and enrol a factor: **in effect a new invite** |

*Full reset* is a separate button with the warning "This lets whoever opens the link take over the account. It is the
same as inviting a new person under this name." At issuance, every scope: `reset_pending` (no role), `sid` and
`session_secret` renewed, counters, locks and `good_buckets` cleared, tokens and grants revoked (5.11), and a link
like an invite (`auth.local.reset_ttl`, default 24 h). Completion is refused while revocations are pending. The
holder sees a notice of every reset, *Disable*/*Enable* and *Unlock* at their next sign-in.

### 5.9 Disabling and removing

**Disable**: `disabled`, `sid` and `session_secret` renewed, `good_buckets` cleared, tokens and grants revoked;
sessions end at once and `local:<username>` has no role on every path. **Enable** reverses the state, refused while
revocations are pending. **Remove**: the same, then credentials deleted and a tombstone left. Refused for both: on
yourself, or on the last active local admin while `sso_only` is on.

### 5.10 Incident response (the state dir and its key both leaked)

`rackbook accounts rekey`, `rackbook accounts reset --all --scope all`, and new provider secrets in the console.

### 5.11 Revoking tokens and grants

Disable, remove, every reset and `reset --all` revoke the account's API tokens (one commit to `.rackbook/tokens.yml`)
and its OAuth grants (`oauth-grants.json`). The event lists them (`detail: ["tokens:<names>", "grants:<ids>"]`,
never secrets). They are first written as `pending_revocations` in the same change, removed once applied, and a
failed commit is retried every minute and at start.

### 5.12 Self-service (My account)

Local accounts, with re-authentication: change the password, add or remove a factor (not the last), *Sign out
everywhere* (with "Also revoke my API tokens and app connections" ticked by default and the list shown). SSO
identities see their identity, role and sessions; their password and factors are the provider's.

---

## 6. Sessions

The same cookie and session key, with method `local` added. A local session carries `sid`, `aat` (when the person
last fully authenticated) and the factor. Its MAC key is

```
HKDF-SHA256(ikm = session key, salt = account.session_secret, info = "rackbook.session.local.v1" || sid)
```

The account must exist, be `active`, `restricted` or `passkey_only`, and have the same `sid`. `restricted` and
`passkey_only` limit **new sign-ins** only; live sessions, tokens and grants keep working. Only `disabled`,
`removed`, `reset_pending` and `invited` end sessions.

**SSO sessions carry a settings generation**: `ssog`, the first 16 hex digits of SHA-256 over the issuer, the client
id, the identity claim and the identity mode in force when the session was issued. `readSession` refuses an SSO
session whose `ssog` differs from the current settings, which replaces today's comparison of `Iss` alone. Changing
the client id or the identity claim therefore ends old SSO sessions too, not only changing the issuer.

**Re-authentication.** Sensitive actions need `aat` (local) or the last SSO sign-in within
`auth.local.reauth_window` (default 10 minutes, 1 minute to 1 hour), otherwise `403 reauth_required`. Sensitive:
password and factors; account administration; API tokens; saving roles; **saving any setting on the Sign-in &
security page**; approving an MCP client in the built-in OAuth server.

**Pages.** The sign-in, setup and re-authentication pages are separate documents under `/auth/`, loaded by a full
page load with a CSP of their own that allows the configured CAPTCHA provider's origin (for Turnstile,
`https://challenges.cloudflare.com` for `script-src` and `frame-src`) and nothing else beyond the console's.
`securityHeaders` gets a per-path policy for this. After sign-in the browser goes to the console with a full
navigation, so the console always loads fresh under its own CSP.

---

## 7. Roles

Roles come from `auth.roles` for everybody; the account store holds no role.

```yaml
auth:
  roles:
    admin:  ["local:alice", "group:<entra-admins>"]
    editor: ["local:bob", "*@example.com"]
    viewer: ["local:*"]
```

- `local:<username>` and `local:*` match only local identities; SSO entries never match them, and the reverse.
- **One check on every path.** A private helper `(*Authenticator).policyRole(s roles.Subject)` replaces the direct
  `Policy().Evaluate(s)` calls in `RoleForVia` and `EvaluateSubject` (and so in `Evaluate`). It gates on the
  identity: for any subject whose ID starts with `local:`, the role is none unless the method is `local` and
  `localAccountActive(s.ID)` says the account is `active`, `restricted` or `passkey_only`. That covers sessions,
  token creators (`internal/api/tokens.go:68`) and OAuth grants, access tokens and API tokens on `/mcp`
  (`internal/oauthserver/token.go:75`, `internal/mcpauth/mcpauth.go:233` and `:265`). A test walks all three with a
  disabled account and with a look-alike identity from another method.
- `internal/tokens` records the creator's method `local`.
- **The role editor** (phase 2a) offers local accounts by name and marks entries that cannot match anybody: `local:`
  entries while local accounts are unavailable, `group:`, `app-role:` and `oidc:` entries while no SSO is configured.
  The last-admin rule counts admins who can actually sign in. While `sso_only` is on, it also refuses to remove the
  last local admin (2.1).

---

## 8. Sign-in protection

Everything here is a setting on the **Security** tab, with the bounds in the table of 9.2, except where it says
constant. Buckets: `clientip.Bucket(r, trusted, 48)`, IPv6 by /48, IPv4 by the full address.

### 8.1 Order

A local sign-in passes, in order:

1. **Without looking up the name, without hashing** (a fixed 250 ms delay on refusal, the same for every name): the
   flood ceiling (constant: 600 requests a minute per bucket, then `429`); the CAPTCHA when needed (8.5); the
   throttle (8.2); the locks of scope `ip` and `ip_account` (8.3). A verified passkey assertion, verified at this
   point when given, goes past the throttle and the locks.
2. **The name is looked up**: the lock of scope `account` (same answer and delay as step 1), then the account's state
   and the restriction states (8.4), with a dummy argon2id, always (8.6), wherever the answer would otherwise
   come faster for an account that cannot sign in.
3. The password and the second factor.
4. `sso_only`, only after step 3 succeeded (5.6).

### 8.2 The throttle (always on)

As RP's `login_fail_max` / `login_fail_window_min` (`rp/internal/app/limits.go:26-51,86-92`): at most `max` failed
sign-ins per bucket in `window`, default **10 per 15 minutes**, bounds 1–1000 and 1 minute–1 day.

- **CAPTCHA enabled:** reaching the limit makes the CAPTCHA required for that bucket instead of refusing. A shared
  office NAT gets a CAPTCHA, not a `429`.
- **Siteverify rate (token providers):** a network may also make at most **20 siteverify calls a minute** (and have 2 in flight), so
  junk tokens cannot be sent to the provider for free; past it the attempt is answered `503 busy` without asking the provider. The
  trade-off is the throttle's own: everyone behind one shared address shares the 20 (an office NAT with many people signing in at the
  same minute can use them up, and then gets `busy` for the rest of that minute), and a wrong or junk solve also counts toward the
  throttle. A shared network that needs more must be given its own addresses; the numbers are constants, not settings.
- **CAPTCHA disabled:** reaching the limit refuses the bucket until the window ends. Help text: "Everyone behind the
  same address shares this limit. Turn on the CAPTCHA so that a shared network gets a CAPTCHA instead of a refusal."

### 8.3 The lock (optional, off by default)

As RP (`rp/internal/app/security_policy.go:28-52,368-421`): when on, reaching the throttle's `max` locks the scope's
key for `duration` (default **30 minutes**, 1 minute to **1 week**). The lock refuses even a correct password, except
after a verified passkey. Scopes, with the help text the console shows:

| Scope | Key | Help text |
|---|---|---|
| `ip` | the bucket | "Locks the whole network. Everyone behind a shared address (an office, a carrier) is locked out by one person's mistakes." |
| `ip_account` (default) | the bucket and the account | "Locks the account on that network only. Someone on the same network as the owner can still lock them out there." |
| `account` | the account | "Locks the account everywhere. **Anyone who knows the username can keep the owner locked out**, a denial of service. The owner can still sign in with a passkey; an admin can unlock." |

Locks are never permanent (the bound), a verified passkey goes past them, and *Unlock* clears them.

**A wrong or junk CAPTCHA solve never locks.** With the CAPTCHA on it counts toward the throttle (so it keeps the CAPTCHA required for
that network), but it is not a failed sign-in: the lock of scope `ip` is set from the failed sign-ins only (`failures minus junk solves`
reaching `max`), and the other scopes count names, which a junk solve never touches. Otherwise anyone could lock a shared network by
sending junk solves.

### 8.4 The NIST cap and the 2FA limits

**The NIST cap** (SP 800-63B §5.2.2, at most 100 consecutive failed attempts) is a setting `cap`, default and
**maximum 100**, minimum 10: admins may lower it, never raise it, and never so far that a few typing mistakes
restrict an account. `consecutive_failures` counts every failed password check of the
account across all buckets and is cleared only by a success or *Unlock*. A refusal that never reaches the password
check does not count.

- At `cap − 1` the account is `restricted`: a password check runs only from one of its `good_buckets` or after a
  verified passkey.
- The `cap`th failure, which can therefore only come from a good bucket or with the passkey, makes it
  `passkey_only`: a password check runs only after a verified passkey.

Each step writes `account_restricted`, at the next tick (up to five seconds later, 8.6). **Not built, by choice:** a message to the holder. Notices (5.8, section 11) are the admin actions on an account, and there is no notifier for failures; the account's state shows in *Users* and in the audit log, and the holder who is refused from a network the account does not know is told to use a known network or the passkey. (The earlier text said the holder and the admins are told; this is what the code does.) At most `cap` password guesses per holder
sign-in can be made without the passkey; this is a bounded denial of service, accepted as NIST intends.

**2FA limits** (admin-editable): `totp_failures` (a right password with a wrong code) at most **10 per 24 hours**
(bounds 3–20) stops TOTP for the account (`account_locked`, `code: totp`); a passkey still works; otherwise *Unlock*
and a `password` reset. `passkey_path_failures` (a wrong password after a verified passkey, which goes past the
throttle) at most **10 per hour** (bounds 3–20) refuses the passkey path until the hour passes; it bounds someone who
holds a synced passkey but not the password.

### 8.5 CAPTCHA settings

Matched to PSP (`psp/internal/ports/repos.go:1270-1295`) and RP (`rp/internal/app/captcha_api.go:24-104`):

- **Off until enabled.** Local accounts may run with it off; the throttle and the NIST cap always apply.
- **Providers:** `image` (the default when enabled: self-hosted, no external calls, works where outside services are
  blocked), `turnstile`, `recaptcha` (v2), `hcaptcha`. Switching needs no restart: settings are read per request.
- **Contexts:** sign-in, and opening invite and reset links. There is no self-registration and no forgot-password.
- **Trigger** for sign-in: `always`, or `after_failures` with a threshold (default **3**, 1–100) that fires when
  either the bucket **or** the typed name has that many failures in the throttle window
  (`rp/internal/app/captcha_api.go:99-103`). Links: always, when enabled. In addition, while the CAPTCHA is enabled
  it is always required when the replay set has no room (8.7).
- **Hostname pinned** to the host of `--base-url`; a successful result **with no hostname** is refused (authcore
  skips the pin then; reCAPTCHA needs domain verification on).
- **Errors fail closed**, as in RP (`captcha_api.go:120-138`): `ErrNetwork`, `ErrBadStatus`, `ErrDecodeResponse` and
  timeouts refuse that attempt with a retry. There is no fallback to another provider. At most 32 siteverify calls run
  at once; beyond that, `503 busy`.
- **Outage alert:** a probe (a siteverify call with a dummy token every 30 seconds, in its own slot) counts only its
  own network errors, timeouts and 5xx answers; 5 in a row over at least 2 minutes is an outage, shown to admins as a
  banner and written as `captcha_outage`. Nothing switches automatically: an admin can switch to `image` in the
  console, which takes effect at once.
- **The image CAPTCHA warning**, shown whenever it is selected: "Image CAPTCHAs are read by OCR software and have no
  audio version, so they slow automated guessing only a little and some people cannot solve them. Prefer Turnstile,
  hCaptcha or reCAPTCHA where outside services are allowed." It replaces the earlier deployment flag.
- **Turnstile `action` and `cdata`.** The sealed attempt token (8.7) is the primary binding of a solve to one
  attempt. As an extra check, the sign-in page renders the Turnstile widget with `action: "login"` (or `"link"`)
  and `cdata` set to the attempt's id (its nonce, hex), and the server, after siteverify, requires the returned
  `action` and `cdata` to equal what it expects, as Cloudflare recommends; a mismatch is `captcha_failed` (`reason:
  binding`). This relies on an additive authcore change, made separately, that exposes `Action` and `CData` on
  `Result` (one file per provider is fine). For reCAPTCHA v2 and hCaptcha, which return no `cdata`, the attempt
  token alone binds.
- `remoteIP` passed to `Verify` is the client address by the trusted-proxy rules, unbucketed (`clientip.Addr`).

### 8.6 Counters

| Counter | Kept | Window |
|---|---|---|
| failures per bucket | memory | the throttle window |
| failures per (name, bucket), for every typed name | memory, the **pair table**, keyed by (HMAC(per-start key, name), bucket) | consecutive, cleared on success |
| failures per name, all buckets | memory, the **name table**, keyed by HMAC(name) | the throttle window |
| locks of scope `ip` (by bucket) and `ip_account` (in the pair table) | memory, for every typed name | the lock duration |
| locks of scope `account` for **existing** accounts, `consecutive_failures`, `totp_failures`, `passkey_path_failures` | the account's **cell** in memory (authoritative), flushed to the store at every tick | 8.3, 8.4 |
| locks of scope `account` for names that do **not** exist | memory, the name table | the lock duration |

CAPTCHA triggers read only the memory tables, which treat existing and unknown names alike, so whether a CAPTCHA
appears never says whether a name exists. Bounds: the pair table 100 000 rows, at most 1 000 per bucket; the name
table 50 000 rows, at most 200 new rows per bucket per hour. On overflow the rows with the fewest failures go first,
unlocked rows before locked ones, but **locked rows can be dropped too**, so made-up names locked for days cannot
fill the tables. A name or pair that cannot get a row is treated as over the CAPTCHA threshold and gets the
**throttle only, never a lock**, in both CAPTCHA modes. Existing accounts never depend on a row for an `account`
lock: theirs is in the store. A restart loses the memory locks, which only shortens them.

**Enumeration check.** A lock answer is the same for every name, and the `account`-lock check sits right after an
in-memory lookup, so its timing does not differ. What differs is only durability: an existing account's `account`
lock survives a restart and table pressure, a made-up name's lock may not. To use that, an attacker must lock both
names and then fill the name table (some 250 buckets for an hour at 200 new rows each) or wait for a restart, to
learn whether a username exists. Usernames are not secret here (they are in `auth.roles`), so this residual is
accepted.

**Every name that cannot sign in is hashed, always (owner's decision of 2026-11-28).** An unknown, `invited`, `reset_pending`,
`disabled` or `removed` name, and an account whose `restricted` or `passkey_only` state refuses the attempt, is answered after a real
argon2id run (`deadEnd`) in **the same slot and with the same parameters as a real check**: the slot class of a real check from the same
network (the reserved slot for a known network), against a fixed dummy hash made with the server's parameters. There is no budget, no
sample of durations, no ring of recent service times, no sleep and no estimate of anything: the answer's time is whatever a real check's
is, under whatever load there is, because it is the same work. The first version of this design limited dummy hashes to 60 a minute for
the server and 2 for a bucket and answered past the limit after a sleep drawn from a sample of real runs. Three rounds of review showed
what that costs, and the owner chose to stop emulating:

- **Emulation cannot be sound against load the attacker shapes.** The time of a real check is the wait for a slot plus the hash under
  the CPU and memory contention of the moment, and the attacker's own traffic sets both. Any model of that time (a sample, a ring of recent
  checks, an estimate of the timer's lateness) lags the machine and can be steered: slow request bodies poisoned the ring, a sample taken in
  a quiet minute misjudged a loaded one, and the sleepers' shape differed from a real check's however the draw was made.
- **Refusing the bucket leaks exactly.** The only alternative to a hash or an emulation is a refusal that takes none, and a refusal that
  takes no hash is distinguishable from a check that does, which is the existence of the name.
- **The slots and the throttle already bound the CPU.** At most two general slots and one reserved one run argon2id at any moment, and the
  throttle, the flood ceiling and the CAPTCHA bound how many attempts reach a slot. Hashing every dead end adds no CPU that an attempt
  with a real name did not already add.

The cost is the residual risk of "Hashing capacity under attack" below, which the owner accepted.

**The rule.** *No state may be changed only by dead-end names if that state later changes what any request sees.* A dead end counts in the
memory tables exactly as a wrong password does (the network's row, the pair's, the name's), writes the same aggregated audit events, takes
the same slot and the same writer, and creates nothing that a name that is an account would not: no account state, no username record, no
used-attempt entry, no budget. The test `TestDeadEndsAndWrongPasswordsLeaveTheSameState` holds every counter and set that decides a later
answer equal after unknown-name attempts and after wrong-password attempts.

**Counters are in memory, and refusals do no I/O.** The failure counters of an account (`consecutive_failures`, `totp_failures`,
`passkey_path_failures`, the windows and the `account` lock) are authoritative in a **cell** in memory, one per account and a
shared dummy cell for every name that is not an account, so a refusal does the same bookkeeping for both and touches no file.
A cell has two parts: the **settled** counters (what the last flush wrote) and the **in-flight** places (attempts that reserved and
have not finished); a decision reads their sum, and the restriction state (`restricted`, `passkey_only`) is **derived** from the count
with `StateForCount`, forward only. Lock order is the writer (`wmu`) and then the cell's mutex; the request path takes only the cell's.
A write that must reset the counters (a successful sign-in, an unlock, a reset, setup, disabling, removing, ending sessions, a
successful re-authentication) bumps the account's **epoch** (`CounterEpoch`, `ReauthEpoch`) inside the write, and `apply`, which publishes the new
state and follows it in the cells under the cells' mutex in one step (a request reads the document and the cell under the same mutex, so it never
sees one without the other), zeroes the cell when its epoch is behind, so a counter can neither survive a reset nor be lowered by a
late flush. The **tick** (`Service.Tick`, `DefaultTick` = 5 s, and once more in `Close`) drains the aggregators and the queued
transition events, appends all the interval's audit records in one `RecordBatch` and then writes the store once (`FlushCounters`: absolute values, **always**,
whether or not anything moved, never moving an epoch). More queued events than `pendingCap` are counted and the count is one event of the
next batch (`sign_in_events_dropped`). If either fails, sign-in latches the degraded state of section 10
until a tick succeeds (the probe is the tick; `available()` reads two atomic flags and does no I/O). The transitions
(`account_restricted`, `account_locked`) are queued and written at the tick, so they can be up to one tick late.

**Re-authentication, setup and reset proofs** check a code with `CheckTOTP` (a read of the committed state) and record its step in the
write that succeeds (`errTOTPReplay`, `Setup.ProofStep`, `ErrBadCode`), so a refused attempt writes nothing and a code cannot be used twice.

**What this guarantees, and what it does not.** A name that cannot sign in is answered after one argon2id run in the slot of its class,
then the same answer as a wrong password, so its response time has the distribution of a real check's: the same wait for a slot, the same
hash, the same work around it (the lookups, the reservations, the code check, 8.8). What differs is microseconds of bookkeeping (a real
account's reservation under its lock) against a hash of tens of milliseconds. It does not make the two indistinguishable to an observer who
can take thousands of samples with a better clock than the noise; the bound is "the variance of one argon2id run" (8.8). Three tests assert
it, each in three phases, **quiet; under a concurrent load from many networks that an attacker shapes (eight in flight beside six
measuring workers, on three slots); and quiet right after the load**, with 500 requests per population per phase interleaved in random order
and more workers than slots: an unknown name against a wrong password on a real account, and, under `sso_only`, a non-administrator's right
password against an administrator's right password with a wrong code. In every phase the populations' **medians, not shifted**, must be
within 3% or 0.5 ms, whichever is larger, and their **shapes**, with the location taken out, must differ no more than the baseline's own two
halves differ plus 0.05. One run, no retry. The strict tests cannot run under the race detector, which slows the populations unevenly:
`make test-timing` runs them, in their own CI step on every change to Go code; the `-race` run has light versions (80 per population) that
check what holds in any build: every request hashed exactly once, every `sso_only` refusal the same 403, and the populations of the same
order in all three phases. `TestEveryDeadEndAttemptHashesExactlyOnce` asserts that the number of argon2id runs equals the number of
attempts that reach the hashing step (200 attempts, 200 runs, from one network and from many, at any time).

#### Hashing capacity under attack

With every dead end hashed, an attacker can fill the hashing slots, and that is the residual risk. The numbers (argon2id at 64 MiB, t = 3,
p = 4, which takes roughly 50 to 100 ms in a slot):

- **Capacity:** two general slots (the third is reserved), so roughly **20 to 40 hashes a second** for everyone together.
- **With the CAPTCHA off,** a network that reaches the throttle is refused with no hash, so one network causes at most `max` hashes (10 by
  default) per window (15 minutes): about 0.011 a second. Saturating 20 to 40 a second takes **about 2 000 to 4 000 networks** (IPv4
  addresses, IPv6 /48s), each sending ten attempts in a quarter of an hour.
- **With the image CAPTCHA,** every attempt past the threshold needs a solved CAPTCHA, and a network may hold 30 solves in the solved set at
  a time (5 minutes): 0.1 a second. At about 24 hashes a second that is **about 240 networks**, each with OCR software for the images (the
  console warns that the image provider is weak, 8.5).
- **With a third-party provider,** the solves are paid for: at an order of one to three dollars a thousand, 24 hashes a second is
  about 2 million solves a day, **roughly 2 000 to 6 000 dollars a day**, and the provider bears the abuse detection.

What the attack achieves: while the general slots are full, a new network's sign-in waits in the queue and, after 5 seconds, answers `503
busy` (real users from networks the account does not know, and every dead end alike). What it does not: **the reserved slot still serves
known networks** (an attempt from a network that has had a successful sign-in, whatever name it types) **and re-authentication**, so the people who are signed in and
the usual networks of the account holders keep a hash that a flood cannot take; single sign-on does not use the slots at all, so an
administrator can still get in at `/auth/login?local=1` through the provider; and `rackbook accounts recover` works offline. The test
`TestSaturatedGeneralSlotsAreBusyForNewNetworksAndTheReservedSlotServes` holds the general slots with long hashes and asserts exactly this.

### 8.7 Attempts, sets and capacity (when the CAPTCHA is enabled)

An attempt is a token, not server state:

```
attempt = base64(nonce(16) || bucket || issued || expires || flags || [image answer | passkey challenge]),
          sealed with AES-256-GCM under the attempts subkey
```

It expires after 5 minutes and binds its bucket. authcore's `ImageGenerator` is used as RP uses it, with a
Rackbook `Store` whose `Set` seals the answer into the attempt being minted and whose `Verify` checks the answer
carried in the request's attempt; so there is no image store to evict. Minting is free, so **nothing an attempt costs
the server is held before a CAPTCHA has verified**. Single use is one fact, kept in **one registry** (`spentSet`), each entry kept
until its token expires: a nonce is in it or it is not, whatever took it (a sign-in with no CAPTCHA, an image reservation, a verified
solve, the passkey ceremony of a re-authentication or of a reset proof), so an attempt used on one path cannot be used again on another.
The registry is divided into partitions with per-network quotas, which are accounting only:

- **free** (20 000 entries, 20 per network): uses with no CAPTCHA, and passkey ceremonies on their own. When it has no room for a
  network, the answer is `captcha_required`; filling it only makes everyone solve a CAPTCHA, it never stops a CAPTCHA from being checked.
- **image** (20 000, 10 per network): the reservation made just before an image answer is checked, so a failed image is always recorded
  and one image yields one guess. With no room, the token is refused without checking and a new image is issued.
- **solved**, for attempts whose CAPTCHA verified, so every entry costs a solve: 300 000 entries, 30 per network, in the partitions
  *good* (50 000; networks in the named account's `good_buckets`), *headroom* (30 000; networks holding fewer than 3 solves) and *general*
  (220 000). When the partition a spend needs is full, the spend is refused; nothing is evicted.

A passkey ceremony claims its challenge once through the same registry: the CAPTCHA of the same request, which recorded the attempt, lets
that request claim the ceremony once; anything else is a replay.

Image rendering has a budget of 50 per second and 10 per bucket per minute. **Hashing**: three argon2id slots
(192 MiB peak), one reserved for re-authentication and for attempts from a network that has had a successful sign-in (decided from the
network alone, 8.8); a 5-second queue, then `503
busy`. The CAPTCHA and a passkey assertion are verified before a caller queues.

### 8.8 Uniform answers

Unknown, invited, reset-pending, disabled and removed accounts, and refusals by `restricted` or `passkey_only`, get
exactly the answers an existing account gets, after one argon2id run against a fixed dummy hash, always, in the slot and with the
parameters of a real check (8.6). Refusals taken before the name is looked up (flood, CAPTCHA, throttle, `ip`
and `ip_account` locks), and the `account` lock right after it, take no hash, a fixed delay, and the same answer for
every name. Under `sso_only` every failure is `sso_required` (5.6). The residual is the variance of one argon2id run.

**Every `sso_only` refusal path, and the real work each does before its answer.** Under `sso_only` the timing is not imitated either: the
same work is done, with no state changed (`ProbeTOTP` reads the committed state and checks the code against the account's secret, or a dummy
one when there is no account, and drops the result: no step is stored, no counter moves).

| Case | Work before the `403 sso_required` |
|---|---|
| Unknown, `invited`, `reset_pending`, `disabled`, `removed`, or `restricted` or `passkey_only` without a way in | the throttle's reservation; one dummy argon2id in the slot of its class; `ProbeTOTP` when a code was sent |
| Any account, **wrong password** | the reservation; the argon2id check; `ProbeTOTP` when a code was sent |
| **Non-administrator, right password**, a code sent | the reservation; the argon2id check; `ProbeTOTP` (the code is checked and the result dropped) |
| Non-administrator, right password, no code | the reservation; the argon2id check (there is no code to check, as for an administrator with none) |
| **Administrator, right password, wrong code** | the reservation; the argon2id check; the reservation of a code attempt; `CheckTOTP` (the committed state read, the code against the secret, which fails): the same read and the same check as `ProbeTOTP` |
| Administrator, right password, no code | the reservation; the argon2id check |
| Administrator, right password, the code's limit spent | the reservation; the argon2id check; `ProbeTOTP` |
| **Administrator, right credentials** | the check, the code or the passkey, then the audited write of the sign-in and the session: `200`, not `403` |

The rows in bold are the ones the strict test compares (non-administrator against administrator with a wrong code). What differs between
the first seven rows is microseconds of bookkeeping (a reservation under the account's lock, the reservation of a code attempt): nothing
that load can stretch. The last row differs from all the others by its **status code** (`200` against `403`) and, with it, by the audited
write it makes before answering; the status already says which it is, so there is nothing to hide, and nothing is done to disguise it.
Refusals before the name is looked up take no hash and are the same for every name whether or not `sso_only` is on.

**Non-interference.** The principle behind every row above, stated once. *For requests that differ only in the typed name (and, under
`sso_only`, in the password of a non-administrator), every operation on a shared resource is the same in kind and in number: before the
answer, after it, and at every later tick.* Shared resources are I/O, `fsync`, log lines, locks held across I/O, goroutines, network calls
and background work. Exempt: CPU-only bookkeeping of microseconds, transient allocations, and the **content** of the records the tick writes
(a summary says how many and why, not who). Consequences, each kept by the code and by a test:

- **A refusal does no I/O at all.** No store write, no audit line, no `fsync`, no lock held across one. It counts in memory (8.6) and in
  the network's aggregator, and the tick writes one summary per network with a histogram of reasons (no account, no per-account line).
- **The request path does I/O only for a `2xx` made by that very write, or for a caller that is already authenticated.** The success write
  of a sign-in is its own difference (its status is already `200`); nothing else is written on a request.
- **The tick's cost does not depend on what the interval held.** The store is written every tick, whatever moved; the audit batch is one
  append and one `fsync` for one refusal or for thousands (nothing is written when there was nothing to say, and a refusal is always
  something to say, for a real name or a made-up one alike). `TestTickCostIsFixed`.
- **Before-answer reads take no lock a write holds.** Codes are checked against the committed state under the read lock of the state, which
  a write takes only to swap the state in; the audit log's `Writable()` is an atomic flag; the known-networks set is an atomic map.
- **The one documented exception:** an attempt with the right password and the right code that loses a race (the account was locked,
  restricted or reset between the check and the success write, or the code was just used) is answered `401` after the writer (`errNotLive`,
  `ErrNotCounterOnly`, `errTOTPReplay`). It needs the right password and a valid code, so it is not an oracle for anyone who lacks them.

`TestTraceEquivalenceOverTheScripts` runs each of these twice, with names that are accounts and with names that are not, and compares the whole
trace of operations (the lock, the append, the `fsync`, the head; the number of lines in a batch is record content and is left out): many names
in one bucket; minute, tick and hour boundaries; wrong, junk and missing CAPTCHA answers; throttled and locked refusals; the transitions
(restricted, `passkey_only`, the second factor's limit); and, under `sso_only`, a non-administrator's right and wrong password.
`TestTraceIsTheSameForEveryDeadEndState` holds every state in which a name cannot sign in to the trace of an unknown name, and
`TestTraceIsTheSameForBusyRefusals` does the same with the general slots held. The one-time `settings_problem` of an `sso_only` without a
local administrator is queued for the tick like every other event: a request never writes it (this was found by these tests).
Other tests: `TestRetainedMemoryIsBounded` (10^5 refusals with random names: the throttle's tables, the aggregators, the queue of events and
the cells stay within their bounds), `TestACrashBetweenTicksLosesAtMostOneInterval`, `TestSuccessZeroesTheCountersAndAFlushKeepsThemZero`,
the accounts tests `TestEveryFlushIsAccepted`, `TestUnlockZeroesTheCountersAndAFlushDoesNotBringThemBack` and
`TestUnlockFlushAndFailuresRace`, and `TestTOTPReplayUnderConcurrency` (twelve requests with one right code: one gets through, for the
sign-in, the re-authentication and the proof of a reset). That an offline command refuses while `serve` holds `rackbook.lock` is
`TestAccountsOfflineCommandsNeedTheServerStopped`.

`TestRefusalsDoNoIO` asserts that refusals of every shape leave the meters of the audit log and the store empty, with and without `sso_only`;
`TestTraceDoesNotSayWhichNamesExist` runs the same refusals for names that exist and for names that do not, through two ticks, and compares the
whole trace of operations; `TestNoStepBeforeAnAnswerWaitsForAnAfterAnswerWrite` and `TestTheSecondRequestOfAPairDoesNotDependOnTheFirst`
(a slowed store) stay as regression guards. The paired timing tests of 8.6 are **regression guards too**: they measure a symptom, and what
makes the design sound is that there is nothing to measure, which the I/O tests show directly.

**The slot class is the network's, not the name's.** An attempt takes the reserved slot when its network has had a successful sign-in
(`Store.KnownNetwork`: an atomic map rebuilt whenever a document becomes current (`apply`) from the live accounts' `good_buckets`, at most 10 each, kept 30 days, so a
network drops out when the last account that remembers it forgets it), and it is decided before the name is looked up, so an unknown
name from such a network gets the same class as an account. Otherwise, when the general slots are full, an account on a known network
would be answered and an unknown name from it would get `503 busy`, which shows the account. It changes only on a success, so nothing a
dead end does moves it. What it costs: any name typed from a known network can use the reserved slot (a flood from inside a known
network, such as an office, competes for it with that office's own people, bounded by the throttle), and a network stays "known" for 30
days after its last success whoever signed in from it. Re-authentication keeps the reserved slot through its session.

The set of known networks also **shrinks** on the holder's own authenticated changes: a new password, a changed factor or *Sign out everywhere* keeps only the network the request comes from (4.2, "As built, piece 7"), and an administrator's change clears them as before. 8.8 still holds, because the rule is about requests that differ only in the typed name: the set is changed only by an authenticated request of an account that exists (a success adds, the holder's own change or an administrator's removes), never by anything a typed name does at the sign-in, so before an answer and at every tick the same operations are done for a name that is an account and one that is not, and the class of a hash is still decided from the network alone. What changes is which networks are known, which the holder's own request decides, not what an unauthenticated attacker can observe or cause.

**Parameters.** A real check verifies with the parameters its stored hash carries; the dummy hash is made with the current ones. They are
the same for every account that has signed in since the parameters were last changed, because a successful sign-in rehashes. The remaining
window is after a change of parameters, until each user next signs in: an account that is due a rehash takes the time of its old
parameters, and an unknown name does not. Changing the parameters is a release, and the window is the time until the people of the
deployment have signed in once; nothing else in this design depends on it.

### 8.9 What the holder of a local account can count on

For a holder who has their password and second factor, and whose password nobody else knows:

- **With a passkey**, in every configuration: they can sign in from any network. A verified passkey goes past the
  throttle and every lock scope, and the passkey path survives `restricted` and `passkey_only`. What can stop them:
  a flood above the flood ceiling from inside their own bucket, a CAPTCHA provider outage while a CAPTCHA is needed,
  the audit log failing.
- **With TOTP only**, it depends on the settings:

| Settings | From a known network | From a new network |
|---|---|---|
| CAPTCHA on, lock off (recommended) | always, one CAPTCHA per attempt at most | yes, unless the account is `restricted` (then a known network or Unlock), the provider is out, or someone keeps the *general* and *headroom* partitions full (about 250 000 verified solves every 5 minutes; with a token provider roughly $70 000–220 000 a day; with the **image** provider much cheaper, which is why the console warns) |
| CAPTCHA off, lock off | yes, unless someone on the same network exhausts the throttle (wait for the window) | unaffected by others apart from the bucket's own throttle; plus the NIST cap |
| lock `ip_account` | as above, plus: a neighbour on the same network can lock them there for the lock duration | unaffected by others |
| lock `ip` | a neighbour can lock the whole network | unaffected by others |
| lock `account` | **anyone who knows the username can lock them out everywhere** for the duration | the same |

In every case an admin *Unlock* clears the account's locks and counters at once.

---

## 9. The Sign-in & security page

### 9.1 Layout

An admin page with tabs, as PSP (`psp/web-react/src/views/admin/SettingsView.tsx:576-693`, Security; `:2421+`, SSO)
and RP (`rp/web/src/pages/manage/SecurityPage.tsx`, `SSOPage.tsx`):

- **Security**: login mode and `sso_only` (with the local-admin guard and its message); local accounts (available or
  not, and why; passwordless; password minimum length; invite, reset and re-authentication windows); CAPTCHA
  (enabled, provider, site key, secret, contexts, trigger and threshold, the image warning, the outage banner);
  throttle; lock (enabled, duration, scope with its help text); the NIST cap and the 2FA limits; and **AI clients
  (MCP)**, the switch that commits admins' MCP changes directly
  (not those of API tokens, which keep their own write mode).
- **SSO**: the OIDC provider (9.3), its test sign-in, and trusted outside issuers (2.3). SAML is out of scope;
  Rackbook has no SAML support, and this page does not pretend otherwise.

Saving any tab is a sensitive action (re-authentication) and shows a diff of `rackbook.yml` before committing, as
the phase 2a role editor does.

### 9.2 Where each setting lives

Non-secret settings are `auth.*` keys in `rackbook.yml`, saved by the console as commits through `yamledit`
(comments and layout kept), applied at once after the commit, and on every pull. Code enforces the bounds, so a
hand edit outside them is refused like any invalid config.

```yaml
auth:
  login:
    mode: dual                 # dual | sso_first | sso_redirect | local_only
    sso_only: false
  local:
    passwordless: off          # off | synced | device_bound
    password_min_length: 12    # 12..64
    invite_ttl: 72h            # 1h..14d
    reset_ttl: 24h             # 1h..7d
    reauth_window: 10m         # 1m..1h
  captcha:
    enabled: false
    provider: image            # image | turnstile | recaptcha | hcaptcha
    site_key: ""
    login: true
    links: true
    trigger: after_failures    # always | after_failures
    threshold: 3               # 1..100
  throttle: {max: 10, window: 15m}            # 1..1000, 1m..24h
  lock: {enabled: false, duration: 30m, scope: ip_account}   # 1m..7d; ip | ip_account | account
  nist_cap: 100                # 10..100
  twofa_limits: {totp_per_day: 10, passkey_path_per_hour: 10}   # 3..20 each
  oidc: {issuer: …, client_id: …, scopes: […], identity_claim: …, name_claim: …, label: …, allowed_tenants: […]}
  mcp:
    trusted_issuers: […]       # shown, not edited
    direct_push:               # the console's switch is this one entry; other entries are edited by hand
      - {roles: [admin], collections: ["*"]}
```

Constants, not settings: argon2id parameters, TOTP parameters, the flood ceiling, the set and table sizes, the
hashing slots, the image budget, the probe.

### 9.3 Secrets

The CAPTCHA secret and the OIDC client secret are stored in `secrets.enc` (4.1), never in Git and never returned:
the API answers `has_captcha_secret` / `has_oidc_client_secret`, and the console shows "configured — *Change*".

**Empty means keep.** A blank secret field on save keeps the stored value; removing it takes the explicit *Clear*
button, which sends `{"clear": ["captcha_secret"]}`. This is PSP's rule
(`psp/internal/transport/http/handler/admin_settings.go:223-226,690-696`). RP differs: an absent field keeps and an
explicit empty string clears (`rp/internal/app/sso_admin.go:96-113,178-189`). Rackbook uses PSP's rule everywhere,
because a form that sends every field cannot then clear a secret by accident.

- A token provider cannot be saved as enabled without a secret (stored or new), as PSP refuses it
  (`admin_settings.go:753-760`).
- **The environment wins.** If `RACKBOOK_CAPTCHA_SECRET` or `RACKBOOK_OIDC_CLIENT_SECRET` is set, it is used, and
  the console shows "set by the deployment" without *Change* or *Clear*.
- Without the state key, secrets can come only from the environment.

**The OIDC client secret is bound to its provider.** A client secret is a credential for one client at one issuer;
sent anywhere else, it is leaked. So:

- **Stored in the console:** `secrets.enc` keeps it together with the `(issuer, client_id)` it was entered for.
  Changing either in the console clears it, and the form cannot be saved until a new secret is entered in the same
  save. When `rackbook.yml` changes by a push and its issuer or client id no longer match the binding, the server
  **does not use** the stored secret (no token request is ever sent with it), treats SSO as not configured (2.1),
  shows admins a banner ("the SSO client secret belongs to another provider; enter it again"), and writes
  `settings_problem` (`code: oidc_secret_binding`).
- **From the environment:** `RACKBOOK_OIDC_CLIENT_SECRET` requires the pins `RACKBOOK_OIDC_ISSUER` and
  `RACKBOOK_OIDC_CLIENT_ID`. The server refuses to start if `rackbook.yml`'s issuer or client id differ from them;
  a pulled config that differs is refused like any invalid config (the last good one stays, and admins see a
  banner); and the console shows issuer and client id as "pinned by the deployment", not editable. This changes
  existing deployments that set only the secret: the release notes, and the start-up error, say which two values to
  add.
- **Rollout for this deployment.** Production sets only `RACKBOOK_OIDC_CLIENT_SECRET`, in
  `/etc/rackbook/rackbook.env`. The infra change that bumps the image to the version with this rule must, in the same
  change, add `RACKBOOK_OIDC_ISSUER` and `RACKBOOK_OIDC_CLIENT_ID` to that file, with the values of
  `rackbook_infra_oidc_issuer` and `rackbook_infra_oidc_client_id`; and the version assert in
  `roles/rackbook/tasks/main.yml` should fail early, before the restart, when they are missing. This is guidance for
  that infra change; this design does not edit the infra repository. The release notes say the same for other
  deployments.
- The CAPTCHA secret needs no such binding: a CAPTCHA secret sent to the wrong provider is refused there and
  grants nothing, and the provider is chosen from a fixed list of endpoints.

Setting or clearing a secret writes `settings_secret_set` or `settings_secret_cleared` (the name only).

### 9.4 Which OIDC fields the console edits, and the risk

**Editable** (in `rackbook.yml`, as today): issuer, client id, scopes, identity claim and mode, name claim, button
label, allowed tenants; the client secret (in `secrets.enc`). **Deployment only**: everything `/infra` pins
(`--infra-oidc-*`, `--infra-admins`) and `--base-url` (the redirect URI and relying-party ID).

The risk: an admin can point SSO at a provider they control and sign in as anyone an SSO entry in `auth.roles`
matches. As a way to gain access that is no new power, since an admin can already edit `auth.roles` (and anyone with
push access already can edit `auth.oidc`). What would be new is **leaking the client secret** to the other provider;
the binding above prevents that: the stored secret is cleared on any change of issuer or client id and never sent to
an issuer it was not entered for, and an environment secret pins both values. The console makes the change visible:
saving the issuer, client id or identity claim needs re-authentication, shows a warning ("everyone signed in through
SSO will be signed out; roles matched by SSO entries will follow the new provider"), commits, writes
`settings_changed` with `area: sso`, and ends every SSO session through the settings generation in the cookie
(section 6). `/infra` is unaffected: it compares sessions with its own pinned issuer, client, claim and
tenant, so a repointed provider's sessions never reach it. The **Test sign-in** button runs a sign-in against the
unsaved settings first, so a broken provider is caught before saving; local admins remain the way back.

---

## 10. Audit events

```go
// RecordSync appends e and fsyncs it. It returns the seq it got, or an error,
// including when the log is in its failed state. It never drops an event silently.
func (l *Log) RecordSync(e Event) (seq int64, err error)
```

Every account change, every secret change and every local `login` and `reauth` use `RecordSync` and **fail closed**
with `503 audit_unavailable` ("Sign-in is unavailable: the server cannot write its audit log. An administrator must
check the server"; the admin banner; account and settings actions disabled with that reason). `logout` and refusals
use `Record`. SSO sign-ins keep their existing events.

All events are in the chain, area `audit`. `method` is `local`, `oidc` or `cli` (with `detail:
["operator:<text>"]`). `addr` is kept as `--audit-addr` says (`full` in this deployment, which still keeps an IPv6
client as its /64). Passwords, codes, tokens, CAPTCHA answers, secrets and typed unknown usernames are never
recorded. New field **`target`**: the account acted on when that is not the actor. Every account change carries
`detail: ["change:<id>"]`.

| Event | `identity` | Other fields |
|---|---|---|
| `login` | the account | `role`, `addr`, `detail: ["factor:totp"]`, `["factor:passkey"]` or `["factor:passkey", "passwordless"]` |
| `login_refused` | empty for a refusal of the local sign-in, which is only ever a `code: summary` per network and tick (no account, no name); the account for the refusals of the sign-in flow itself (`no_role`, `session_too_large`, `invite_*`, `code: reauth`) | `addr`; `reason`: `unknown_account`, `bad_credentials`, `sso_required`, `throttled`, `locked`, `restricted`, `totp_locked`, `passkey_path_limit`, `disabled`, `not_set_up`, `reset_pending`, `no_role`, `quota`, `busy` (hashing slots or siteverify full), `invite_invalid`, `invite_expired`, `invite_claimed`; `code: reauth`; `code: summary` for an aggregate |
| `captcha_failed` | empty: only `code: summary` per network and tick | `addr`; `reason`: `wrong_answer`, `rejected`, `hostname_mismatch`, `hostname_missing`, `binding`, `expired`, `unavailable`; `detail`: provider error codes; `code: summary` |
| `captcha_outage` | none | `code`: `start` or `end` |
| `logout`, `reauth` | the account | `addr` |
| `account_restricted` | the account | `code`: `restricted` or `passkey_only`; `detail: ["failures:<n>"]` |
| `account_locked` | the account | `code`: `totp` or `account` (a lock of scope `account`); `detail` |
| `sign_in_degraded` | none | `code`: `start` (a tick could not write the log or the store), `end` (a tick wrote both; queued, so written by the next one) |
| `sign_in_events_dropped` | none | `detail: ["count:<n>"]`: events that did not fit the queue of the tick |
| `account_unlocked` | the admin | `target` |
| `account_invited`, `account_invite_revoked` | the admin | `target`, `detail: ["expires:<time>"]` |
| `account_link_opened` | the account | `addr`, `code`: `invite` or `reset` |
| `account_setup_completed` | the account | `addr`, `code`: `invite` or `reset`, `detail: ["factor:…", "scope:…"]` |
| `account_reset_issued` | the admin | `target`, `code`: `password`, `second_factor`, `all`; `detail: ["expires:<time>", "tokens:<names>", "grants:<ids>"]` |
| `password_changed`, `factor_added`, `factor_removed`, `factor_renamed` | the account | `addr`; factors: `code`, `detail: ["name:…", "credential:<id>"]` (a rename has the credential only) |
| `account_notices_seen` | the account | `addr`: the holder was shown an administrator's actions on the account (7: `notices`) |
| `sessions_ended` | the account, or the admin/CLI with `target` | `reason`: `self`, `reauth_failed`, `admin`, `cli`; `detail: ["tokens:<names>", "grants:<ids>"]` |
| `account_disabled`, `account_enabled`, `account_removed` | the admin | `target`; disable and remove list revocations |
| `settings_changed` | the admin, or none with `because: config` for a change that arrived by a pull | `area`: `security`, `captcha`, `lockout`, `sso`, `mcp`, `trusted_issuers`; `detail`: the keys changed (names, and old → new for non-secret values); the commit is its own `commit` line |
| `settings_secret_set`, `settings_secret_cleared` | the admin | `detail: ["name:captcha_secret"]` or `oidc_client_secret`; a clear caused by an issuer or client id change says `because: binding` |
| `settings_problem` | none | `code`: `oidc_secret_binding`, `oidc_pin_mismatch`, `sso_only_without_local_admin`; shown as an admin banner until resolved |
| `account_store_checkpoint`, `account_store_problem`, `account_store_restored`, `account_store_rekeyed` | none | as in 4.3–4.7 |

**Aggregates.** Refusals are never written one by one. Per network and tick interval, `login_refused` and `captcha_failed` are each
written once as an event with `code: summary` and `detail: ["count:<n>", "reasons:a=<n>,b=<n>", "from:…", "to:…"]`: a histogram of
reasons and nothing about accounts or names (8.8, Non-interference). Beyond 100 networks in one interval the rest fold into one summary
without `addr`. `account_restricted` and `account_locked` are written at the tick after the transition. The interval's records are
appended in one batch.

---

## 11. Deployment, the CLI, and MCP

### 11.1 Flags

| Flag / variable | Meaning |
|---|---|
| `--auth login` (alias `oidc`) | the built-in login: SSO and/or local accounts |
| `--state-dir` | required for local accounts and console-set secrets |
| `RACKBOOK_STATE_KEY` / `--state-key-file` | the state key (4.1); without it, SSO only |
| `RACKBOOK_SESSION_KEY` / `--session-key-file`, `--base-url` | as today |
| `RACKBOOK_CAPTCHA_SECRET` | optional; overrides the console (9.3) |
| `RACKBOOK_OIDC_CLIENT_SECRET` with `RACKBOOK_OIDC_ISSUER` and `RACKBOOK_OIDC_CLIENT_ID` | optional; overrides the console and pins the issuer and client id (9.3) |
| `--infra-*` | as today; never console settings |

Everything else is in the console. There are no CAPTCHA flags and no `--captcha-image-weak-ok`; the console warning
replaces it.

### 11.2 Recovery CLI

PSP has `reset-admin-password` (`psp/cmd/reset-admin-password/main.go:1-20`, which rewrites the hash in the database
and wants the panel stopped) and RP has `report-portal adduser <username> <password> [admin]`
(`rp/cmd/report-portal/main.go:59-72`). Rackbook's equivalent is `rackbook accounts`, with two differences: it works
against the **running** server over an authenticated, encrypted channel, and it never takes a password on the command
line (where other users can read it in the process list); it prints a one-time link instead.

| Command | What |
|---|---|
| `recover <username> [--grant-admin]` | the lockout fallback: creates the local account if it does not exist (an invite) or issues a *full reset* if it does, and prints the link. `--grant-admin` (online only) also commits `local:<username>` to `auth.roles.admin`; offline it prints the line to add |
| `list` | usernames, state, factors, counters, locks, evidence files, pending revocations, role |
| `invite`, `reset --scope …`, `reset --all`, `unlock`, `disable`, `enable`, `end-sessions` | as in the console |
| `rekey`, `accept-restore`, `discard-store` | offline only (4.4, 4.7) |

Every command needs the state key, writes its audit event with `method: cli` and `operator:<text>` from `--operator`,
and prints links to the operator's terminal only.

### 11.3 The admin channel, the same on Linux, macOS and Windows

With the server running, commands go over a local channel: a Unix socket `<state-dir>/admin.sock` (mode 0600) on
Linux and macOS, and a named pipe `\\.\pipe\rackbook-<first 16 hex of SHA-256 of the state dir's absolute path>` on
Windows, created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and a security descriptor that grants access only to the
server's account and Administrators. If a pipe of that name already exists, the server refuses to start ("another
process holds the admin pipe"), so nothing else can stand in for the server's end. The
OS permission is defence in depth; **access is by possession of the state key**, with the identical protocol on all
three:

1. The client sends a 32-byte nonce `Nc`.
2. The server answers a nonce `Ns` and `HMAC(k_channel, "server" || Nc || Ns)`, which the client checks before
   sending anything.
3. Both derive `k_session = HKDF-SHA256(k_channel, salt = Nc || Ns, info = "rackbook admin session v1")`; every
   request and answer is sealed with AES-256-GCM under it, with a counter in the nonce and the direction in the
   additional data; the first request that opens correctly proves the client holds the key.

A caller without the key, such as a sidecar under the same account relaying the connection, can neither read nor
forge anything, and links never cross the channel in clear. With the server stopped, commands take the state dir's
lock and work on the files directly; the behaviour and output are the same.

### 11.4 MCP and API tokens

Unchanged in how they work. A local account's tokens and grants follow its role and are revoked with it (5.11). No
MCP tool manages accounts or settings; those endpoints refuse tokens.

---

## 12. Console screens

Each ships with a demo in three languages before merge.

- **Sign in** (its own page, section 6), shaped by `login_mode`: *dual* shows the password form and *Sign in with
  <label>*; *sso_first* shows the SSO button with "Use a local account" behind a click; *sso_redirect* goes straight
  to the provider (with `?local=1` showing the form for admins, the break-glass path); *local_only* shows the form.
  The local form asks for username, password and the second factor together: a 6-digit code, or *Use a passkey
  instead*. The CAPTCHA appears in place when required (the image with *New image*, or the provider's widget), as RP's
  `CaptchaField` (`rp/web/src/components/CaptchaField.tsx`) and PSP's `LoginView.tsx` do. Messages: "Username,
  password or code is wrong", "Use your organisation's sign-in" (`sso_only`), "Too many attempts, try later", "Please
  confirm you are a person", "The CAPTCHA did not work, try again", "Try again shortly", "Sign-in is unavailable".
- **Set up your account** (invite and reset links): *Continue* first (with the CAPTCHA if enabled), then what the link
  calls for.
- **Re-authenticate**: a local account gets the one-step form; an SSO identity is sent through the provider.
- **My account**: for local accounts, password, factors, *Sign out everywhere*, last sign-in, warnings and notices; for
  SSO identities, identity, role and sessions.
- **Users** (admin): local accounts with state (invited, link held, active, restricted, passkey only, TOTP locked,
  locked, reset pending, disabled), factors, last sign-in, pending revocations, evidence files; the actions of section
  5; SSO identities seen, with their role.
- **Sign-in & security** (admin): section 9. Each control has its help text, including the lock scopes' warnings, the
  image CAPTCHA warning and the NAT note on the throttle.
- **Users → Roles** (phase 2a): section 7.

---

## 13. Pieces (one PR each)

1. **Passkey sign-in for SSO identities removed.** The OIDC-alternative passkey endpoints and `.rackbook/passkeys.yml`
   reading go; `auth.passkeys` with SSO is ignored with a warning. Passkey code is kept for local accounts.
2. **Audit and state foundations:** `RecordSync`; the retention pin and checkpoint; the state key, `LoadKey`, subkeys;
   the account store with its single writer and start sequence; `secrets.enc`; the three username records; argon2id
   with slots; password rules; TOTP. Offline `rackbook accounts rekey | accept-restore | discard-store | list`.
3. **Local identity and roles:** `--auth login`, method `local` in the codec with the per-account MAC key, `local:`
   entries, `policyRole` on all three paths, token creator method, the `target` audit field. **Built (2026-11-28): see
   "As built, piece 3".**
4. **Local sign-in and setup:** the separate pages with their CSP (`securityHeaders` per path); the one-step sign-in;
   `login_mode` and `sso_only` with the local-admin guard; the throttle, locks, NIST cap and 2FA limits;
   `clientip.Bucket` and `clientip.Addr`; the counter tables; aggregated events; the admin channel (socket and named
   pipe) and the online CLI including `recover`. **Built (2026-11-28): see "As built, piece 4".**
5. **CAPTCHA:** authcore's `TokenVerifier` and `ImageGenerator` as RP uses them, with the sealing `Store`; attempt
   tokens, the replay and solved sets, budgets, the hostname rule, concurrency, the outage probe. authcore/captcha
   first brought `github.com/mojocn/base64Captcha` and its image libraries into `go.sum`; with authcore#44 it does not (see "As built,
   piece 5"). **Built (2026-11-28): see "As built, piece 5".**
6. **The Sign-in & security page:** the Security and SSO tabs, `yamledit` commits with diff preview, secrets with
   `has_*` and *Change*/*Clear*, the environment override, the OIDC test sign-in, `settings_changed`. **Built (2026-11-29): see
   "As built, piece 6".**
7. **My account, re-authentication and Users administration**, with revocation and `pending_revocations`. **Built (2026-12-06): see
   "As built, piece 7".**

Piece 1 can ship on its own. The others are in order; piece 6 needs phase 2a's `yamledit` commit path.

### As built, piece 2 (2026-11-28): audit and state foundations

**Built.** `audit.Log.RecordSync` (and `RecordSyncMonth`, which also returns the month of the file the line went into),
`EachEvent`, the `target` field of `Event`, and `Options.Pin`, the retention pin (`audit.RetentionPin`); `internal/statekey`
(`LoadKey`, the five subkeys, the encrypted file format with its header as AAD, the key id); `internal/accounts`: the account
store (one writer, audit first, the start sequence of 4.3, the gap rules of 4.4), `secrets.enc` with write-only secrets and
the OIDC binding, the three username records, argon2id with three slots (one reserved), the password rules, TOTP,
the checkpoint (4.6) and the offline commands `rackbook accounts list | rekey | accept-restore | discard-store`. Nothing is
reachable from HTTP: `rackbook serve` neither takes `--state-key-file` nor reads `RACKBOOK_STATE_KEY`. Not built here: sign-in,
sessions, the `local` method, pages, the CAPTCHA, the throttle, the counter tables,
and the online admin channel with `recover`, `invite`, `reset`, `unlock`, `disable`, `enable` and `end-sessions` (piece 4).

**Where it differs from, or fills in, the text above:**

- **`target`** (listed under piece 3) is added to `audit.Event` now: the start reads the `target` of every `account_invited` event
  (4.5) and accept-restore names accounts by it. It is the account as `local:<username>`; a bare username is accepted too.
- **Secrets have their own change ids.** `secrets.enc` runs the same sequence with its own marker, `detail: ["secrets_change:<id>"]`,
  so each document finds its own last change event. Its events are `settings_secret_set`, `settings_secret_cleared` (with
  `cause: binding` when a changed issuer or client id cleared the OIDC secret) and the shared `account_store_*` ones. Both documents
  pin the retention; the older month wins.
- **The pin exists before the log is open.** Retention runs when the audit log opens, so `accounts.NewPin` reads the audit month
  of both files first (it decrypts them) and is passed to `audit.Open`. A file that exists but cannot be read (a wrong or missing
  key) pins `0000-00`, which holds every month, so a start with the wrong key deletes nothing. A prune that the pin held back calls
  the checkpoint; before the stores are open it is remembered and written when they open. `Store.Counter` writes a checkpoint first
  at the first write in a month later than the store's.
- **Extra refusals in the writer** (4.5): a change may not delete an account, replace an account by another under the same name (each
  account has an immutable random `id`), or bring a `removed` tombstone back, and a new name that is in any username record is
  refused with `ErrUsernameUsed`. After a write fails once its audit event is recorded the writer refuses all further writes until a
  restart (`ErrStoreFailed`): continuing would build on a state that lacks the audited change.
- **Start, beyond the text.** The event at the store's `audit_seq` must be the store's own change event, otherwise the log was rolled
  back or edited (`audit_truncated`). `accounts.enc.next` that decrypts under the loaded key and names `E` is accepted even when
  `accounts.enc` itself does not (an interrupted `rekey`); `usernames.next` is promoted the same way. A missing store with no change
  event in the log is created empty, as written; with change events it stops (`missing`).
- **`rekey`** re-encrypts both documents and `usernames` in one audit event (`account_store_rekeyed`, with the key ids, never key
  material). The `.pending` files stay under the old key, the `.next` files are under the new one, so a crash is undone by the old key
  until the new files are complete and finished by the new key after that. `--generate` makes the new key file (mode 0600, never printed).
- **`accept-restore`** prints the plan and asks for confirmation (`--yes` skips it). Disabled and removed accounts keep their state (they
  cannot sign in), but lose their credentials like the others; an account that is reset has `pending: {kind: reset, scope: all}`
  with **no link issued yet**, which the online `recover` of piece 4 issues. OAuth grants listed by a gap event are revoked directly
  in `oauth-grants.json`; API token names cannot be (that is a commit to the data repository, piece 7), so they are written as
  `pending_revocations` and printed. For `secrets.enc`, the secrets named by `settings_secret_*` events after the backup are cleared
  (so a clear is never undone), and when the log cannot be trusted every secret is cleared; the operator enters them again. The
  evidence files are moved to `accounts/evidence-<time>/`, kept and out of the Users view. `--accept-audit-truncation` and
  `--reset-all-accounts` are flags of this command, and each only accepts its own case.
- **`discard-store`** acts only on a store that no key opens or that is missing; a store that opens, or a gap, is refused. The old files
  go to `accounts/discarded-<time>/` (kept), and the list of usernames is shown and confirmed before it is MACed again.
- **`list`** reads without recovering anything and without the lock, so it works while the server runs; it has no role column (roles
  come with piece 3) and prints no hash, secret or token. The offline commands refuse a key file inside `--state-dir`, and check
  the state key against the session key when `--session-key-file` or `RACKBOOK_SESSION_KEY` is given.
- **The common-password list is a small deny list.** `internal/accounts/commonpasswords.txt` holds about 270 entries of 12 characters
  or more (shorter ones are refused for their length first) and is read with `go:embed`. The 100 000-entry list the first design asked
  for is **not** to be added: see the decision of 2026-11-28 in section 15. Strength rules (4.2) replace it.
- **"Contains the username or the host name"** applies to names of three characters or more: a one- or two-letter username
  would otherwise be found in nearly every password.
- **TOTP**: `Store.CheckTOTP` verifies a code against the committed state and returns its step, which the caller's own write records as `last_step`
  and refuses when it is not newer (`errTOTPReplay`, `ErrBadCode`), so one code passes once, also across restarts. (Before the round of
  2026-11-28 `UseTOTP` wrote it in a counter write of its own; it was removed.) A wrong, malformed, replayed or unknown-account code all give `ErrBadCode`.
- **argon2id** runs in `Hasher` with three slots (two general, one reserved for `ClassPriority`) and a 5-second queue; the parameters
  are the constants of 4.2 and `NeedsRehash` compares a stored hash with them. The verifier refuses stored parameters beyond sane
  bounds. Nothing calls it yet.
- **Review fixes (2026-11-28).**
  - *Gap and untrusted-log recovery.* `accept-restore` re-applies the store-level events in a gap in order: an earlier
    `account_store_restored`, or an `account_store_problem` with `audit_truncated`, `month_pruned` or `discarded`, resets every account.
    When the log cannot be trusted (`audit_truncated`, `month_pruned`, or such an earlier event) it also re-applies every
    restrictive event that is still readable after the store's seq, resets every account, revokes every OAuth grant in
    `oauth-grants.json`, and writes the names of every API token as pending revocations of every account when `--repo` (a clone of the data repository) lets it
    list them (otherwise it says to revoke them by hand). Everything is printed. Resetting a disabled account clears its pending link.
  - *Change events* are recognised by their names (`accountChangeEvents`, `secretsChangeEvents`) and the document's marker; a
    `change:` detail on any other event counts for nothing, and the writer refuses an event name outside its set.
  - *Pending files.* An older audited `.pending` is set aside as evidence (4.3 step 5); only one that no retained event names is deleted.
  - *Temporary files* are created with `O_EXCL` and mode 0600 after the old one (a symlink included) is removed; start removes every
    `.tmp` of the accounts directory, `secrets.enc.*.tmp` and `oauth-grants.json.tmp`, links included.
  - *Counters.* `Store.Counter` may change only counter fields (4.2) and the restriction states they drive; anything else is `ErrNotCounterOnly`.
  - *Retention pin.* A store file that is missing while the log has its change events, or that cannot be read (no key, wrong key), pins the
    oldest month with a change event of that document. `rackbook serve` has no key yet and builds the pin that way before it opens the log, so
    `--audit-retention-months` never deletes a month from the oldest account-store change on while files exist; this is the choice made for the
    time before serve reads the key, and piece 3 or 4 replaces it with the exact month. The pin outranks the "unfinished delete" of `head.json`.
    A hold that happened before the stores opened is remembered for each store, and each writes its own checkpoint.
  - *Audit durability.* If the line is written and fsynced but closing the file or the fsync of the directory of a new month file fails (there is none on Windows), the line
    keeps its seq (the next append never reuses it) and `RecordSync` returns `ErrNotDurable`; the account writer then stops and leaves `.pending`
    for the next start to finish.
  - *Cipher.* XChaCha20-Poly1305 with a random 192-bit nonce replaces AES-256-GCM with 96 bits, because the store is rewritten at every counter and
    a random 96-bit nonce has a bound near 2^32 messages per key. Nothing was deployed, so no migration is needed. Keys are zeroed when a command ends.
  - *Passwords.* Stored hashes are refused as corrupt beyond one slot's memory (64 MiB), 6 passes and 8 lanes. The minimum length counts the smaller of
    the typed and the NFKC-folded length (U+FDFA is one character, not eighteen), the maximum the larger.
  - *Common-password list.* Superseded: the guard test and the 10 000-entry floor were removed (section 15).
  - *discard-store* shows the key id it tried and the one each file was encrypted under, and refuses unless `--key-is-lost` says that key is lost.
  - *rekey --generate* writes the key file through a temporary file, fsyncs it, links it into place and fsyncs the directory (not possible on Windows, where the file's fsync is all there is) before anything is
    re-encrypted; a failure leaves nothing behind. A key file that is a symlink into the state directory is refused.
  - *wrong_key* messages say which key id each file needs.
  - *Second review.* For `secrets.enc`, `accept-restore` clears every secret when the log cannot be trusted, and also when the retained log holds,
    after the backup's seq, an `account_store_restored` or an `account_store_problem` (`audit_truncated`, `month_pruned`, `discarded`) whatever its
    marker, so an older `secrets.enc` put back later never brings back what an earlier reset cleared. `--repo` is an error, not a silent
    omission, when it is missing, is not a Git checkout or has no `.rackbook/tokens.yml`. A counter write may not lower `last_step`, and may
    not leave `restricted` or `passkey_only`, lower `consecutive_failures` or remove a running lock unless `last_login` advanced in the same write
    (an expired lock may be dropped); otherwise it needs the audited path. "Advanced" means the write carries a `login` event for that account
    (appended with `RecordSync` in the same write) and a `last_login` that moved forward and is not after the store's clock; the same
    proof is needed to lower `totp_failures`, `passkey_path_failures` (24 hours and 1 hour windows) and `reauth_failures`, or to move their windows,
    while a window is running. The plan names the event that made accept-restore clear every secret, and `--repo` prints the commit the clone is at
    with the reminder to pull first. If the audit line is written but `ErrNotDurable` comes back, the change may still complete at the next start.
- **New dependency:** none. `golang.org/x/crypto` (argon2) moved from indirect to direct in `go.mod`; `crypto/hkdf` is the standard
  library, and `golang.org/x/text` (`norm`, `cases`) was already a direct dependency.

### As built, piece 3 (2026-11-28): local identity and roles

**Built.**

- **`--auth login`** (alias `oidc`; `auth.ParseMode`, both are the one internal mode) with `--state-key-file` / `RACKBOOK_STATE_KEY`.
  `serve` reads the state key (`statekey.LoadKey`) before it opens anything, builds the retention pin with it (the exact month of each
  store, as 4.6 asks; with no key the pin stays conservative as in piece 2), opens the audit log, then opens the account store with the
  start sequence of 4.3. A refusal stops the server with the code, the message and the offline command that applies. Refused as well: a
  state key without `--state-dir`, a key file inside the state directory, a state key equal to the session key, and a state directory
  that holds `accounts/accounts.enc` or `secrets.enc` while no key is given (starting without it would leave the accounts unreadable and
  their `local:` roles silent). With no state key there are no local accounts; with no `auth.oidc` and no state key `serve` says neither
  is available and does not start. The login service starts without SSO (`sso` false: no provider, `/auth/oidc/*` is `404 sso_off`,
  `/auth/config` says `oidc: false`), and `RACKBOOK_OIDC_CLIENT_SECRET` is needed only when `auth.oidc` is configured. YAML `auth.mode`
  is unchanged (`none`, `cloudflare-access`, `oidc`); only the flag has the name `login`.
- **Method `local` in the codec.** `session` has `sid`, `aat` and `fac`; the cookie is signed with
  `HKDF-SHA256(ikm = session key, salt = account.session_secret, info = "rackbook.session.local.v1" || sid)` and its own MAC label. `open`
  looks at the claimed method of the unverified payload only to choose the key: a payload that says `local` is checked with its account's
  key alone and one that says anything else with the session key alone. The account must be live (`active`, `restricted`, `passkey_only`)
  and have the payload's `sid`, otherwise the cookie is refused and cleared. Without a store of local accounts no local session is valid.
  The store gives it `LiveSession(username)` (sid and a copy of the secret); `accounts.Account.Live` is the one definition of the live states.
- **No route issues a local session.** `Service.issue` refuses the method, the sealing path is reached only with the account's current
  `sid`, and the tests' helper (`internal/login/local_harness_test.go`) stands in for the sign-in of piece 4. `TestNoRouteIssuesALocalSession`
  walks every route of the API mux (`api.RoutePatterns`) with three kinds of body, as nobody, as an SSO administrator and as a local
  administrator, and fails if any answer sets a session cookie that opens as method `local`.
- **`local:` entries** (`internal/roles`): `local:<username>` and `local:*`; the username is validated by the rule of 5.1 (`roles.ValidLocalUsername`,
  held equal to `accounts.ValidUsername` by a test), folded like every entry. They match only method `local` (`*` and `*@domain` never
  reach a local identity, and no other method matches a `local:` entry). A file without a roles block gives a local account no role (the
  "everyone is an editor" default is not for it). An OIDC identity that starts with `local:` is refused at sign-in, as `oidc:` is.
- **`policyRole`** (`(*Authenticator).policyRole(p, s)`) is the one place `evaluate` computes role and auditor capability, so it covers
  `Evaluate`, `RoleForVia` / `CapabilitiesForVia`, `EvaluateSubject` (OAuth grants and access tokens on `/mcp`, API tokens) and
  `CapabilitiesUnder` (the role editor). For a subject whose ID starts with `local:`, or whose method is `local`, role and capability are
  none unless the ID is `local:<valid username>`, the method is `local` and `auth.LocalAccounts.LocalActive(username)` says the account is
  live. `auth.Config.Local` is the store (nil: no local identity has a role).
- **Token creator method.** `tokens.creatorMethod` records `local` (`created_via: local`), so the creator is evaluated as the local
  identity. The piece-2 behaviour (a local creator evaluated as method `none`) is gone. Tokens and grants stop and come back with the account's
  live state; their revocation at disable and reset (5.11, `pending_revocations`) is piece 7.
- **The role editor** (`rolesedit.Local`, `AnnotateLocal`, `Request.Local`; `api.Options.Local`): `GET /api/admin/roles` has
  `local: {available, accounts: [{username, name, state}]}`; notes `local_unavailable`, `local_no_account`, `local_inactive`; the last-admin
  rule counts the admin entries through which someone can sign in (7: "counts admins who can actually sign in"): a `local:` entry only while
  local accounts are available and the account (for `local:*`, some account) is not disabled or removed. A list that has no such admin already is
  not refused for an edit that leaves it so, only an edit that takes the last one away. Self-lockout needs no code of its own: the caller is
  evaluated by `CapabilitiesUnder`, which goes through `policyRole`. The part of 7 that refuses to remove the last local admin while `sso_only`
  is on belongs to piece 4 with `sso_only` itself.
- **`target`** (the field exists since piece 2) now reaches the Activity items and the JSONL export of audit rows.
- **Layering.** The HTTP-facing packages still do not import `internal/accounts` or `internal/statekey` (`TestNoHTTPPackageDependsOnTheAccountStore`
  stays, with its comment changed): they see the store through `login.LocalSessions`, `auth.LocalAccounts` and `api.LocalRoster`, and
  `cmd/rackbook` adapts it. `rolesedit` keeps its own two state names (a test holds them to `accounts`).

**Where it differs from the text above:**

- **"Rekey".** The per-account key has the session key as its input and the account's secret as its salt, as 6 says, so a rekey of the *state
  key* (`rackbook accounts rekey`) does not end sessions: the secrets are re-encrypted unchanged. What ends them is a renewal of the
  account's `sid` and `session_secret` (a reset, ending sessions, disable and remove as the writers do them), which is what the tests call a
  rekey of the account. A leaked state key alone, or a leaked session key alone, forges nothing; both together would.
- **Disabled, then enabled.** A disabled account has no live session whatever its `sid`, but an old cookie would come back on enabling if disable
  had not renewed `sid` and secret. Nothing online disables an account yet (`accept-restore` renews them when it re-applies a disable, and so
  must the online disable of piece 4, as 5.9 implies); a test holds the codec side: an old cookie stays dead after the account is renewed and enabled.
- **Last-admin** is refined as written above: 7 says "counts admins who can actually sign in" and does not say how an edit that does not touch the
  admins is treated.
- **No web change.** The console's TypeScript type of an Activity item does not name `target`, and the console words no note code for
  `local_no_account` and `local_inactive` (it falls back to the server's English message); both come with the Users screens (piece 7).
- **Not here.** Sign-in, `aat` and re-authentication (`403 reauth_required`), `sso_only` and `login_mode`, the throttle, the admin channel and the
  online `recover`, the revocation of tokens and grants at disable and reset (`pending_revocations`), `settings_problem` banners. `secrets.enc` is not
  opened by `serve` yet (the console-set secrets are piece 6); its presence without a key is refused like the account store's.

### As built, piece 4 (2026-11-28): local sign-in and setup

**Built.**

- **`internal/localauth`** is the one package that sees the account store and the state key on the HTTP side; it issues a
  session only through `login.Service.IssueLocal`, the one sanctioned path (`Service.issue` still refuses `local`).
  `login.Service` also has `LocalSession`, `RecentAuth(r, window)` (the check of 6) and `LocalRole`.
- **The pages and endpoints** under `/auth/local/`: `GET setup` and `GET reauth` (the console's pages), `POST attempt`, `login`,
  `setup/open`, `setup/totp`, `setup/passkey`, `setup/finish`, `reauth`; documented in docs/api.md. **`securityHeaders` has a
  policy per path:** every path under `/auth/` gets `api.AuthPageCSP` (no `'unsafe-eval'`, `form-action 'self'`, `frame-src
  'none'`, the CAPTCHA provider's origin added for scripts and frames when piece 5 passes it), the rest the console's.
- **The one-step sign-in (5.6)** in the order of 8.1: flood ceiling (600 a minute per /48 or IPv4 address, `429`); a passkey
  assertion verified before any hash; the throttle and the `ip` and `ip_account` locks (fixed 250 ms, no hash, the same for every
  name); the name lookup; the `account` lock (from the store for an account, from the name table otherwise); a dummy argon2id
  (always, from the rebuild of 2026-11-28, see "As built, piece 5") for every name that cannot sign in; the password in a slot (the reserved one from a known
  network); the code or the passkey; `sso_only` only after both verified; the audit line (`login`, `RecordSync`) before the
  session. The failure counters of an answered attempt are written after the answer (`Content-Length` known, `Flush`ed first); if
  that write fails the next attempt is the one refused with `503 audit_unavailable`.
- **`login_mode` and `sso_only` (2.1)** in `config.SignInSettings` (`PageMode`, `SSOOnlyConfigured`) and `localauth.Service.ssoOnly`
  (the local-admin guard). `GET /auth/config` carries `mode` and `local`; `sso_redirect` redirects `/auth/login` unless `?local=1`
  or `?error=`. The last active local administrator cannot be disabled or removed while `sso_only` is in force (the account
  change refuses with `last_local_admin`), and the role editor refuses an edit that takes the last local `admin` entry away
  (`422 last_local_admin`).
- **Counters (8.6):** the bucket table (throttle), the pair table and the name table, keyed by HMAC under a key made at start,
  bounded as 8.6 says (100 000 pair rows, 1 000 per bucket, 50 000 name rows, 200 new name rows per bucket and hour; the rows
  with the fewest failures go first, locked ones too), a name or pair without a row gets the throttle only; the store's
  `consecutive_failures`, `totp_failures`, `passkey_path_failures` and `account` locks. (Piece 4 also built a dummy-hash budget, a
  sample of hash durations and a sleeper; all three were removed on 2026-11-28, see "As built, piece 5".) `clientip.Bucket` and
  `clientip.Addr`. Aggregated `login_refused` events (since the round of 2026-11-28 only per-network summaries with a histogram of reasons, written at the tick; beyond
  100 networks one summary without `addr`).
- **Links and setup (5.1 to 5.5, 5.8):** `accounts.Store.Invite`, `OpenLink` (the 30-minute hold bound to a browser by a cookie
  whose hash is in the account), `CompleteSetup` (password and a mandatory second factor in one change), `Reset` (the three
  scopes; at issuance the account is `reset_pending`, sessions are renewed, counters, locks and known networks are cleared),
  `Disable`, `Enable`, `Remove`, `EndSessions`, `Unlock`, `Recover`. TOTP enrolment seals the secret into a token; a passkey
  ceremony is sealed into its token (nothing minted by an unauthenticated caller is kept by the server).
- **Re-authentication (5.7):** `POST /auth/local/reauth`, in the reserved slot, one answer; three failures end the account's
  sessions (`sessions_ended`, `reason: reauth_failed`).
- **The admin channel (11.3):** the handshake and sealed frames of 11.3 on a Unix socket (mode 0600) and a Windows named pipe
  (`FILE_FLAG_FIRST_PIPE_INSTANCE`, a descriptor for the server's account and Administrators; it compiles and vets with
  `GOOS=windows`, it was not run on Windows). The online command line: `rackbook accounts invite | reset | unlock | disable |
  enable | remove | end-sessions | recover`, with the same code run on the files when no server answers. The online disable renews
  `sid` and the session secret, as piece 3 asked. `recover --grant-admin` commits the `local:<username>` admin entry through the
  role editor's write path.
- **The console:** the sign-in form and the modes on `/auth/login`, `LocalSetup` (one page for invite and reset links, by scope),
  `LocalReauth`, in zh-CN, zh-TW and en-US, laid out for 375 px, with a mock demo of each page and of the uniform failure answer
  (`web/dev/mock.ts`, `localAuthDemo`).

**Where it differs from the text above:**

- **Cipher of the sealed tokens:** XChaCha20-Poly1305 with a random 192-bit nonce, as in piece 2, instead of AES-256-GCM.
- **The replay set** is one set (20 000 entries, 20 per bucket, nothing evicted) for the sealed passkey ceremonies. The *free*,
  *image* and *solved* partitions of 8.7 belong to the CAPTCHA and are piece 5. **The CAPTCHA is off:** `localauth.Captcha` is the
  hook point (`Required`, `Verify`; nil), asked before the throttle when set; `auth.captcha` in `rackbook.yml` is read and
  reported as a warning, never acted on, and the throttle refuses a network until its window ends.
- **The pair table's failures are counted in the throttle window** (a row that sat idle for a window starts again) instead of
  strictly "consecutive, cleared on success"; a success still deletes the pair's row.
- **Local-admin guard at every sign-in, not at load.** 2.1 says the server checks the guard at every load of the config. It is
  computed from the store and the roles on each sign-in instead (so that disabling the last local administrator is felt at
  once), and `settings_problem` (`sso_only_without_local_admin`) is written when it first fails. The admin banner is piece 6.
- **Passwordless passkey sign-in** is not built: `auth.local.passwordless` other than `off` is refused as a config error.
- **Revoking API tokens and OAuth grants (5.11) is built here, pulled forward from piece 7** because sign-in exposes it, in two
  layers. Disable, remove, every reset scope and `recover` record `pending_revocations` in the same change (the marker `*` stands
  for "every token and grant the account owns when it is applied", beside the names and ids that could be listed, which the event
  shows). `localauth.ApplyRevocations` then resolves them and, in one audited change (`account_revocations_applied`), writes the
  **revocation list of the account store** (`State.Revoked`: a token by the SHA-256 of its secret, which a reused name cannot
  inherit, and a grant by its id) and clears the pending entries. The token registry (`Registry.Blocked`) and the OAuth server
  (`Options.Blocked`, in every read and in the refresh) consult that list on every use, so a listed token or grant is refused at
  once, whatever Git, a pull request or the grants file says. That is what "done" means; it does not depend on Git. The **record
  layer** follows: the token is also revoked in `.rackbook/tokens.yml` with a direct commit (`gitstore.Direct()`, as the passkeys of
  single sign-on are written: this is Rackbook's own state, and a pull request nobody merges would leave the record alive), and the
  grant is removed from its state file. A commit or a push that fails is retried at start and every minute
  (`RunRevocations`, `RecordRevoked`) and nothing waits for it: setup, enable and `recover` do not depend on Git. Only a revocation
  that cannot be resolved (tokens.yml unreadable) stays pending, and then enable and the completion of a setup are refused (`409
  revocations_pending`). The offline command line records them as pending and the server applies them at its start, before it
  serves.
- **The standing rule, `credentials_valid_after`.** The list is made from the checkout, so by itself it misses a token that is not in it
  yet: one waiting in a pull request (write mode `pr`), or a create waiting on the Git lock. So every disable, remove, reset (every
  scope) and `recover` also sets the account's `credentials_valid_after` in its own change, and an API token whose creator is
  `local:<x>` and whose creation time is before it, and an OAuth grant approved by `local:<x>` before it, are refused wherever the list
  is consulted (`Registry.Lookup`, the OAuth server's reads, refresh and code exchange). The token's creation time is the one Rackbook
  wrote into `tokens.yml` when it made it (changing `tokens.yml` is an administrator's act, as it already is), the grant's is the
  server's own record of the approval (`Grant.Approved`, the time the code was issued), so a grant whose code exchange raced with a disable
  is refused too, and no grant is made for it. The console lists a token the local accounts revoked as revoked (`Registry.Listed`)
  while its record in `tokens.yml` is still to be made.
- **Restore and discard.** The revocation list lives in the account store, so `accept-restore` brings back the list of the backup and
  loses what was added after it. The safe default is built in: `accept-restore` sets `credentials_valid_after` of **every** account to
  the restore time, so the API tokens and OAuth grants every local account made before it are refused until they are made again, and
  (in its untrusted mode, as before) writes every API token as a pending revocation of every account, which the server applies at its
  start. `discard-store` starts a store with no accounts, so every `local:` token and grant has no live account and no role, and a
  username is never reused: nothing can inherit them.
- **A clock that goes backwards fails closed.** `credentials_valid_after` and the creation times it is compared with are wall-clock
  times. If the server's clock is set back, an account's `credentials_valid_after` can lie in the future: every API token and OAuth grant of
  that account created before it (including ones made after the real revocation) is refused until the clock catches up or the credentials
  are made again, which can only refuse too much, never too little. A clock set forward does the opposite for credentials made in the
  skipped interval only if they were made after the revocation's own time, which a disabled account cannot do. The rule uses whole
  seconds (a token made in the second of the revocation is refused), and the OAuth approval time is the server's own clock, not the
  client's. Keep the clock right (NTP); after a large correction, a reset of the affected accounts makes new credentials valid again.
- **Re-authentication gates the sensitive actions that make a credential:** creating an API token, saving roles, and approving an
  OAuth/MCP client answer `403 reauth_required` (with `reauth`: the page and the way back) to a local session whose last full
  authentication is older than `auth.local.reauth_window`; the console opens that page and returns. `auth.Authenticator.NeedsReauth`
  and `RequireRecentAuth` are the check; only local accounts are asked (a person from single sign-on re-authenticates at the
  provider). The account administration screens and the settings page, which would be gated too, are piece 6 and 7. The counter rule of piece 2 gets one addition: a `reauth` event for
  the account may reset `reauth_failures` (and nothing else), because a re-authentication proves the password and the factor
  again without being a sign-in (`last_login` does not move).
- **Reserve before work (8.4, 8.6).** The throttle, the pair and name counters, and the account's own attempt counters are
  reserved before any hash or code check: `tables.Begin` checks and counts in one critical section and a success gives its place
  back (`Refund`); an account's reservations (`reservePassword`, `reserveTOTP`) read the stored count plus the attempts in flight
  under a short lock of the account (never held across a write), add this attempt, and give it back after the counter write that replaces
  it has landed (see 8.8: for that moment a place may be counted twice, which is the safe way). The success write re-checks the state, the known network and the second-factor limits on the committed state.
  The counters are in memory and the store takes them at the tick (8.6).
- **A failed counter write latches the sign-in:** every attempt, right or wrong, gets the same `503` before anything is
  verified, an event `sign_in_degraded` (`code: start`) is written, and the tick's own write is the probe and clears it (`end`).
- **The reset proof by passkey:** `VerifyAssertion` accepts an account in `reset_pending` for a password-scope reset proof only.
  The TOTP proof of a reset link counts against the account's own per-day limit (reserved before the code is checked); the
  per-link cap of ten wrong proofs stays as an extra.
- **Smaller changes:** the local-admin guard counts `restricted` and `passkey_only` administrators; a repeated open of a link keeps
  the first 30-minute hold; the flood ceiling is checked before any body is read; the passkey user handle has its own subkey
  (`rackbook passkey handle v1`); the admin socket is made in a private directory and moved to its name (no process-wide umask);
  a wrong password takes the account writer like a right one (`Store.ProbeTOTP`); `reauth_failures` is cleared when the sessions end and
  on a full sign-in; under `sso_only` every refusal first waited for a time drawn around the running estimate of what an administrator's
  success spends writing (removed on 2026-11-28: under `sso_only` the same work is done instead, see 8.8); the current password that proves a second-factor reset is reserved against the account's
  persistent counter; a ticket of the tables gives back only into the window it was counted in; the offline `disable` and `remove` apply the last-administrator guard when `--config` names rackbook.yml; `remove`,
  `disable` and `reset --all` ask for confirmation (`--yes` skips it).
- **Administrators act through the command line only.** The `/api/admin/accounts` endpoints and the Users screens are piece 7;
  every command is `account_*` with `method: cli`. The holder's `notices` (reset, disable, enable, unlock) are recorded and not
  shown yet. (Built in piece 7, see "As built, piece 7".)
- **Offline command line.** Without a server there is no `rackbook.yml` to read: the link lifetimes are `--invite-ttl` and
  `--reset-ttl` (72 h and 24 h by default), the link is `--base-url` (else it starts at `/auth/local/setup`), and the `sso_only`
  guard and `--grant-admin` are online only.
- **No QR code is drawn.** The page shows the base32 secret with a copy button and an `otpauth://` link; no QR library is in
  the console's dependencies and none could be checked against a scanner here, and a wrong picture is worse than none (the code
  that confirms the factor would fail, so nothing wrong is ever stored).
- **Throttle on setup proofs.** The existing password or factor a reset link asks for is checked in the reserved slot and counts
  in the memory tables like a sign-in; ten failures kill the link (in memory, forgotten at a restart).
- **Tests of timing** (the first version; replaced on 2026-11-28 by the three-phase tests of 8.6) run the Kolmogorov-Smirnov comparison with cheap argon2id parameters and 150 samples each (`accounts.NewHasherCost`
  is the seam; the server never calls it), with a critical value at alpha = 0.00001 because the machine is shared.
- **zh-TW** uses 通行密鑰 for a passkey, as the console already did.

### As built, piece 5 (2026-11-28): the CAPTCHA

**Built.**

- **`internal/localauth/captcha.go`** is the CAPTCHA, in the order of 8.1: after the flood ceiling and before the name is looked up,
  anything is hashed, or the throttle and locks are asked. `localauth.Captcha` (the hook of piece 4) is gone; `captchaGate` opens the
  attempt (its network, its kind, its time), says whether a CAPTCHA is required (`always`; `after_failures` through
  `tables.CaptchaOver`, which reads only the memory tables; links always; and whenever the free part of the replay set has no room for
  the network), checks that the nonce is unused, verifies the solve, and only then records the nonce. Refusals are the one answer
  `401 captcha_required` after the fixed 250 ms; a provider that cannot be asked is `503 captcha_unavailable` with `Retry-After` and
  does not spend the attempt.
- **The image provider** is authcore's `ImageGenerator` (default driver, 240x80, five digits) with `sealedStore`, a `captcha.Store` whose
  `Set` keeps the answer of the image being drawn so that it is sealed into the attempt, and whose `Verify` checks the answer carried
  by the request's attempt. The nonce goes into the **image set** (20 000, 10 a network) before the answer is looked at.
- **The token providers** (Turnstile, reCAPTCHA v2, hCaptcha) are authcore's `TokenVerifier` through `VerifyExpect`, pinned to the host
  of `--base-url`; a success with no hostname is refused here (`hostname_missing`), since authcore skips the pin when none is
  reported. For Turnstile `Expect{Action: "login"|"link", CData: <nonce hex>}`; the other two get an empty `Expect`. At most 32
  siteverify calls at once, and two for one network (`503 busy`, `login_refused` reason `busy`), `remoteIP` is `clientip.Addr`. The attempt's nonce goes into
  the **solved set** (300 000; 30 a network; good 50 000, headroom 30 000 for networks holding fewer than three, general 220 000)
  after the provider accepted; a full partition refuses the spend (`429`, `login_refused` reason `quota`) and nothing is evicted.
  Image rendering has the budget of 8.7 (50 a second, 10 a network a minute: `429`). A solve that was wrong, junk or refused by the
  provider counts toward the network's throttle (`tables.FailBucket`: the network only, no name), so with the CAPTCHA on it makes the
  CAPTCHA required for that network.
- **One registry of used attempts** (`spentSet`) replaces the replay set of piece 4 and holds the free, image and solved sets of 8.7 as
  partitions of one map: a nonce is in it or it is not, whatever took it (a sign-in without a CAPTCHA, an image reservation, a verified
  solve, the passkey ceremony of a re-authentication or of a reset proof), so single use cannot be got round by changing path. The
  partitions are accounting only (sizes and per-network quotas of 8.7: free 20 000 and 20, image 20 000 and 10, solved 300 000 and 30).
  A passkey ceremony is consumed through `Claim`: a nonce nobody used is recorded; one the CAPTCHA of the *same request* recorded may have
  its ceremony claimed once by that request; anything else is a replay. Entries are dropped by the minute their token expires (no scan
  of the whole set to make room).
- **Settings.** `auth.captcha` (`enabled`, `provider`, `site_key`, `login`, `links`, `trigger`, `threshold`) in `config.SignInSettings`, bounds
  checked at load; a `secret` key there is a config error. A token provider enabled without a `site_key` is a config error too.
- **`RACKBOOK_CAPTCHA_SECRET`** is read first thing in `serve` and unset, and `scrubbedEnv` drops it from every git command.
  A `secrets.enc` that cannot be opened stops the start with the offline command that applies (`discard-store`, `accept-restore`, or a
  restore from backup).
- **The secret** lives in `secrets.enc` (opened at start, with its own start sequence, in `serve`) or in `RACKBOOK_CAPTCHA_SECRET`
  (which wins). `rackbook accounts captcha-secret set|clear` goes through the admin channel (`captcha-secret-set`, `captcha-secret-clear`,
  with the `Secret` type that never prints itself) or, with the server stopped, through `Offline.OpenSecrets`; `set` reads standard input
  or `--secret-file` (0600) and refuses a terminal; each is an audited change (`settings_secret_set`/`_cleared`, the name only).
- **Outage probe** (`probeLoop`/`probeOnce`): a siteverify call with a dummy token every 30 seconds with the secret, separate from the 32
  slots; it counts its own network errors, timeouts and 5xx answers (the status is read by a recording transport, since authcore's error
  carries it only as text); five in a row over two minutes write `captcha_outage` (`code: start`), the next good answer `end`.
  `Service.CaptchaOutage()` is for the banner of piece 6.
- **CSP per path.** `securityHeaders` asks `localauth.Service.CSPSources(path)`, per request: only `/auth/login` (when `login`) and
  `/auth/local/setup` (when `links`), only while a token provider is on, only its origins (8.5; the table is in `captchaSources`), and
  only into `script-src`, `frame-src`, `style-src` and `connect-src`. Google's are scoped to the paths it publishes
  (`https://www.google.com/recaptcha/`, `https://www.gstatic.com/recaptcha/`, and `https://recaptcha.google.com/recaptcha/` for frames);
  reCAPTCHA v2 needs no `connect-src` or `style-src` entry.
- **The console:** `Captcha.tsx` (the image and a box, or the provider's widget loaded from its origin), the attempt handled in
  `LocalSignInForm` and `LocalSetup`, in zh-CN, zh-TW and en-US; a stand-in for each widget in the mock (`MOCK_CAPTCHA=image|turnstile|recaptcha|hcaptcha`,
  `MOCK_CAPTCHA_TRIGGER`), which loads no script and uses no key. The published test keys the stand-ins carry are Cloudflare's
  `1x00000000000000000000AA`, Google's `6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI` and hCaptcha's `10000000-ffff-ffff-ffff-000000000001`.
- **Tests** use a fake siteverify server on 127.0.0.1 (`Options.CaptchaEndpoint`, `Options.CaptchaHTTP`, nil in production); none talks to a
  provider.

**Where it differs from the text above:**

- **One token.** The attempt is the passkey ceremony's sealed token (XChaCha20-Poly1305, as in piece 4) with two more fields, its kind
  (`login` or `link`, which is also the Turnstile action) and the image answer; bucket, expiry and nonce were there. A passkey assertion
  and a CAPTCHA solve therefore use the same attempt, and the CAPTCHA, which records the nonce first, marks the request so that the
  ceremony's own use of the replay set does not record it a second time (a verified solve must not lose its passkey to a full free set).
- **An attempt is needed whenever the CAPTCHA is on for the page,** also when none is required: a sign-in without a valid one is `401
  captcha_required`, and the page then asks for one (with the name typed, which can make the CAPTCHA required). This is what makes
  every use single and counts the *free* uses of 8.7.
- **`POST /auth/local/attempt`** takes an optional body, `{"context": "login"|"link"|…, "challenge"}`; any other context mints only a
  ceremony (a passkey proof, re-authentication). It takes no username: whether a typed name needs a CAPTCHA (`after_failures`, the name
  table) is decided at the sign-in, where the name is supplied, which answers `captcha_required`; the page then asks for an attempt
  with `challenge: true`. The answer of the attempt depends on the network only. With the CAPTCHA off the answer is the one of piece 4
  (`"captcha": false`, no `challenge`). `GET /auth/config` has `captcha: {login, links}` only while it is on.
- **The throttle and the CAPTCHA.** With the CAPTCHA on for the sign-in, an attempt that carries a verified solve goes past the
  throttle's refusal (8.2); one that does not, at a network that reached the limit meanwhile, is answered `captcha_required` (never `429`).
  The attempt is still counted, and locks still refuse.
- **Audit.** `captcha_failed` is aggregated like `login_refused` (one summary per network and tick, with a histogram of reasons). The ordinary request for a CAPTCHA (no attempt yet, no solve yet) writes nothing. The identity of the event, and the
  *good* partition of a spend, look the typed name up in memory *after* the refusal is decided, never before an answer is chosen.
- **A token provider with no secret** (not set, or cleared) fails closed: a sign-in that needs a CAPTCHA is `503 captcha_unavailable`,
  nothing is sent to the provider, and the start logs a warning. No `settings_problem` code was added for it; the banner is piece 6.
- **Not built here:** the outage banner (the probe, the event and `CaptchaOutage()` are), the console warning about the image provider
  and the settings page that writes `auth.captcha` (piece 6), and any audio alternative.
- **The sources of the CSP** are the ones the providers publish for a content-security policy; they have not been run against a live
  widget, because no real key was used. Check them once, with the real Turnstile key, before relying on them.
- **The rebuild of 2026-11-28 (owner's decision: unknown names always get a real hash).** The dummy-hash budget, the hash-only sample, the
  sleeper, the service-time ring and everything built around them (calibration, the 503 while calibrating, `sleepFor`, the lateness
  estimate, `ssoDelay` and its estimate) are gone; every name that cannot sign in is hashed in the slot of a real check (8.6), and under
  `sso_only` the refusals do the same real work (8.8). Piece 5's earlier timing work in this section is superseded by it.
- **authcore is at `252b064`** (authcore#44): its captcha package no longer imports `github.com/mojocn/base64Captcha`. It draws the digit
  image with a package of its own, derived from that library's digit driver, with no fonts. So Rackbook's binary links none of
  base64Captcha, freetype, `golang.org/x/image` or the fonts (`go list -deps ./... | grep -c base64Captcha` prints 0), the requirement of
  `x/image` at v0.45.0 that an earlier round of this piece added is gone with them, and the open item about the embedded fonts is closed.
  `THIRD_PARTY_NOTICES` credits the derived digit code (Apache-2.0, Copyright 2017 Eric Zhou, 2019 Eric) as authcore's NOTICE asks.

**PR notes: the dependency.** authcore moves to `v0.6.3-0.20261129005549-252b06487329` (commit 252b064, authcore#44, on top of
authcore#40's `VerifyExpect`; Apache-2.0). It adds no module to `go.sum` and removes none that Rackbook used before this piece: with
authcore#44 the image CAPTCHA needs no third-party image library. `govulncheck` (`go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...`, as
CI runs it): no vulnerability is reachable; the one module-level advisory left, GO-2026-5932 in `golang.org/x/crypto@v0.57.0`, was there
before this piece, and its fix is not in a release yet.

---|---|---|---|
| `github.com/mojocn/base64Captcha` | v1.3.8 | Apache-2.0 | the image drivers behind authcore's `ImageGenerator` |
| `github.com/golang/freetype` | v0.0.0-20170609003504-e2365dfdc4a0 | FreeType License (FTL) **or** GPL-2.0-or-later, at the user's choice; FTL is the one that applies here | TrueType rendering for base64Captcha (an old, unmaintained pseudo-version) |
| `golang.org/x/image` | v0.45.0 | BSD-3-Clause | fonts and image types for base64Captcha (raised from its v0.23.0, above) |

The FreeType License is BSD-like and asks that documentation of a distribution credit the FreeType Project; it is the licence under which
this repository uses freetype. `go.sum` also gained `/go.mod` hashes of older versions of `golang.org/x/{crypto,mod,net,sync,sys,
telemetry,term,text,tools,xerrors}`, `github.com/google/go-cmp` and `github.com/yuin/goldmark` (module-graph entries only: no code of
them is built). **Two things for the review:** (1) `import "github.com/mojocn/base64Captcha"` embeds the library's fonts (`go:embed
fonts/*.ttf` and `*.ttc`, 5.6 MB: nine small decorative TrueType fonts of no stated licence and WenQuanYi Micro Hei, which is
Apache-2.0 or GPL-3.0 with a font exception) into every binary although the digit driver uses none of them; a `rackbook` built without
the console grew from 21.9 MB to 31.8 MB. Avoiding that needs a change in authcore (its `ImageGenerator` taking a driver that does not
pull them in); it was not done here. (2) `govulncheck` (`go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...`, as CI runs it): no
vulnerability is reachable. The one module-level advisory left, GO-2026-5932 in `golang.org/x/crypto@v0.57.0`, was there before this
piece; its fix is not in a release yet.

---

### As built, piece 6 (2026-11-29): the Sign-in & security page

**Built.**

- **The page** (`web/src/pages/SignInSecurity.tsx`, `/admin/signin` and `/admin/signin/sso`, under Settings in the sidebar), in zh-CN, zh-TW and en-US, laid out for
  375 px, with a demo of every state in the mock (`MOCK_SIGNIN=<flags>`, listed in `web/dev/mockSignIn.ts`). Security tab: login mode and `sso_only`,
  local accounts, the CAPTCHA (with the image warning of 8.5 whenever the image provider is chosen, and the outage banner), the throttle (with the
  NAT note), the lock (with a warning for each scope), the NIST cap and the 2FA limits. SSO tab: the fields of 9.4, the client secret, the risk text,
  **Test sign-in**, and the outside issuers read-only with the warning of 2.3. Saving shows the diff of `rackbook.yml` and the keys that change first;
  conflicts, a degraded config, pull request mode, read-only mode, refusals and re-authentication are handled as on the role editor's page.
- **`internal/signinedit`** plans a change as `internal/rolesedit` does: `Build` returns the new text of the file, its diff, the keys that change
  (`Change`: path, area, old, new) and a `Refusal` when a save would be refused; `Apply` writes it. The new `yamledit.SetPaths` sets scalars at dotted
  paths (in place in a block or a one-line flow mapping, a missing key at the end of its mapping, a missing mapping with its keys) and keeps every
  other byte; `SetStringList` does the lists. The result is parsed with `rackbook.yml`'s own loader and must say what was asked. The version is a hash of
  the settings. `internal/api/signin_admin.go` is the API (docs/api.md), `cmd/rackbook/signin_backend.go` gives it the account store, `secrets.enc` and the login.
- **Secrets** (9.3) go through `accounts.Secrets.Apply`, one audited change each, with the issuer and client id the client secret is bound to. The
  CAPTCHA secret is bound to its **provider** the same way: the console stores one per token provider (`captcha_secret:turnstile`, `:recaptcha`,
  `:hcaptcha`), and the server uses a stored one only while its provider is the live one (`rackbook accounts captcha-secret set --provider <p>` stores the same way, taking the provider in force when the server runs; the bare name
  `captcha_secret` is what a plain Clear uses for all of them, and a secret an earlier build stored under it belongs to no provider and is used for none). So entering the secret of a provider that is not in force yet, whether the save is a pull request
  that is not merged or its push fails, cannot break the one that is. Enabling or switching to a token provider needs a secret stored for that provider, or
  entered in the same save. The order of a save is the CAPTCHA secret, `rackbook.yml`, the audit event, then the client secret. `GET` says only `has_captcha_secret`, `has_oidc_client_secret`, where
  the secret in use comes from and whether the console may change it; the tests grep the API answers, the server's log, every file of the state
  directory (`secrets.enc` is ciphertext), the audit log and `rackbook.yml` for the values.
- **`serve` uses them.** `login.Service` reads `auth.oidc` from the current `rackbook.yml` on every use (`sso.go`) and takes the client secret from the
  environment (`RACKBOOK_OIDC_CLIENT_SECRET`, which now needs `RACKBOOK_OIDC_ISSUER` and `RACKBOOK_OIDC_CLIENT_ID`; the start refuses a `rackbook.yml`
  that differs, and `gitstore.Options.ConfigCheck` refuses a pulled one like a config that does not load) or from `secrets.enc` for the issuer and
  client id it is bound to; the provider is built again when the issuer, client id, scopes or secret change; `localauth` asks `SSOFunc` each time.
  The CAPTCHA secret and provider were already read per request: the page's switch takes effect at once (tested through `POST /auth/local/attempt`).
- **Sessions of a changed provider end:** `readSession` compares the issuer, client id and identity claim the cookie carries with the current ones.
- **Test sign-in** (`login/ssotrial.go`): the same authorization-code flow and redirect URI with a provider built from the unsaved settings, bound to the
  administrator who started it; it ends in a result (`Trial`) and never in a session. Its callback is let through while SSO is off (a first setup, a missing
  secret, a secret bound to another provider: the cases a test is for); any other callback is `404 sso_off` then. A save that changes who may sign in through
  SSO (or sets a new client secret) with no local administrator needs a test that succeeded, as an administrator, with the same settings **and the same client
  secret**: the fingerprint is `config.OIDC.Fingerprint()` plus a keyed hash (HMAC under the session key) of the secret, never the secret. A test's provider is
  fetched through a client that refuses to connect to loopback, link-local, private and unique-local addresses, checked when the connection is made (so a name
  that resolves there, or a rebinding, is refused too; `Options.TrialAllowPrivate` lifts it for tests). The limit of eight tests is taken under the lock.
- **Audit.** `settings_changed` once per area after the commit (`RecordSync`), `settings_secret_set` and `settings_secret_cleared`, `settings_problem`
  (`oidc_secret_binding`, `oidc_pin_mismatch` from `login.Service.PollSSO`; `sso_only_without_local_admin` as before). `signinedit.Watcher` writes
  `settings_changed` with `cause: config` (and the commit) for a change that a pull brought in, including `trusted_issuers`; a save of the console runs inside
  the watcher's lock (`Do`) and what else differs afterwards (a push the write fetched on its way) is recorded the same way, not taken as seen. The check of single
  sign-on that writes `settings_problem` runs under the same lock, so it never sees a commit whose secret is not stored yet.
- **Banners:** `GET /api/admin/signin/banners` lists the `settings_problem` codes that hold, the CAPTCHA outage (`Service.CaptchaOutage()`) and an audit log that
  cannot be written; the page shows them on both tabs and the layout shows them to administrators.

**Where it differs from, or fills in, the text above:**

- **No `ssog` field in the cookie.** The session already carries the issuer, the client id and the identity claim (`Iss`, `Cli`, `Clm`), which is what the
  generation of 6 hashes; `readSession` compares the three. A cookie that lacks `Cli` or `Clm` (made before they were kept) is of an unknown generation and
  ends with the first start of this version, once; it cannot be told from one that a change of client id should have ended.
- **The provider's connections have one policy** (`login/dialguard.go`): the live provider and a test sign-in refuse, when the connection is made, link-local and
  cloud metadata addresses (169.254.0.0/16, fe80::/10, fd00:ec2::/64, 100.100.100.200, 192.0.0.192, 168.63.129.16); private, loopback and carrier-grade NAT
  addresses and the environment's proxy are allowed (with a proxy the proxy decides what it reaches). `Options.NoDialGuard` is for tests.
- **A test's fingerprint** sent to the page is the plain fingerprint of the settings; the keyed hash of the secret stays on the server, and the preview says only `tested`
  (a test made with the stored secret does not vouch for a typed one, so typed guesses cannot be compared with the stored secret).
- **One snapshot per callback.** The callback reads the state of single sign-on once (`ssoState`); the exchange, the claims, the tenants and the `Iss`/`Cli`
  stamp of the session all come from it, so a change of provider during the exchange cannot mix two providers; the session is then of the old generation and ends.
- **`RACKBOOK_OIDC_CLIENT_SECRET` needs both pins** (9.3), so existing deployments that set only the secret stop at start with a message that names the two values
  to add. A `rackbook.yml` with no `auth.oidc` while the pins are set differs from them and is refused.
- **A server with local accounts starts without a client secret** (it used to refuse): single sign-on is then "not configured" (2.1), with a warning at start and
  `sso.problem` on the page. Without a state key the environment secret is still required.
- **No "provider switched off" setting.** 9.2 has no key for it; single sign-on is removed by clearing the issuer and client id (the stored secret goes with them),
  which the file's loader refuses while `auth.mode: oidc` is in the file (the page says so).
- **Refusals the design leaves open, chosen conservatively:** `no_local_admin` for `login.mode: local_only` and for removing SSO with no local administrator
  (nobody who signs in through SSO could); `sso_test_required` (above); `pr_mode_repoint` (a pull request is not in force until it is merged, and the client secret
  is bound to the provider in force); `oidc_secret_required` also when SSO would have no secret, or the secret is cleared while SSO is on; `captcha_secret_required`
  also when the secret of a provider in use is cleared; `secrets_unavailable` without the state key. A pull request still sets a secret at once (the CAPTCHA
  secret is harmless until the file enables it, and the client secret is for the provider in force).
- **`settings_changed` is written after the commit**, not before, because a commit cannot be audited first; the page checks that the log is writable before it starts
  and, if the line cannot be written after, answers `503 audit_unavailable` with `committed: true`. The event is written before the client secret is stored; if that
  fails the answer is `500 secret_failed` with `committed: true` and the commit, and the secret is entered again (SSO is off with a binding banner until then).
  Whether a save is a pull request is decided when the plan is made under the write lock (`write.mode` of the tip), not by what the caller read earlier. A pull request writes none when it is opened; the pull that brings it in
  writes it with `cause: config`, at the next poll (every five seconds): changes within one interval are one event, and changes made while the server was stopped are
  not reported (the settings at start are the baseline). A deployment with no audit log can still edit the file.
- **`settings_problem` banners and events cover the three codes of 10 only.** That SSO is off because the secret is missing or `auth.oidc` is invalid shows as
  `sso.problem` (`oidc_secret_missing`, `oidc_invalid`) on the SSO tab and in the log, with no event.
- **The test sign-in writes no event** (10 lists none), keeps its provider and secret in memory for ten minutes (at most eight at once), and drops them when it ends.
  The administrator must be signed in as the one who started it, on this browser.
- **Re-authentication** gates the save, the test sign-in and nothing else (the preview and the reads are free): only local accounts are asked, a person from single
  sign-on re-authenticates at the provider (6).
- **Outside issuers** (`auth.mcp.trusted_issuers`) are listed read-only with the warning of 2.3; the console does not edit them (a list of mappings with many optional
  fields, and `yamledit` cannot start an empty list). A change by a pull is recorded under the area `trusted_issuers`.
- **Passwordless** is shown, read-only, as "not built yet" (the loader refuses anything but `off`).
- **The offline and online account commands** still decide the `sso_only` guard from "SSO is configured" (`ssoConfigured(cfg)`), which is stricter than "enabled".

**Not done:** editing the outside issuers in the console; running the test sign-in against a real provider (Entra, Keycloak): the tests use a local fake provider on
127.0.0.1, and no real provider key was used anywhere; the CSP sources of 5 were not run against a live CAPTCHA widget (as in piece 5).

### As built, piece 7 (2026-12-06): My account, re-authentication and Users administration

**Built.** With this piece the design is complete.

- **Users → Local accounts** (`/admin/users/local`, `web/src/components/users/LocalUsers.tsx`) and the endpoints `GET|POST /api/admin/accounts`
  and `POST /api/admin/accounts/{username}/{action}` (`reset`, `unlock`, `disable`, `enable`, `remove`, `end-sessions`, `revocations`, `role`),
  documented in docs/api.md. Administrators only, on a person's session (`humanOnly`: no API token, OAuth or MCPHub access token), same-origin and
  JSON checks as every `/api` write, `RequireRecentAuth` on every change, and `503 audit_unavailable` before anything runs while the audit log cannot
  be written. The list shows state, the role `auth.roles` gives, which factors exist (a count, never material), last sign-in, a running `account` lock,
  an exhausted authenticator, the pending link (held, expired, not yet issued) and the pending revocations, and the evidence files a start set aside.
- **One path.** The operations are `localauth.AdminEnv.Do`, the code of the online command line, which now takes an optional `Actor` (never read from the
  wire): the administrator is the identity of the audit events, `method` is `local` or `oidc`, `addr` is the client's, `target` the account, and
  every change carries its `change:` id. A test runs the same operation through the console and through the command line on twin accounts and compares the
  accounts. `AccountDo` is the only thing the HTTP layer calls (`internal/accountview` holds the shapes: no secret, no hash, no seed, no link outside the
  answer that made it). **The link of an invite or a reset is in the answer of that one call and nowhere else**: not in the list, not in the audit
  log, not in a log line, and `Cache-Control: no-store`; a test searches the logs, every file of the state directory, the audit log and every later read for
  the token.
- **Refusals.** On yourself: `disable`, `remove`, `reset` (and `recover`) answer `not_yourself`. The last active local administrator cannot be disabled, removed or
  reset by an administrator on the console while local accounts are the only way in as an administrator, that is while `sso_only` is in force **or single sign-on is
  not available** (`last_local_admin`; see the deviations). Enable and the completion of a setup are refused while revocations are pending, as before.
- **Revocation** is piece 4's (the store's revocation list, `credentials_valid_after`, the record in `.rackbook/tokens.yml` retried every minute and at start);
  piece 7 shows what is pending in the account's opened row (names, ids, or "everything it owns") and adds **Retry now** (`revocations`), which runs `ApplyRevocations` for the
  account at once (`no_revoker` when the server has no revoker, `revocations_failed` when it could not be carried out). Disable, remove and every reset report how
  many tokens and grants were revoked and whether some are still pending. The note of piece 2 that API token names would be "a commit to the data repository,
  piece 7" is closed by piece 4's revoker and its direct commit; nothing is left of it.
- **An invite's role** is saved as `local:<username>` through the role editor's own write path (`rolesedit.Apply`, with the caller evaluated, so its last-admin and
  self-lockout refusals apply). If that commit fails the invite stands and the answer says why (`role: {assigned: false, error}`); the account's opened row then offers **Assign a role**
  (`POST …/role`), which only adds an entry to an account that has none (`has_role` otherwise: the role editor owns changes).
- **My account** for a local account (`web/src/components/account/LocalAccount.tsx`; the page of everybody else is untouched) and `/api/account/local`: details, last
  sign-in, warnings (`second_factor_failed`, `restricted`, `passkey_only`, `one_factor`), the notices of administrators' actions with *Dismiss*
  (`account_notices_seen`), the password, the authenticator (enrol with the seed shown once, replace, remove), passkeys (add, rename, remove, at most ten), and *Sign
  out everywhere* with "Also revoke my API tokens and app connections" ticked by default and the list shown. The account is the one the session names; no request
  names another, and an unknown key in a body is `400`. A person from single sign-on gets `403 local_only`; tokens and grants `403 forbidden`. Everything that
  changes needs a recent authentication. **The last second factor is never removed** (`last_factor`), by the store, inside the change.
- **Sessions.** A new password, a replaced or removed authenticator, a removed passkey and *Sign out everywhere* renew the account's session id and secret, which
  ends every session of the account; the browser that made the change is given a session again with the time of the authentication it replaces
  (`login.LocalGrant.AuthAt`), so the re-authentication window is not extended. Adding a factor ends nothing. An administrator's *End sessions* is `sessions_ended` with
  `reason: admin` and the target. Sessions are stateless cookies: My account describes this session (when it started, when the person last confirmed, with which
  factor) and does not list the others.
- **Re-authentication.** `403 reauth_required` carries the page to go to: a local account to `/auth/local/reauth` (piece 4), and now a person who signed in through
  single sign-on to `/auth/oidc/start?return=…`, because design 6 counts "the last SSO sign-in within `auth.local.reauth_window`". `login.Service.RecentAuth` says it for
  both, from the session's `aat` or `oidc` time; `auth.RequireRecentAuth` is the gate (see the deviations for its one exception). The console follows the `reauth` path
  for both (on its admin pages in a new tab, next to the button pressed). Saving roles and the sign-in settings and changing an account in
  Users are gated by `auth.RequireFreshSignIn` (`403 fresh_signin_required`) instead.
- **New change events** (the writer recognises only the names it lists): `factor_renamed` and `account_notices_seen`. The table of section 10 also has `sessions_ended`
  with `reason: admin`. All carry `change:<id>`, the identity of the person (or administrator) and, for an administrator, the `target`.
- **Words.** Every refusal is a stable code (`internal/accountview/codes.go`); the console words it in zh-CN, zh-TW and en-US (`web/src/i18n/accounts/`) and never shows
  the server's sentence. `scripts/check-i18n.mts` fails when a code of `codes.go` or a note code of the role editor (`local_unavailable`, `local_no_account`,
  `local_inactive` among them, worded since piece 6) has no words, and when My account or Users read an error's `message`; the language check loads both pages
  (`/account?as=local`, `/admin/users/local`) with the warnings, the evidence, the revocations and the audit banner on. `codes_test.go` fails when the Go sources answer
  with a code that is not listed.
- **Console.** 375 px with no horizontal scroll (checked), dates through `formatDateTime`, a mock for every state (`MOCK_ACCOUNTS=<flags>`, `MOCK_ACCOUNT_KIND=local`, or `?as=local`;
  list in `web/dev/mockAccounts.ts`): every account state, restricted and locked accounts, pending revocations (the first retry fails), a link shown once, the refusals,
  re-authentication, and a degraded audit log.
- **Tests.** `internal/accounts` (the self changes, the last-factor rule, no key material in the log), `internal/localauth` (`console_test.go`: the console and the command line
  agree, targets and actors in the events, refusals, pending revocations shown and retried, links and secrets nowhere, My account never returns secrets, an account cannot act on
  another, the password and factor flows, sign out everywhere, and a source test that the sign-in path does not reach the console), `internal/api`
  (`accounts_console_test.go`: administrators only, tokens and grants refused, a recent authentication on every change, cross-site and non-JSON refused, the refusals' codes, the role
  of an invite), `internal/auth` and `internal/login` (recent sign-in), `cmd/rackbook` (`TestUsersAndMyAccountEndToEnd`: invite, follow the link, My account, change the
  password, administrator operations, the audit log, with the real parts wired as `serve` wires them). The piece-5 trace tests and the timing tests are unchanged and pass.

**Where it differs from, or fills in, the text above:**

- **Single sign-on re-authentication follows design 6 everywhere, with one exception.** `auth.RequireRecentAuth` asks local accounts and people from single sign-on: creating an API token,
  saving roles, saving the sign-in settings, starting a test sign-in and every account change. The one exception is **approving an MCP client** in the built-in authorization server
  (`RequireRecentLocalAuth`, local accounts alone): that server was built to approve a grant on an SSO session up to a day old, and its claims are bounded from that sign-in
  (`TestGrantClaimsAreBoundedFromTheApprovingSignIn`). A test holds the gates (`TestSensitiveActionsAskSingleSignOnAdministratorsToSignInAgain`). An SSO session that cannot say when it signed in
  (a deployment whose session layer has no `RecentAuth`) is not asked.
- **The provider is not told to ask for a password.** `auth.oidc` has no `prompt=login` (authcore's `Begin` takes none), so an administrator sent through the provider is signed in
  silently if the provider's own session is alive. That still refreshes the session's sign-in time, which is what the design counts; a provider that must prove the person again has to
  set a short session itself.
- **The last administrator, beyond 5.9.** 5.9 refuses disabling or removing the last local administrator only while `sso_only` is on, and 5.8 does not mention it for reset. The console also
  refuses them (and a reset) when single sign-on is not available at all, because then nobody could sign in as an administrator; with single sign-on available and `sso_only` off the
  administrators arriving through it make it safe. The command line keeps its piece-4 guard, because it is the way out of a lockout.
- **`reset` on yourself and `end-sessions`.** 5.8 forbids reset on yourself and 5.9 disable and remove; the console refuses `recover` too (it is the command line's). *End sessions* on your own
  account is allowed (it is *Sign out everywhere* without the tokens), the reason being `admin`.
- **Password change without the old password.** 5.12 asks for re-authentication only, which proves the password and a second factor; no field for the current password was added.
- **Notices are cleared by the holder.** 4.2 keeps `notices` "not yet shown to the holder", and gives no way to say they were: *Dismiss* writes `account_notices_seen` (a change of the store, so the log says
  when) up to the time of the last notice shown, so one that arrived meanwhile stays.
- **Passkey rename** is a change with its own event, `factor_renamed` (section 10 lists add and remove only), because every write of the store is audited.
- **Failed re-authentications keep the known networks.** `sessions_ended` with `reason: reauth_failed`, made by the account itself, renews the session id and secret and leaves `good_buckets` alone (4.2, 5.7); the same reason passed by anyone else still clears them.
- **Self changes keep one known network, never more and never a new one.** 4.2 says `good_buckets` are cleared "on *sessions ended*". A change of the holder's own that ends the sessions (a new password, a replaced or removed authenticator, a removed passkey, *Sign out everywhere*) keeps, of the known networks, **only the network the request comes from, and only if it is already known**; it never adds one. Reason: a restricted account signs in with its password only from a known network (8.4), so forgetting all of them would lock a holder out once their session expires; but keeping all of them would let whoever last signed in from some network (Mallory) keep it known for thirty days, push the account to `passkey_only` again after the holder changed their password, and lock out a holder who has only an authenticator, even after *Unlock*. The holder's own network is the one they have just proved they are on. The holder's own end is recognised by the actor (`local:<username>`, method `local`) together with the reason `self`, never by the reason alone: an administrator, the command line, a reset and a disable clear every network, whatever reason they pass. The last passkey of a restricted account is also kept while the request's network is not known (it is then the only way in). For the same reason a new password and an authenticator replacement are **refused** (`unknown_network_locks_out`) while the account is `restricted` or `passkey_only` (derived state), has no passkey and the request's network is not known: they would forget every known network. *Sign out everywhere* is never refused; the page is told (`signOutLocksOut`) and warns first that afterwards only a passkey or an administrator's *Unlock* signs the account in. The last-factor rule reads the state the failures in memory lead to (`StateForCount` with the cap in force), as sign-in does.
- **A change whose session could not continue** (the sessions ended between the change and the cookie) answers `200 {ok, signed_out}`: the change was made and audited, and the console says so and goes to the sign-in.
- **Recovery without single sign-on.** Saving the sign-in settings from an SSO session needs a recent sign-in at the provider, so a broken provider is recovered through a local administrator (`/auth/login?local=1`) or by editing `auth.oidc` in `rackbook.yml` (and `rackbook accounts recover --grant-admin` when none exists).
- **A session cannot outlive its end through a change in flight.** Every self change carries the calling session's id (`accounts.SessionRef`) into the writer, which refuses it (`ErrSessionEnded`, `401 login_required`) when the
  sessions were ended since the request began (the hash of a password, the check of a code); the cookie issued afterwards is bound to the id the change left, keeps the original start and records no sign-in.
- **The last working factor.** `last_factor` counts factors that can sign the account in under its present state: in `passkey_only` the last passkey stays even with an authenticator beside it (which, then, may go).
  Under `sso_only` the last local administrator keeps a working factor by the same rule.
- **Adding a factor does not end sessions; replacing or removing one does.** The design does not say. A replaced authenticator or a removed passkey may be the one that was lost or stolen, so
  the sessions end; adding changes nothing for the sessions that exist.
- **No QR code**, as in piece 4: the seed is shown for typing, with an `otpauth://` link.
- **Not on the Users screen:** *invite revoked* (`account_invite_revoked`: disabling or removing an invited account does the same thing), the people who signed in through single sign-on (the
  *Sign-ins* tab, which was there), and the per-account counters.
- **The passkey ceremony is bound to the account** (`self:<username>`), not to a link hold; the ceremony tokens are sealed and single-use as before.

**Not done:** running the passkey registration against a real authenticator (the tests check that the ceremony starts, that its options are a credential creation, and that a junk
attestation is refused and stores nothing; the browser prompt was not driven), the Windows build of the admin channel (unchanged since piece 4), and a visual check in dark mode.

## 14. Decisions on the last open points (2026-11-22)

The owner answered the remaining questions as proposed:

1. **Lock scope:** `ip_account` is the default (8.3).
2. **CAPTCHA default when enabled:** `image`, as in PSP and RP. For this deployment the owner chose Cloudflare
   Turnstile, a one-time console setting.
3. **`sso_redirect` and admins:** admins reach the local form at `/auth/login?local=1` (section 12).
4. **Passkeys for local accounts beside SSO:** allowed as a second factor. The rule "no passkey sign-in when SSO is
   configured" applies to SSO identities (2.2).
5. **Turnstile `cdata`:** to be exposed in authcore as additive fields on `Result`, in a separate change; Rackbook
   then validates `action` and `cdata` server-side as an extra check, with the sealed attempt token as the primary
   binding (8.5).

Nothing is open.

### As built, piece 5, round 6 (2026-11-28): refusals do no I/O

The owner approved the advisor's redesign after round 6 found that refusals still shared resources with writes (a counter write and an audit
line per refusal, `fsync` among them) in ways a timing test could only sample. What was built, with the sections that now describe it:

- **Cells and the tick (4.3, 8.6).** In-memory authoritative failure counters (`internal/accounts/cells.go`), epochs, `FlushCounters`,
  `Service.Tick`, `Audit.RecordBatch`, an audit log whose `Writable()` takes no lock. The guard and write-guard stripes, the known-network
  `netSet`, the per-minute aggregates with full first lines, `UseTOTP`, the dummy-hash probe on a backoff and the inline `Flush` are gone.
- **Non-interference (8.8)**, with `TestRefusalsDoNoIO`, `TestTraceDoesNotSayWhichNamesExist` and `TestTickCostIsFixed` (the `Meter` options
  of the audit log and the account store report every lock, append, `fsync`, write and rename).
- **Known networks** are `Store.KnownNetwork`, read lock-free.
- **Before-answer leaks fixed:** `recordCaptcha` is a memory note (no lookup, no `fsync`); `refuseEarly` and `busy` write nothing; the aggregators
  are drained at the tick, not on a request; the degraded probe is the tick.
- **Not done:** a lock on `accounts/` itself. The single owner is `rackbook.lock`, which `serve` and the offline commands already take.

---

## 15. Decision on the common-password list (2026-11-28)

The first design asked for the embedded list of the 100 000 most common passwords, and the build refused to open local
sign-in until the list had at least 10 000 entries (`accounts.MinCommonPasswords`, `PasswordListReady`, a `503
password_list_incomplete` on every `/auth/local/` endpoint, a refusal of `invite`, `reset` and `recover`, and a start-up
check in `rackbook serve`).

**The owner decided not to import such a list** ("too complicated; require strength instead"). Reasons:

- A list of that size has to come from somewhere: a download whose licence, provenance and contents must be reviewed, a
  file of about a megabyte in the repository, and a rule that is out of date the day it is added. For a deployment of a few
  administrators that is a lot of machinery.
- A list only catches the passwords on it. Strength rules catch the structure that makes a password guessable, with no
  data to maintain, and follow NIST SP 800-63B: length, no composition rules.
- The risk the list addressed is online guessing and credential stuffing. The mandatory second factor (2.2) and the
  throttle (8.2, 8.4) already bound that; see "What the strength rule relies on" in 4.2.

What changed: the gate is gone (no constant, no `Ready` check, no `503 password_list_incomplete`, nothing in the console
or the command line), the embedded list stays as a small deny list of its existing entries, and 4.2 has the strength
rules and their thresholds. The `localauth.Options.CommonList`, `AdminEnv.CommonList` and `testCommonList` seams, which
existed only to run tests with a list of the gate's size, and `login.Options.LocalHidden` were removed. A new rule code
`weak` is answered as `422 password_rules` with `rule: weak`, and the console shows its message in en-US, zh-CN and
zh-TW. A breached-password check could be added later; nothing in the account store depends on the list.
