# One place to manage who may use /infra

Status: proposed (2026-12-18). Owner decision needed before any code; it changes a decision of #54, so kazuha should
agree too.

## The ask

Two lists decide who may do what:

- `auth.roles` and `auth.auditors` in the ledger's `rackbook.yml` decide the console and MCP.
- `--infra-admins` and `--infra-auditors`, set by the infra repository (`rackbook_infra_admins` in
  `inventory/group_vars/rackbook.yml`), decide `/infra`.

Adding one person took two pull requests in two repositories on 2026-12-18 (ledger#53, infra#106). The owner wants one
place to manage people. This design is about who may use `/infra`; the infra repository itself stays the Ansible and
SOPS source the hosts apply.

## Why the lists are separate

An infra administrator is root on every host: the `/infra` editors commit to the infra repository, which every host
applies, and the remote console (`design-remote-console.md`) gives a live root shell. So the rule of #54
(`internal/auth/infra.go`) is that whatever can change `rackbook.yml` must not be able to grant root. Many things can
change `rackbook.yml`:

- a push to KazuhaHub/ledger (no branch protection; today the same four accounts that can push to infra, but from then
  on, giving anyone ledger write would give them root), and `POST /api/admin/accept-remote` (an admin accepts a
  force-pushed tip with any `rackbook.yml`);
- Users → Roles, and the role assignment of local accounts, by any ledger admin, including a local account or a passkey
  session (a passkey session is never asked to sign in again; the re-auth window is itself set in `rackbook.yml`);
- the Sign-in & security page (it can turn local accounts on and set the re-auth window), the modules settings editor
  and the types editor, which rewrite `rackbook.yml` for other reasons.

MCP clients cannot: no MCP tool writes `rackbook.yml`, and MCP writes are pull requests a person merges.

`/infra` also accepts less than `auth.roles` does: exact identities, `oidc:<sub>` and at most one claim entry, a
`group:` value that is a GUID on Entra, a tenant pin, a claim entry that lapses after `--infra-claims-absolute`
(deployment-only, at most 24 hours), and only an OIDC browser session issued under the pinned provider. `auth.roles`
takes wildcards (`*`, `*@domain`), any number of claim entries, and group display names.

## Option A: /infra reads the ledger's roles

`admin` in `auth.roles` is an infra administrator; `auth.auditors` are infra auditors; the two flags go. To keep the
guarantees of today, all of these are needed:

1. **Only safe entries count for /infra.** From the admin and auditor lists, `/infra` counts exact identities,
   `oidc:<sub>` and at most one claim entry (Entra: a GUID group, tenant pinned). Wildcards and further claim entries
   give no `/infra` access, and the Roles page says so next to them. The checks run on every config load.
2. **Only an infra administrator may change who is one.** A change to the admin or auditor lists that changes who
   `/infra` admits is refused unless the caller is an infra administrator now (an OIDC browser session under the pins)
   with a sign-in younger than `--infra-write-max-age`. Every other writer of `rackbook.yml` (sign-in settings, modules,
   types, accept-remote, local-account role assignment) is refused if it would change those lists. A push to the ledger
   is still not stopped: ledger write becomes root.
3. **A broken `rackbook.yml` does not lock /infra.** `/infra` keeps the last configuration that loaded, for reading
   and for the console; infra writes are off while the ledger's configuration does not load.
4. **The lapse stays a deployment setting.** `--infra-claims-absolute` stays and applies per request, whatever
   `auth.session` says.
5. **Ledger auditors become infra auditors.** They gain the infra repository's host variables and commit diffs. If that
   is not wanted, auditors stay separate and only admins merge.
6. **The old flags refuse to start.** A server given `--infra-admins` or `--infra-auditors` stops with a message, and
   an old image without them stops too: an image rollback needs the infra change reverted with it.
7. The remote console's threat table changes: a ledger commit, not an infra commit, makes someone root.

Cost: changes in `internal/auth/infra.go`, `internal/rolesedit`, `internal/config`, every writer of `rackbook.yml`
(`signinedit`, `modules`, `types/cfgedit.go`, accept-remote, `accounts_console.go`), `internal/login` (`InfraVia`,
`Overage`, the account page), `internal/api` (`infra.go`, `infra_write.go`, `infra_secrets.go`, `roles_admin.go`), the
Roles page in three languages, `design-audit.md` (§2, §3.4, §6 state the opposite rule), `design-remote-console.md`,
the README in two languages, and the infra role (`tasks/main.yml` asserts the list is non-empty). Rule 2 is a second
permission rule inside the first one, which is the separation again in another form.

## Option B: one page, two lists (recommended)

People are managed in one place, Users → Roles; the infra list stays in the infra repository, and only an infra
administrator can change it, by a commit there.

1. **The list gets a file of its own.** `rackbook_infra_admins` moves from `group_vars/rackbook.yml`, which holds
   templating the editors refuse, to a small templating-free file, for example `inventory/group_vars/rackbook_people.yml`,
   holding only that key (and `rackbook_infra_auditors` once it exists). The `/infra` editors write only `hosts.yml` and
   `host_vars` today, and group_vars are deliberately not editable (`ansiblerepo/write.go`, `editable()`); B allows this
   one file and this one key, nothing else in group_vars.
2. **One authoritative place.** `rackbook_infra_*` (the list and the pins) is added to the keys the editors refuse in
   `host_vars` and `hosts.yml`, so a host variable cannot shadow the list. That closes an existing gap: today an infra
   administrator can override the list or the pins per host.
3. **The edit is validated like the server will.** Before committing, the editor checks the new list with the same rules
   the server and the infra role apply (`auth.NewInfraAdmins` with the pins; non-empty; no wildcards, spaces or commas),
   refuses an empty list, refuses removing the last named identity and the caller's own. A revert of this file goes
   through the same checks.
4. **A fresh sign-in.** The edit needs an infra administrator (OIDC browser session under the pins), as every infra
   write does, with a sign-in no older than the remote console's 15 minutes, not the 12 hours of other infra edits.
   It is recorded in the audit log with `infra: true`.
5. **The page says what is in force.** Users → Roles shows who `/infra` admits now (the running server's list) and,
   when the infra clone's committed list differs, "committed, applying". A change takes a few minutes: CI attests the
   commit, the hub mirrors it, the host's infra-agent applies it and the container is recreated (sessions survive). The
   claim entry, if any, is its own row.
6. **Two steps, not one atomic form.** Adding an admin of both is two commits in two repositories, shown as two steps
   with their own results, so a half-done change is visible. A ledger admin who is not an infra administrator sees the
   infra rows read-only.
7. **Auditors later.** The infra repository has no `rackbook_infra_auditors` and the role passes no `--infra-auditors`;
   an infra-auditor column needs that variable, a template line and role checks first. The first step is admins only.

Nothing changes about who may grant root: an infra administrator, through an infra commit. A compromised Rackbook could
already write anywhere in the infra repository (its GitHub App has Contents: write there, limited only by
`editable()`), so B adds no route for that case; points 2 to 4 keep the server's own editor from breaking the list that
gates it.

Cost: in Rackbook, the new editable file and key with its checks and revert rule, the refused keys, the shorter
freshness, the Roles page (three languages), reading the running list for display, the audit field. In the infra
repository, the new file, moving the variable, and the role's checks. No change to the flags, `design-audit.md` or the
remote console.

## Recommendation

Option B. It gives the owner one place to manage people and keeps the rule that granting root takes an infra commit by
an infra administrator. Option A reaches the same safety only with rule A.2, which rebuilds the separation inside
Rackbook and touches every writer of `rackbook.yml`. Both are real work; B's work stays inside `/infra`, which already
has the checks it needs.

## Open questions

1. A or B.
2. For A: do ledger auditors become infra auditors (A.5)?
3. For B: infra auditors in the same step, or admins first?
