# Infra inside Rackbook: one repository, one list of people

Status: proposed (2026-12-18). The owner (danika) has chosen the direction: infra stops being a separate thing, it moves
into the data Rackbook already manages, and the KazuhaHub/infra repository goes away. This reverses the separation of
#54, so kazuha should agree before any code. Each production step below is asked for separately.

## The ask

Today two repositories and two lists decide who may do what:

- KazuhaHub/ledger holds the records and `rackbook.yml`; `auth.roles` and `auth.auditors` there decide the console and
  MCP.
- KazuhaHub/infra holds the Ansible roles, the inventory and the SOPS secrets every host applies; `rackbook_infra_admins`
  there becomes `--infra-admins`, which decides `/infra`.

Adding one person on 2026-12-18 took two pull requests in two repositories (ledger#53, infra#106). The owner wants one
place: infra is part of Rackbook's data, managed from the same pages, by the same list of people.

## What does not change

- The hosts apply only what a CI workflow of KazuhaHub signed with Sigstore, forward only. SOPS, the signature format and
  the checks stay; what changes is which repository the agents trust (and, during the move, they trust two).
- Rackbook's code stays in the public KazuhaHub/rackbook. The inventory and the encrypted secrets are private and stay
  out of it.
- Infra is used only by a person in a browser session. Tokens, MCP clients, OAuth grants, MCPHub and Cloudflare Access
  identities get nothing under `/infra` (as today, `internal/auth/infra.go`), whatever role their identity has. The one
  exception on `/mcp` (added later) is `sshkeys_propose`, which reads and writes no infra: it leaves an SSH public key in
  memory for a person to check and save in the console.

## Where infra goes

Into KazuhaHub/ledger, under `infra/`. The tree below `infra/` is exactly today's infra repository: `site.yml`,
`inventory/`, `roles/`, `secrets/`, `scripts/`, `tests/`, its README and its `.githooks`. Only `.github/` stays
behind: the workflows move to the ledger's own `.github/` (below). In this document "the trees are identical" always
means identical apart from infra's `.github/`; infra's bundles also carry that directory, which the hosts ignore.

- **History is kept.** The infra history is merged in with its files moved under `infra/`
  (`git merge --allow-unrelated-histories` of a branch where everything was moved), so `git log -- infra/` and blame
  still work after KazuhaHub/infra is gone.
- **The bundle keeps its layout.** The signing workflow (`.github/workflows/attest-main.yml` in the ledger) runs
  `git archive --prefix=infra/ "$COMMIT:infra"`, so the tarball is what it is today: an `infra/` directory the agent
  extracts and runs `ansible-playbook` in. The statement script is read from `$COMMIT:infra/scripts/make-bundle-statement`
  (the ledger's own `scripts/` are ledger-build's). Ordinary hosts receive only this tarball: no ledger records, no
  `rackbook.yml`.
- **The hubs hold the whole ledger.** A hub mirrors `main` and `main-attestation` in full (the agent itself needs only
  `main-attestation`; the hub reads `main` for its status page). The two hubs (production, which already runs Rackbook
  on a ledger clone, and 4c6g) will therefore keep a copy of the ledger and its history, and the hubs' GitHub App needs
  read access to the ledger (a GitHub settings change of its own, step 5). A hub that mirrors only `main-attestation`
  would keep the records off 4c6g; that is possible later, not part of this.
- **Signing does not miss infra changes.** The workflow signs on pushes that touch `infra/**` and every twelve hours. Its
  "sign only the current `main`" check is relaxed to "the `infra/` tree of the current `main` is the `infra/` tree of
  `$COMMIT`", so a record edit pushed by Rackbook a moment later does not make the run give up and leave the infra
  change waiting for the twelve-hourly run.
- **CI.** Infra's checks (`check-all`, `features-integration`, the `ledger-role` workflow) move to the ledger and run
  only when `infra/**` changes. The cross-checks between records and infra (managed devices against the inventory,
  `software.yml` against the version pins) run on every push, because a record edit can break them too: `ledger.yml`
  runs `ledger-build --check --infra-dir infra`, which one repository now makes possible. The Rackbook pin in
  `ledger.yml` is bumped to release N so the new `rackbook.yml` rules are enforced in CI. The ledger's pre-commit secret
  scan must pass the SOPS files (encrypted values; checked on the merge pull request, allowlisted by path if needed).
- **Why not the rackbook repository.** It is public. Host names, addresses and even encrypted secrets do not belong in a
  public repository.

## Who is who: one list

There is no `--infra-admins` or `--infra-auditors` any more.

- **`admin` in `auth.roles` is an infra administrator,** which means root on every host. **`auth.auditors` are infra
  auditors** (they also see host variables and infra commit diffs). There are no auditors today.
- **Admin entries must be exact.** `rackbook check` and the server refuse a `rackbook.yml` whose `admin` list has a
  wildcard (`*`, `*@domain`) or a group display name: one careless entry would make a whole tenant root. Allowed:
  exact identities, `oidc:<sub>`, and on Entra a group by GUID. Editor and reader lists keep wildcards. The production
  `admin` list (`me@kazuha.org`, `d@kazuha.org`) already passes.
- **A local account that is an admin needs a second factor** (TOTP or a passkey); without one it is not an admin for
  anything that needs a fresh sign-in.

### A fresh sign-in, whatever the sign-in method

One check, fixed in code: a sign-in made in the last 12 hours (once a working day). Every method can give one:

- single sign-on: sent to the provider with `prompt=login` and `max_age=600`, as today;
- passkey: a new WebAuthn assertion with user verification (today a passkey session is never asked again; that
  exception goes);
- local account: the password and the second factor again.

An ordinary single sign-on sign-in counts too, when the provider's `auth_time` in the ID token is within the window; signing in once
in the morning is then enough. Without `auth_time` the person uses "sign in again", which forces it.

It is needed for everything that can make someone root or act as root:

- any write under `infra/`, revealing a secret, and opening the remote console;
- changing the `auth` block in any way: roles, auditors, sign-in providers, local accounts, session lengths;
- local accounts: inviting, resetting a password or second factor, unlocking, assigning a role, adding a passkey to
  one's own account;
- accepting a force-pushed ledger tip.

Today several of these use the recent-sign-in check (`RequireRecentAuth`), which lets passkey sessions through and
whose window is set in `rackbook.yml`. They all move to the fixed check. The module settings editor, which also
rewrites `rackbook.yml` and today asks for no recent sign-in, becomes human-only and is refused if its change would
touch `auth` or anything outside its module's block (with a test). The types editor gets the same test.

### Pins that stay

The Rackbook deployment keeps pinning the sign-in provider outside the ledger's `rackbook.yml`, so that a session
which is not fresh cannot redirect sign-in to another provider or another claim and so make anyone an admin:

- `RACKBOOK_OIDC_ISSUER` and `RACKBOOK_OIDC_CLIENT_ID` stay (they already make the console refuse edits of
  `auth.oidc.issuer` and `client_id`);
- the identity claim and the allowed tenants get the same environment pins (`RACKBOOK_OIDC_IDENTITY_CLAIM`,
  `RACKBOOK_OIDC_ALLOWED_TENANTS`; new in release N, with a test that the console refuses edits of either field).

These come from `infra/` (the Rackbook role), so changing them is an infra change: a fresh admin, and a signed apply.
The `/infra`-only flags `--infra-oidc-*` and `--infra-claims-absolute` go: with one list, the environment pins do their
job for the whole console. A claim entry lapses like every other session, by `auth.session`.

### When `rackbook.yml` is broken

Rackbook keeps the last configuration that loaded so that people can still read infra and use the console to fix
things; infra writes are off until the configuration loads again. Revoking must still work in that state: an identity
counts as an admin only if it is in the last good `admin` list **and** still in the `admin` list of the current file
(read on its own, even when the rest of the file does not load). If that list cannot be read either, nobody gets the
console until the file is fixed with git.

### What infra commits look like inside Rackbook

Infra commits are ledger commits now, so every place that lists or exports ledger history classifies by path: a commit
or diff under `infra/` is shown only to infra administrators and auditors, as today. This covers activity, history,
the record pages' change lists, export and the MCP tools, with a test for each. The `/infra` "behind" display compares
the `infra/` tree of the applied commit with that of the tip, not commit IDs, so a record edit does not make every
host look behind.

### Said plainly

- **Push access to KazuhaHub/ledger is root on every host.** Today that is the same four accounts that can push to
  KazuhaHub/infra (KKazuhaK, MLChinoo, FeiFei-SS as admins, danikahe with write), so nobody gains access by the merge.
  From then on, giving someone write on the ledger repository gives them root. People who only edit records get a
  role in Rackbook, not access to the GitHub repository. The comments in the infra `roles/ledger` role that say a
  ledger write credential cannot touch infra become false and are rewritten.
- **Rackbook's GitHub App can write the ledger, so a compromised Rackbook is root.** That is already true today
  (`--infra-write`).
- **Every admin is root.** A person who should manage records and people but not servers cannot exist in this design.
  If that is needed later, it is a new role (for example `records_admin`), not a second list.

## Changes to Rackbook (release N)

1. **Infra from a subdirectory of the data repository:** `--infra-dir=infra`, a path inside the data repository,
   instead of `--infra-repo`, `--infra-branch` and `--infra-ssh-key`. One clone, one GitHub App installation. The infra
   editors commit only under `infra/`.
2. **`infra/` is infra wherever it appears, whatever the flags.** In the data repository, commits and diffs under
   `infra/` are classified as infra (shown only to infra administrators and auditors) and the record editors and
   settings pages never write there, also on a server still started with the old flags. This is what makes the order
   below safe: production runs release N before `infra/` exists in the ledger.
3. **One list,** the admin-entry check, the second-factor rule for admin local accounts.
4. **The fresh sign-in** for every method, on everything listed above.
5. **The degraded-configuration rule** above.
6. **"Behind" by tree**, and the two new environment pins.
7. **The agent trusts a set of sources.** A new agent setting lists the accepted repositories, each a name and a GitHub
   repository ID (`INFRA_AGENT_SOURCES`, for example `KazuhaHub/infra=1462297697,KazuhaHub/ledger=1462697883`); the
   owner ID stays one value. A bundle is accepted if its statement and its Sigstore certificate name the same listed
   source. The forward-only rule is unchanged: it compares signing times, which grow across both repositories. Without
   the setting the agent trusts today's single source. `INFRA_AGENT_SOURCES` is the production setting, written into
   `agent.env` by the infra role; the hidden `--repo` flag stays only so tests can name a fake repository.
8. **The old flags still work in release N,** with a deprecation warning. Release N+1 makes them stop the server with a
   message, so a half-done change cannot run with two lists.

## The move, in order

Each step that touches production or GitHub settings is asked for first.

1. **Release N.** Nothing changes anywhere yet.
2. **Infra pull requests: everything on release N, hosts trusting both.** First, the agents, the hubs and Rackbook in
   production are pinned to release N (Rackbook still with the old flags). The role asserts the installed agent is
   release N or later before it writes `INFRA_AGENT_SOURCES` into `agent.env` (an older agent stops on an unknown
   setting). A second pull request then sets the sources to both repositories. Wait until every host, hubs included,
   reports that commit applied.
3. **Freeze KazuhaHub/infra.** An infra pull request turns `--infra-write` off in production, so Rackbook's infra editors
   stop committing to infra; everyone with push access is told. Nothing else enforces the freeze (neither repository
   has branch protection), so trees are compared again before each later step that relies on them.
4. **Ledger pull request:** infra's `main` after step 3 applied, merged under `infra/` with its history; the signing
   workflow, the infra checks and the bumped Rackbook pin added. From here the ledger signs bundles too, with the same
   `infra/` tree as infra; hosts still get infra's through the hubs.
5. **GitHub settings:** give the hubs' GitHub App read access to the ledger.
6. **Switch the hubs:** the hubs' mirror and the hosts' GitHub fallback point at the ledger. Preconditions, checked right
   before: the `infra/` tree of the ledger and the tree of infra's `main` are identical (apart from infra's `.github/`); every host, hubs included,
   trusts both sources (step 2); nothing else merges to either tree until this step is done. The change is merged in
   the ledger first, then the identical change in infra; then infra's signing workflow is run by hand, and after it the
   ledger's, so the newest signature of that tree is the ledger's (otherwise the hubs, once on the ledger, would serve a
   ledger bundle older than the infra one the hosts applied, and the forward-only rule would hold them until the next
   twelve-hourly signature). A host whose hub switched first still applies, because it trusts both. Wait until every
   host reports a ledger-signed commit.
7. **Practise the way back** once, while infra writes are still off and the two trees are still identical: the same
   commit in both repositories points the hubs back at infra, the ledger signed by hand, then infra after it; wait until
   every host applied it; then forward again exactly as in step 6. A commit in the ledger alone would not do: infra's
   own tree would point the hubs straight back at the ledger on its next signature.
8. **Rackbook in production:** `--infra-dir=infra`, the old flags gone, the environment pins added, infra writes on
   again (now into the ledger). From here the ledger's `infra/` moves ahead of infra's `main`.
9. **Trust only the ledger:** a ledger commit sets `INFRA_AGENT_SOURCES` to the ledger alone. Archive KazuhaHub/infra
   (read only; it can be unarchived).
10. **Delete KazuhaHub/infra** after some weeks of normal running. This cannot be undone; the history is in the ledger,
    and the old signatures stay in the public Rekor log.

**The way back, any time after step 8.** Infra's `main` is behind by then, so signing it would quietly undo every infra
change made since, secrets included. In order: turn infra writes off; if hosts trust only the ledger, a ledger commit
that trusts both again, applied everywhere; unarchive infra if archived (an archived repository takes no pushes and
runs no workflows); bring infra's `main` to the ledger's `infra/` tree (one ordinary commit on infra's `main` whose tree is the
ledger's `infra/` plus infra's current `.github/`, built with `git read-tree` and `git commit-tree`, so infra keeps its
signing workflow; no force push); check the trees are identical; then step 7's procedure.

The old KazuhaHub/infra-hub repository (merged into rackbook in v0.16) can be archived at step 9.

## Open questions

1. Do kazuha and the other admins of the KazuhaHub repositories agree to the merge, and to deleting KazuhaHub/infra at
   step 10?
2. How long to keep the archived repository before deleting it (proposal: four weeks)?
3. Auditors as infra auditors from the start (proposal: yes; there are none today)?
