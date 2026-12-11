# Moving infra-hub and infra-agent into this repository

Status: proposal. Step 0 and step 1 below do not depend on the open decisions;
step 2 needs decision 5.

## In one sentence

The hub and the agent (today `KazuhaHub/infra-hub`) move into this repository
and are released together with Rackbook, under one version, by one pipeline.
They stay separate programs. Nothing about how they run changes.

## Why

Rackbook and infra-hub are already one product in practice: Rackbook shows the
hub's status, edits the repository the hub serves, and both follow the same
conventions. Two repositories mean two CI setups, two release pipelines, two
sets of dependency updates and two version numbers to keep compatible. One
repository removes the second copy of each.

## What does not change

- **Three programs, three trust levels.** `rackbook` is the web console and
  may face the internet. `infra-hub` serves bundles, certificates and IP lists
  on a private network. `infra-agent` runs as root on each machine and opens no
  port. They are not merged into one process. A check in CI fails if
  `cmd/rackbook` ever imports a package of the hub or the agent, so a break-in
  to the console still gives no code execution in the agent.
- **Names and paths.** The binaries keep the names `infra-hub` and
  `infra-agent`, with the same flags, the same `INFRA_HUB_*` / `INFRA_AGENT_*`
  environment variables, the same files under `/etc/infra` and
  `/var/lib/infra-agent`, and the same systemd units.
- **Which configuration a machine applies.** An agent applies a bundle only if
  it carries the Sigstore signature of the *configuration* repository's own
  workflow. That identity does not depend on where the agent's code lives.
- **Rackbook on its own.** Running only `rackbook` as a ledger, without a hub
  or agents, stays the default and needs nothing new.
- **Your data.** The configuration repository and the ledger repository stay
  private and separate. Only code moves.

## What changes

| | Today | After |
|---|---|---|
| Source | `KazuhaHub/infra-hub` | this repository: `cmd/infra-hub`, `cmd/infra-agent`, `internal/fleet/…`, `docs/fleet/…` |
| Go module | its own, Go 1.26 | Rackbook's module and Go version |
| Version | `v0.15.0` (own numbering) | Rackbook's version, which jumps to `v0.16.0` for the first release that carries them (decision 5) |
| Release files | `infra-agent-linux-<arch>`, `infra-hub-linux-<arch>`, `SHA256SUMS` | the same four binaries and a `SHA256SUMS` for them, same names, in the Rackbook release, covered by its build provenance attestation |
| Which release a machine runs | follows the newest infra-hub release | a tag pinned in the configuration repository, raised on purpose |
| Who can ship a root binary | whoever can publish an infra-hub release | whoever can publish a Rackbook release; the pin is what keeps a new release off the machines until it is chosen |

### Why the version jumps to 0.16.0

Machines keep every hub and agent version they ever ran in a directory named
after the tag, and skip the download when that directory exists. infra-hub has
already used v0.8.0 to v0.15.0. If Rackbook released the agent as v0.9.0, a
machine that still has infra-hub's v0.9.0 on disk would link that old binary
instead of downloading the new one, and no version check could tell the two
apart. Starting at v0.16.0 keeps every tag unique, keeps the version going up,
and leaves the existing minimum-version checks in the configuration repository
valid as they are. The work planned as "v0.9.0" keeps its content and takes
the next number after that.

### Why machines stop following "latest"

Rackbook releases often, sometimes several times a day, and most releases do
not touch the hub or the agent. Following the newest release would restart a
root program on every machine for a console-only change. So the tag is pinned,
like the Rackbook image already is. The bootstrap script and the install
script the hub serves stop resolving "latest" too: the first reads the pin,
the second takes the tag as a required `--release=vX.Y.Z` argument. (The first
plan was for the hub to write its own version into the script. The script is
served without sign-in, so that would show the version to anyone who can reach
the hub.)

## Costs

- Rackbook's module graph grows from about 60 modules to about 520 (the hub
  brings the Sigstore and ACME libraries). Each binary still contains only what
  it imports. The shared module also means one version of each shared
  dependency for all three programs, so a few move on both sides at the import
  (listed in the pull request). Image builds download the larger set.
- The hub and the agent are Linux programs and do not compile elsewhere.
  Every file of the moved packages gets a `linux` build constraint, so the
  macOS and Windows test runs skip them. The README's sentence that a release
  is tested natively on three systems is narrowed to say so.
- The vulnerability scan changes from every package to what ships
  (`./cmd/...`), as infra-hub does today: one of the hub's test helpers pulls
  in a library with an advisory that has no fix and is in no binary.
- The hub answers its health check with its version, without sign-in. That is
  now Rackbook's version, which must not be shown before sign-in: the field is
  removed from that answer.
- History: the import is a merge commit that keeps infra-hub's commits, so
  `git blame` still works. Its tags are **not** imported: several have the
  same names as Rackbook's, and a pushed `v*` tag here would publish a
  release. The old repository is archived, not deleted; its releases stay
  downloadable.

## Order of work

Each step is one pull request, reviewed and green before the next starts. The
steps that touch machines are marked.

0. **Pin first (configuration repository; touches machines, no change in
   behaviour).** Set the release to the fixed tag `v0.15.0` instead of
   `latest`, and record that in the ledger's software table.
1. **Import the code (this repository).** Fetch infra-hub at `v0.15.0` without
   tags, merge with history as a merge commit, move it to the paths above,
   add the Linux constraint, switch the import paths and the Go version.
   Gates: `make go-lint`, the moved tests, the vulnerability scan, the
   import-boundary check, and a build for macOS and Windows that still passes.
   The runtime settings Go 1.27 changes by default are reviewed and kept at
   their Go 1.26 values where the hub or agent depends on them. Rackbook's
   release does not publish the two programs yet.
2. **Release them (this repository; needs decision 5).** The release builds
   both programs for Linux amd64 and arm64 with their version, commit and date
   set, publishes them and their `SHA256SUMS` under today's names, attests
   them, and runs `infra-agent version` and `infra-hub version` on both
   architectures before anything is published (a published release cannot be
   changed). Release notes say whether `cmd/infra-*` or `internal/fleet`
   changed since the previous release.
3. **Switch one machine (configuration repository; touches machines).** The
   roles pick the download address by tag (`v0.16.0` and later from this
   repository, earlier from infra-hub), so both old and new tags stay
   installable. The four minimum-version checks stay as they are. The role
   tests that name addresses and versions are updated. Pin the new tag for the
   development host only. Check: the agent reports `applied` for the current
   commit, `infra-agent status` shows the new version, the hub lists the host.
4. **Switch the rest, one at a time (touches machines).** The other non-hub
   host, then the standby hub, then the primary hub (which also runs Rackbook)
   last. Same checks after each. Wait a full apply cycle between hosts.
5. **Retire the old repository.** Its README points here; archive it. Update
   the documentation in the configuration repository.

### Going back

- **Normal case:** set that host's pin back to `v0.15.0`. The address follows
  from the tag, and the old binary is still on the machine's disk, so nothing
  is downloaded.
- **If the new agent cannot apply anything** (so the edit above never
  arrives): on the machine, point the stable link back at the old version and
  restart: `ln -sfn /usr/local/lib/infra-agent/v0.15.0/infra-agent
  /usr/local/lib/infra-agent/infra-agent && systemctl restart infra-agent`
  (the same for `infra-hub` on a hub).

## Not part of this move

- New things the agent can manage (SSH, firewall and so on). They come after,
  as their own work, and are the reason to do this first: they will touch the
  console and the agent together.
- Renaming the programs to `rackbook-hub` / `rackbook-agent`.
- Merging the configuration repository and the ledger repository.

## Decisions for the owner

| # | Question | Proposed |
|---|---|---|
| 1 | Keep the names `infra-hub` / `infra-agent`? | Yes |
| 2 | One Go module, or a second module in this repository for the hub and agent? | One |
| 3 | Import with history, or as one commit? | With history |
| 4 | Pin the release on the machines instead of following the newest? | Pin |
| 5 | Jump Rackbook's version to `v0.16.0` for the first release that carries the hub and agent? | Yes |
