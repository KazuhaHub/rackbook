# Design: a remote console in Rackbook

Status: accepted by the owner on 2026-12-11, nothing built yet. The decisions
are at the end.

## Goal

From a host's page under `/infra`, an infra administrator can act on that
machine directly: run a few fixed actions (reboot, restart a service, update
packages), browse and read files, edit files, and open a terminal. The agent
stays outbound-only, the hub stays untrusted, and switching the console on for
a host still needs a signed commit.

This is a different kind of thing from what Rackbook does today. Today every
change is a commit that CI signs and each machine applies. The console is a
live channel: what the administrator does happens on the machine at once and
is in no repository.

## What changes in who can do what

One fact first. An infra administrator is already root on every host
(README, "Infra administrators by one group or app role"): the editors commit
straight to the branch the machines apply, and CI signs what is there. So a
compromised Rackbook server can already reach root everywhere, through a
commit. That takes minutes and leaves git history.

| Who is compromised | Today | With the console |
|---|---|---|
| A hub | Can hold back or delay configuration and read reports. Cannot make a machine run anything. | The same. It also sees that a session exists (host, time, size). It cannot read or change what is sent. |
| The Rackbook server | Root on every host through a commit: minutes, visible in git. | Root on every host with the console on, at once, with no commit. The machine's own log and the second hub record it. |
| An administrator's browser session | Can use the editors while the sign-in is recent (12 hours). | Can also open a console, with the same single window (12 hours). |
| Whoever manages the identity provider | Can make someone an infra administrator. | The same. |

What no design removes: Rackbook serves the page. A compromised Rackbook can
act inside any session an administrator opens.

## Design

### Who the agent listens to

The agent accepts console sessions from one party only: Rackbook, proved by a
key. Rackbook gets its own console key, made on the machine it runs on and
mounted read-only. The public half reaches each agent in the signed
configuration, so only a signed commit can say which Rackbook a machine
listens to. The hub carries the bytes and decides nothing.

Two alternatives, and why not:

- *The agent trusts the hub.* Simplest, but it turns either hub into root on
  every machine. That is the one protection the hub design has today.
- *Each session carries proof from the person (a passkey touch the agent
  checks itself).* Stronger against a compromised Rackbook for this path. But
  the commit path stays open, so it protects the door that is not the open
  one. Worth doing later, together with requiring the same proof for commits.

### How a request reaches a machine

1. Rackbook talks to the hub on the same machine through a local socket (file
   permissions are the access control). The second hub carries no console
   traffic.
2. An agent with the console on keeps one extra waiting request open to that
   hub, authenticated the way its other requests are. When Rackbook asks for
   the host, the hub answers it, and the agent opens a two-way stream.
3. Inside that stream Rackbook and the agent set up their own encrypted
   connection: the agent checks Rackbook's console key, Rackbook checks the
   machine's key. The hub joins the two streams and cannot look inside.

The existing configuration path is not touched. An older agent never asks for
a console; a newer agent meeting an older hub backs off. Order of rollout:
hub, then agents one machine at a time, then the setting per machine.

### Switching it on

Per machine, in the configuration repository, in a file Rackbook's own editors
cannot write: which capabilities the machine allows (`actions`, `read`,
`write`, `terminal`), and the limits. So neither the console itself nor a
stolen session can switch it on or widen it.

The switch is a map keyed by host name, in a file Rackbook's editors cannot
write (`group_vars/all.yml`). It is never group membership and never a group's
variables: Rackbook's group editor can add a host to any group, so a switch
that followed a group would be one click. Rackbook also refuses to add a host
to a group whose `group_vars` define `infra_console*`, `infra_agent_*` or `infra_ssh_*`
variables, and refuses those variables, and any `infra_hub_*` other than
`infra_hub_release`, in `host_vars` and in anything `inventory/hosts.yml`
carries (`all.vars`, group `vars`, host entries).

If the setting is missing or wrong, the console is off and the agent carries
on with everything else. One session per machine at a time. A session ends
after 30 minutes, or 10 minutes idle. Opening one needs a sign-in in the last
12 hours, the same fresh sign-in as the editors.

Ways to switch it off, any one enough: remove the setting; create
`/etc/infra/console.off` on the machine; turn off the flag on Rackbook;
remove the hub's socket.

### What is recorded

- On the machine, in the system journal: who, which session, which action and
  arguments, which file and its hash before and after an edit; for a terminal,
  start, end and size.
- The agent also tells both hubs when a session starts and ends, so a record
  exists off the machine and off the machine Rackbook runs on.
- Rackbook's own audit log.
- Terminal sessions are not recorded as text: a transcript would collect
  secrets.

A root terminal can erase the machine's own journal; the copy on the other
hub is the one it cannot reach.

## Phases

Each is a release of its own and useful alone.

1. **The channel and fixed actions.** Reboot; restart or show a service; show
   recent log lines; refresh the package lists; list and install upgrades.
   Arguments are typed and checked; nothing is ever passed to a shell. A
   reboot or an upgrade is refused while a configuration run is in progress.
2. **Read files.** List and read regular files with size limits; links are
   shown, not followed. A fixed list of secrets is refused (the machine's age
   key, private keys, password hashes).
3. **Edit files.** A save must name the version it replaces, or it is refused.
   The old file is kept as a backup. The agent's own configuration cannot be
   written. Files the configuration repository manages carry a warning.
4. **Terminal.** A root shell in the browser.
5. **Install and remove packages from the console.** Planned, after the
   package list in the repository (decision 6) has been in use. Package names
   are checked against a strict pattern and passed as arguments, never as
   options. Every change shows that it is not in the repository and offers to
   add the package to that machine's list.

Rough size: phase 1 is the largest (the channel: about 800 lines in the
agent, 300 in the hub, 600 in Rackbook, plus the page and three roles in the
configuration repository); phases 2 to 5 are a few hundred lines each.

## What it must never do

- Run a shell string, or pass options through to `apt` or `systemctl`.
- Let the hub decide anything.
- Write the agent's own settings, binary or lock.
- Break or delay applying the configuration: the console runs apart from it,
  and its errors are only logged.
- Be switched on from Rackbook.

## Working by hand and the configuration repository

What is done through the console is not in the repository. A file the
configuration manages is put back at the next run; a package installed by
hand is on that one machine only and gone after a reinstall. The page says so
after each change and points to the editors.

## Decisions

The owner accepted every recommendation on 2026-12-11. For decision 6 both
parts are wanted: (a) first, and (b) planned as phase 5.

1. **The agent listens to Rackbook's console key, pinned in the signed
   configuration.** Recommended: nothing changes for the hub, and Rackbook can
   already reach root through commits.
2. **A passkey touch per session, checked by the agent.** Recommended: later,
   together with the same for commits.
3. **Terminal as root.** Recommended: every tier already means root.
4. **No terminal transcripts.** Recommended: they would collect secrets.
5. **Limits:** 30 minutes, 10 idle, one session per machine, a fresh sign-in
   (the one of every path that acts as root: 12 hours, with any sign-in
   method). Recommended.
6. **Packages.** The owner asked for package management. Upgrades are in
   phase 1. Installing and removing by hand makes machines differ from the
   repository. Two choices: (a) install and remove stay in the repository, as
   a list per machine edited in Rackbook; (b) the console also installs and
   removes, with the warning above. Decided: (a) first; (b) is phase 5.
7. **Reboot during a configuration run is refused, with no override.**
   Recommended.
8. **Which machines first.** Recommended: `development` only until phase 1
   has run for a while; the machine that runs Rackbook and the main hub last.
9. **The per-host switch is a host-keyed map in `group_vars/all.yml`, never group
   membership or a group's variables.** Rackbook's group editor can add a host to
   any group, so membership must not be able to switch anything on.

## Decisions taken while building phase 1

The wire protocol and the rest are in [fleet/console.md](fleet/console.md). These are the places where building it
settled something the design left open.

1. **The agent is authenticated by an age-encrypted value bound to the encrypted session.** An age key cannot sign, so
   the agent cannot present a TLS client certificate. Rackbook encrypts a fixed prefix, the TLS exporter value of the
   session and a nonce to the host's age key; the agent answers with the nonce only if the prefix and the exporter
   are right. A hub challenge or a SOPS data key cannot pass, and a captured challenge is useless in another session.
   No new dependency is needed.
2. **An upgrade cannot be cancelled and may outlast the 30 minutes.** Cancelling `apt-get` half way leaves dpkg in a
   broken state. A limit that arrives during `apt.upgrade`, `packages.repair` or `system.reboot` ends the session after
   that action, which has its own timeout of 20 minutes; the hub allows 52 minutes in all.
3. **A `packages.repair` action** (`dpkg --configure -a`) was added to the list: it is the only way to repair an
   interrupted package install without SSH.
4. **The console hub is named in the host's setting** (`hub` in `console.json`). "Tell both hubs" means every hub of the
   token gets the witness events, but only the named hub carries console traffic.
5. **The sign-in is the shared fresh sign-in, not a rule of the console's own.** The console first had a window of its own (15
   minutes, single sign-on only). The fresh sign-in that Rackbook now asks of everything that acts as root replaced it: 12 hours
   (`auth.FreshSignInWindow`), by single sign-on (a sign-in that asked the provider again, checked against `auth_time`), a
   passkey with user verification, or a local account's password and second factor. The console uses the same gate and the
   same refusal as the infra editors and the secrets. Who may use it is whoever the infra administrators are, by either form of
   the list (`--infra-admins`, or with `--infra-dir` the `admin` role of `auth.roles`). It is not part of the hub and agent
   release.
6. **One session per action.** Rackbook opens a session for each action and ends it when the action is done, so the run id is
   always 1 and a browser that leaves cannot leave a session open. The cost is one challenge per action; the gain is that the
   audit entry, the hub's session and the agent's journal all describe the same single action.
7. **The output is a Server-Sent Events stream.** One request carries the whole action, `output` events and then `done`; there is
   nothing to poll and nothing to correlate. A keep-alive is sent when the machine is quiet. The action runs in a goroutine of
   its own, so a browser that leaves does not interrupt an upgrade.
8. **The host's age key must also be in the SOPS rule, and be no other host's.** Rackbook encrypts the challenge to the
   `age_public_key` in the host's `host_vars`. A key that is there but is not a recipient of the host's creation rule in
   `.sops.yaml` is refused (`host_key`, `not_in_sops_rule`): the two lists must agree, or a key swapped in `host_vars` alone could
   receive the challenge. This proves that the key is one that may read this host's secrets, not that it is this host's own key
   (an administrator's key is in the rule too, and would pass). So a key that is the committed `age_public_key` of another host
   is refused as well (`not_this_host`). Nothing in the repository can show more than that: that the key is the one the machine
   itself holds is shown only by the machine, when it opens the challenge.

   **One host Rackbook cannot read turns the console off for every host.** To check that no other host holds the key on offer,
   Rackbook reads the `age_public_key` of every host from its `host_vars`: every file Ansible loads there for it
   (`host_vars/<h>.yml`, `.yaml`, `.json`, a file without extension, or the files inside `host_vars/<h>/`). If it cannot read
   one of them as a plain mapping (an Ansible Vault file, a symlink, a subdirectory below `host_vars/<h>/`, a merge key `<<`, a
   repeated key, YAML that does not parse, a file over 1 MiB), it cannot tell whether this host holds the key, so it refuses
   the console of every host until that file is fixed (`host_key`, `not_this_host` for the other hosts, `missing` for the host
   itself). A common layout, `host_vars/<h>/vault`, triggers this. A host that has several forms is fine as long as all of
   them can be read and give the same key. The same happens when an inventory host name cannot be mapped to a file (a range
   such as `web[01:02]`, a `:port`, a path). Only `host_vars` are read: a key that Ansible would give a host through
   group_vars, inline inventory variables or a template is not seen, so `age_public_key` belongs in the host's own
   `host_vars` file.
9. **The `ref` is `rb-<seq of console_started>`.** The number is the sequence number the audit log gave the start entry, which is
   written first and synchronously, so a reference exists only for an action the audit log knows. The machine's journal carries
   the same `ref`.
10. **`--read-only` switches the console off.** Running an action on a machine is a change whatever it does to the ledger, so a
    read-only server refuses it (`403 read_only`) and says so at start.

## Open risks

- The page is served by Rackbook, so a compromised Rackbook acts inside open
  sessions.
- One machine carries Rackbook, the console's hub and Rackbook's audit log.
- The console key is a new secret worth stealing.
- Whether a repeated sign-in really asks for the second factor today is not
  verified; it must be before phase 1 ships.
