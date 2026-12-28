# The remote console (phase 1)

The remote console lets an administrator run a fixed list of actions on a machine through Rackbook: show or restart a
service, read the journal, refresh and install package upgrades, repair an interrupted package install, reboot. It is
off everywhere until a machine is given a `console.json` and a hub is given a socket. The design and its reasons are
in [docs/design-remote-console.md](../design-remote-console.md); this page is what the code does, and it is the
contract between the agent and hub (this repository) and Rackbook (which implements its side separately, because
Rackbook may not import fleet code). The Go test support in `internal/fleet/console/consoletest` plays the Rackbook
side step by step and is the reference for that implementation.

## What it is, in one picture

```
 Rackbook  --unix socket-->  hub  <--held HTTP/2 request--  agent (on the machine)
    \                                                         /
     \______ one TLS 1.3 session, inside the relayed bytes __/
```

- The agent only connects outward, as it always did. It holds one request open to one hub (the console hub named in its
  `console.json`). When Rackbook asks that hub for the machine, the hub pairs the two and from then on only copies bytes.
- Inside those bytes Rackbook and the agent run TLS 1.3. Rackbook is the TLS server; the agent checks Rackbook's key
  against a pin from `console.json`. The hub sees the host name, the time and how many bytes moved, nothing more.
- The machine's only key is an age key, which cannot sign, so the agent cannot present a TLS client certificate.
  Instead Rackbook proves it can reach the agent's age key: it sends a challenge encrypted to that key, bound to this
  TLS session, and the agent answers with the secret inside. That is how Rackbook knows it talks to the real machine.

### Who is trusted with what

- The agent trusts Rackbook's console key (the pin in `console.json`, which comes from the signed configuration).
  Whoever holds that key and the hub's socket can run the fixed actions on every machine that has a `console.json`.
- The administrator's name (`who`) and Rackbook's audit id (`ref`) arrive in `hello`. The agent cannot verify them; it
  records them as Rackbook's statement.
- A hub cannot read or change a session. It can refuse to relay one. It cannot make the agent decrypt anything: the
  age plaintext the agent accepts has a fixed prefix and the exporter value of its own TLS session, so a hub challenge
  or a SOPS data key is refused.
- Everything that happens is written to the machine's journal and told to every hub of the machine's token (witness
  events), so the record does not depend on Rackbook alone.

## Agent side

### `/etc/infra/console.json`

```json
{"apiVersion":"v1","host":"web1","hub":"https://10.0.0.1:11883",
 "rackbookKeys":["sha256//..."],"capabilities":["actions"],
 "sessionSeconds":1800,"idleSeconds":600}
```

| Field | Rule |
| --- | --- |
| `apiVersion` | `"v1"` |
| `host` | equals `INFRA_AGENT_HOST` |
| `hub` | exactly equals one of the hubs in the join token; this is the hub that is asked for pairings |
| `rackbookKeys` | 1 to 4 pins in the `sha256//...` form of the hubs, no duplicates; the session is accepted if Rackbook's key matches one |
| `capabilities` | exactly `["actions"]`. Any other value, `read` included, turns the console off, so a setting from a later phase fails safe |
| `sessionSeconds` | optional, 60 to 1800 (default 1800); may only lower the default |
| `idleSeconds` | optional, 60 to 600 (default 600); may only lower the default |

The file must be a regular file (not a symlink), owned by root, writable by no one but its owner, at most 16 KiB, and
strict JSON: an unknown field or data after the object makes it invalid. Any failure means the console is off.

### Switching it off

- `/etc/infra/console.off`, any kind of file, means off. It is checked first and a session in progress is asked to end
  within about 10 seconds (`switched off`). It ends then, unless an action that cannot be cancelled (`apt.upgrade`,
  `packages.repair`, `system.reboot`) is running: the session ends when that action has finished, which can take up to 20
  minutes (see "When the session ends during an action").
- Removing or breaking `console.json` also ends a session (`settings changed`), in the same way.
- The paths can be changed only by the hidden test flags `--console-file` and `--console-off-file` of `infra-agent`;
  never by the environment or `agent.env`.
- Without `console.json` the console does nothing: no request to any hub, nothing in the journal above debug level. The
  agent's start log and its cycle are as they were. A missing file is logged at debug level only; any other reason
  for "off" is logged once as a warning per change of reason.

The agent reads the file every 60 seconds while the console is off, before every attach, and every 10 seconds during a
session. `infra-agent check-config` prints one line, `console: off (<reason>)` or `console: on (hub <host:port>, N keys,
actions)`; it never changes the exit code. The console is not started by `run --once`.

### The loop

1. Read the settings. If off, wait 60 seconds.
2. If this hub answered 404 before (it has no console endpoints: an older hub, or one whose `console` block is not there
   yet), leave it alone: for a minute the first time, then twice as long each time, up to an hour. An attach that the hub
   accepts starts that count again.
3. `POST /v1/challenge` (format 2) to the console hub, then attach with that nonce.
4. A `204` means nobody asked during the hold (4 minutes): attach again after 1 second. A `204` that comes much sooner
   than the hold (under 30 seconds) is not a normal hold: the next attach waits 15 seconds, then twice as long each time
   up to 5 minutes, so that a hub cannot make the agent do two handshakes a second. A hold of normal length, or a session,
   starts that count again. A `200` is a pairing: run the session.
5. An error backs off from 15 seconds, doubling to 5 minutes, with jitter.
6. A session that failed before `ready` (pin, authentication, protocol) backs off from 30 seconds, doubling to 10
   minutes, and tells the hubs `refused` at most once per step, so a hostile hub that pairs garbage in a loop gets a
   slow, recorded loop.

The console runs beside the apply cycle with its own HTTP client and shares only the read-only identity, the infra
lock file and the log handler. A panic inside it is caught, logged as `console stopped by a fault`, ends the session
and waits a minute. A restart of the agent, or SIGTERM, ends an open session (see "When the session ends during an
action" below for what happens to an action that is running).

## Hub side

Hub config gets an optional block:

```json
"console": {"socket": "/run/infra-hub-console/console.sock"}
```

The path must be absolute and at most 93 bytes (a unix socket address holds 107; the hub makes the socket in a temporary
directory next to its name first, which needs the rest). Without the block the hub has no console socket and answers
`/v1/console/attach/...` with the same 404 as any unknown path. A hub of this version always accepts witness events at
`POST /v1/console/event`, with or without a socket, so a second hub that carries no console traffic still records them.
`infra-hub check-config` appends `, console socket <path>` to its `config ok` line when the socket is set.

The socket is made inside a fresh temporary directory (mode `0700`, next to the final name, removed again at once), set to
`0660` there and only then moved to its name, so it is never visible with another mode and the process's umask is not
touched. A socket left behind by a hub that died is replaced by the move. If the path exists and is not a socket, the
hub logs an error, leaves the console off and does not touch the file. The socket is removed when the hub stops. Who may
connect is decided by the directory and its group. At most 8 connections that are not yet a session are served at once; a connection
that is handed to a session stops counting, so the sessions are limited by the 32 below and nothing else. A socket error is
logged and the console stays off; it never stops the hub.

Limits: one attached request per host (a newer one replaces the older, which gets `204`), one active session per host,
32 sessions in all, 64 MiB per direction per session, and 52 minutes for a session (30 of session, 20 for the longest
action, 2 of grace). The hub logs `console session started` and `console session ended` with the host, session id, byte
counts and seconds, never content. When a session ends the hub gives up whatever it was still writing to the agent and
frees the host at once, even if the agent has stopped reading.

## The wire protocol

### 1. Agent to hub: attach

`POST /v1/console/attach/<host>` over HTTP/2 only (`400 http2_required` otherwise).

- Header `X-Infra-Nonce: <64 hex>`: a nonce from `POST /v1/challenge`, consumed as `/v1/report` consumes it. A bad
  nonce or an unknown host is the same `401 bad_nonce`, with no reason.
- `Content-Type: application/octet-stream`. The request body is a stream that stays empty until the session is paired.
- Rate limit per address: 12 a minute, burst 10.
- No pairing before the hold ends: `204 No Content`, empty body.
- Paired: `200` with header `X-Infra-Console-Session: <32 hex>` (the hub's session id), flushed at once. From then on
  the request body carries agent-to-Rackbook bytes and the response body Rackbook-to-agent bytes, flushed after every write.
- A hub without the console answers `404` with code `not_found` (or none): the agent leaves it alone for a minute, then
  twice as long each time up to an hour (step 2 of the loop above).

### 2. Agent to every hub: witness event

`POST /v1/console/event`, JSON, at most 4 KiB, strict (no other fields):

```json
{"apiVersion":"v1","host":"web1","nonce":"<64 hex>",
 "event":{"kind":"start","session":"<32 hex or empty>","who":"alice@example.org","ref":"a1b2",
          "time":"2026-12-11T10:00:00Z","reason":"","actions":["unit.restart"]}}
```

- `kind` is `start`, `end` or `refused`; `time` is RFC 3339 (required); `who` at most 256 bytes; `ref` matches
  `^[A-Za-z0-9._-]{0,64}$`; `reason` at most 200 bytes; `actions` at most 64 names, each matching
  `^[a-z][a-z0-9_.-]{0,63}$`. Text is valid UTF-8 without control characters.
- Answers: `200 {"apiVersion":"v1","status":"ok"}`, `401 bad_nonce`, `400 bad_event`, `413 too_large`,
  `429 rate_limited` (30 a minute, burst 10).
- The agent sends each event from its own goroutine: one challenge, one event, 30 seconds, one retry after 30 seconds,
  failures logged as warnings. `start` and `refused` do not make the session wait. The `end` before a reboot is the
  one send the agent waits for: up to 5 seconds, for it and for every earlier event still on its way (from this session
  or another, `refused` included), whose retry is not left to wait out its 30 seconds but goes at once (so a hub that is
  down for a moment may miss such an event, which it would have had only if the reboot failed). An older hub's 404 is
  logged at debug level and dropped.
- The hub keeps the newest 20 events per host and shows them as `hosts[].console` in `infra-hub status -o json` and as
  one `console:` line per host in the text status. Hosts without events look as before.

### 3. Rackbook to hub: the unix socket

A plain line protocol, not HTTP. The client writes one JSON line of at most 1 KiB within 5 seconds:

```
{"apiVersion":"v1","op":"connect","host":"web1"}
{"apiVersion":"v1","op":"hosts"}
```

The hub answers one JSON line:

```
{"apiVersion":"v1","ok":true,"session":"<32 hex>"}              after this the connection is the raw byte stream
{"apiVersion":"v1","ok":true,"listening":["web1"]}               then the hub closes
{"apiVersion":"v1","ok":false,"error":{"code":"not_listening"}}  then the hub closes
```

Error codes: `not_listening`, `busy` (the host has an active session), `unknown_host`, `bad_request`, `too_many`.
`connect` waits up to 10 seconds for a listener, to cover the gap between two holds. The hub answers `ok:true` only after
it has told the agent (`200`, flushed). Read the answer line one byte at a time: the agent's TLS bytes may follow it
at once.

### 4. The TLS session

- Rackbook is the TLS server: TLS 1.3 only, a self-signed Ed25519 certificate made from its console key, ALPN
  `infra-console/1`. The agent sends server name `rackbook-console` (a label only), requires TLS 1.3 and that ALPN, and
  accepts the certificate only if its SPKI hash is one of `rackbookKeys` (the same `sha256//` pin form as the hubs).
- The agent pings the hub connection every 45 seconds (15 seconds to answer) to keep NAT entries alive.

### 5. Authentication of the agent

Within 20 seconds of the handshake Rackbook sends:

```
{"type":"auth","challenge":"<armored age file>"}
```

The challenge is age-encrypted (armored) to the host's age public key. Its plaintext is exactly 86 bytes:

| Bytes | Content |
| --- | --- |
| 0 to 21 | the ASCII text `infra-console auth v1` followed by a line feed (22 bytes) |
| 22 to 53 | `ekm`, 32 bytes: `ExportKeyingMaterial("EXPORTER-infra-console-auth-v1", nil, 32)` of this TLS session |
| 54 to 85 | a random nonce, 32 bytes |

The agent decrypts with a cap of 87 bytes and requires exactly 86 bytes, the prefix, and `ekm` equal (constant time) to
its own exporter value. Only then does it answer:

```
{"type":"auth","host":"web1","nonce":"<64 hex of the nonce>"}
```

Rackbook must check that the host and the nonce are the ones it sent. Anything else (a bare 32 byte plaintext, a hub
challenge, another session's `ekm`, a different length) is refused and nothing is answered.

### 6. Messages

Each message is one JSON object on one line, at most 64 KiB (without the line feed). Every message has `type`. A message
with a field the agent does not know, or with anything after the JSON object on its line, is refused. An unknown type, an
invalid line or an oversize line ends the session with reason `protocol`: the `end` message and the audit line carry
exactly `protocol`, and what was wrong is only in the agent's own log (a warning, `console protocol error`). Each side
serializes its writes.

The agent never sends a line longer than the limit: if one would be, it is not sent and the session ends with reason
`internal`. A write to the peer that takes longer than 30 seconds closes the connection (the stream has no deadlines of
its own), so a peer that stops reading cannot hold the agent. The agent ends a session with `end` and then the TLS
`close_notify`, each under that limit.

| Step | From | Message |
| --- | --- | --- |
| 1 | Rackbook | `{"type":"auth","challenge":"..."}` |
| 2 | agent | `{"type":"auth","host":"web1","nonce":"<64 hex>"}` |
| 3 | Rackbook | `{"type":"hello","who":"alice@example.org","ref":"a1b2"}`, within 20 seconds of step 2 |
| 4 | agent | `{"type":"ready","host":"web1","session":"<hub sid>","capabilities":["actions"],"actions":[...],"limits":{"sessionSeconds":1800,"idleSeconds":600},"expiresAt":"<RFC 3339>"}` |
| 5 | Rackbook | `{"type":"run","id":N,"action":"unit.restart","args":{...}}`: `id` strictly increasing, 1 to 2147483647; one action at a time (a `run` during another is answered `busy`; once `done` for an id has been sent, the next `run` is accepted: the action no longer counts as running from before `done` is written) |
| 5a | agent | `{"type":"started","id":N}` |
| 5b | agent | `{"type":"output","id":N,"data":"..."}`: sent as the program's output is read, with no fixed delay; invalid UTF-8 is replaced by U+FFFD (3 bytes), and then `data` is at most 16 KiB; a chunk whose JSON would not fit a line is split in two |
| 5c | agent | `{"type":"done","id":N,"ok":true,"exit":0,"tookMs":120,"truncated":false,"result":{...},"error":{"code":"...","message":"..."}}`; `result` and `error` are optional |
| 6 | Rackbook | `{"type":"cancel","id":N}`: answered with `{"type":"error","id":N,"code":"not_cancellable"\|"not_found","message":"..."}` when it cannot be done |
| 7 | either | `{"type":"end","reason":"..."}`, then the TLS close |

- `who` is 1 to 256 bytes of valid UTF-8, no control characters, no leading or trailing space. `ref` is Rackbook's audit
  id and matches `^[A-Za-z0-9._-]{0,64}$`. Anything else ends the session (`refused`, reason `protocol`).
- Error codes: `bad_request`, `refused`, `denied`, `busy`, `timeout`, `failed`, `not_cancellable`, `not_found`,
  `internal`.
- Timers, on the agent: the absolute limit is `sessionSeconds`; the idle limit is `idleSeconds` since the last action
  ended (the clock is paused while an action runs). When a limit arrives during an action that cannot be cancelled
  (`apt.upgrade`, `packages.repair`, `system.reboot`), the session ends as soon as that action finishes; the action's own
  timeout bounds the wait. An action that can be cancelled is cancelled.

### When the session ends during an action

An action that can be cancelled (everything but `apt.upgrade`, `packages.repair` and `system.reboot`) ends with its
session: it gets SIGTERM and then SIGKILL after 10 seconds, as for a timeout.

An action that cannot be cancelled never ends with its session, and what happens depends on why the session is ending:

- **The peer disconnects, a limit passes, the settings change, console.off appears, or the peer sends `end`.** The agent
  stays in that session until the action has finished, up to 20 minutes (its own timeout). It does not listen
  meanwhile: the hub has no request of this agent to pair, so it answers a `connect` for the host with `not_listening`.
  The program runs to its end, holds the infra lock until then, and its `result` line is written to the journal. Its
  output and its `done` are sent only while the connection is there and dropped if it is not. Only after the action
  has finished does the agent send `end` (to nobody, if the peer has gone), write the `end` audit line and the hub event,
  and listen again. A `run` in the meantime is answered `busy` (the action is still running).
- **A fault elsewhere in the console.** The session ends at once and the program carries on alone, with the lock held.
  The console may then listen again after its one minute of back-off; a session that starts meanwhile can look
  (`unit.status`, `journal.tail`, `apt.upgradable`) but is answered `refused` ("another console action is still running")
  for any action that needs the lock. The result line of the first program is still written when it ends.
- **The agent itself stops (SIGTERM, a restart).** The program's process group gets SIGTERM, and SIGKILL after 10
  seconds if it is still there; its output is read for 2 more seconds, and then its `result` line is written (an interrupted
  upgrade has `ok=false`, error `failed`). The agent waits for the console for up to 15 seconds (10 + 2 + a margin)
  before it exits. This runs at the same time as the agent's own wait for ansible (30 seconds), and the example unit has
  `TimeoutStopSec=60` (with `KillMode=mixed`), which leaves room for both; systemd ends what is left after that. A package
  install that is cut off this way can leave dpkg half way: `packages.repair` is the remedy.

A `system.reboot` that went through ends its session with the reason `reboot` and keeps the lock (see below).

## The actions

All run with an absolute path, no shell, in their own process group, stdin from `/dev/null`, stdout and stderr merged,
and a clean environment: `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LANG=C.UTF-8`, `HOME=/root`, `SYSTEMD_COLORS=0`,
`SYSTEMD_PAGER=`. On timeout or cancel the group gets SIGTERM, then SIGKILL after 10 seconds. Output beyond the cap is
dropped (the program keeps running) and `truncated` is true. Arguments are decoded strictly per action; an unknown one
is `bad_request`. No option ever comes from the caller.

| Action | Arguments | argv | Timeout | Output cap | Infra lock |
| --- | --- | --- | --- | --- | --- |
| `system.reboot` | none | `systemctl reboot` | 30 s | 16 KiB | yes, kept for up to 10 minutes |
| `unit.status` | `unit` | `systemctl status --no-pager --full --lines=20 -- UNIT` | 30 s | 256 KiB | no |
| `unit.restart` | `unit` (a service, not the agent's own) | first `systemctl show -p Id --value -- UNIT` (10 s, 4 KiB), then `systemctl restart -- UNIT` | 120 s | 64 KiB | yes |
| `journal.tail` | `lines` 1 to 1000 (default 200); optional `unit`; optional `priority` | `journalctl --no-pager --output=short-iso --lines=N [--unit=UNIT] [--priority=P]` | 30 s | 1 MiB | no |
| `apt.update` | none | `apt-get --quiet -o DPkg::Lock::Timeout=120 update` | 10 min | 1 MiB | yes |
| `apt.upgradable` | none | `apt-get --simulate --quiet --with-new-pkgs upgrade` | 2 min | 1 MiB | no |
| `apt.upgrade` | none | `apt-get --quiet --yes --with-new-pkgs -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade` | 20 min | 1 MiB | yes |
| `packages.repair` | none | `dpkg --configure -a --force-confdef --force-confold` | 20 min | 1 MiB | yes |

Argument forms:

- `unit` for `unit.status` and `journal.tail`: `^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,199}\.(service|socket|timer|mount|target|path)$`.
  For `unit.restart` it must end in `.service`. A backslash or a leading `-` is refused.
- `priority`: `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info`, `debug` or `0` to `7`.

Details:

- **The infra lock.** The actions marked "yes" take `/var/lib/infra/lock`, the lock the configuration cycle takes
  around ansible, without waiting. If a configuration run holds it, the answer is `refused` ("a configuration run is in
  progress"); there is no override. While the console holds it, a cycle waits (up to 30 minutes) and then applies. Every action timeout is below
  that wait (the longest are 20 minutes, for upgrade and repair). The lock is let go as soon as the program has ended, before its last
  output is delivered. For 2 seconds after the console let go of it, an action that needs it is refused (`refused`, "the
  infra lock was let go a moment ago; a configuration run may be waiting for it, try again in a few seconds"): a waiting
  run looks for the lock a few times a second, and two console actions in a row would keep it out. Read-only actions take
  no lock.
- **`system.reboot`** takes the lock, writes the audit line, sends `done` with `{"note":"rebooting"}`, tells every hub
  `end` (waiting at most 5 seconds, also for earlier events still on their way), then runs `systemctl reboot` with the
  lock still held. Nothing is sent to the peer for that id after `done`: the text the command prints goes to the agent's
  log, not to an `output` message. None of this depends on the peer: the audit line is written, and the command runs,
  whether or not `done` could be delivered. If the
  command fails, the peer has already been told `done` with `ok: true` and `rebooting`, so the failure is recorded
  afterwards: the lock is let go, a second `result` line for the same id is written (`ok=false`, the error, and the
  first 1 KiB of the command's text in `output`), every hub is sent a second `end` event with the reason `reboot failed`
  (the first one said `reboot`), the agent logs an error, and the session ends with `end` reason `reboot failed` (the
  `end` message and the `end` audit line). The agent listens again after that. If it succeeds the lock stays held and the agent does not listen, so that no
  configuration run starts while the host goes down; if the host is still up 10 minutes later, the agent logs an error,
  lets the lock go and listens again.
- **`unit.status`** treats exit codes 0 to 3 as success; exit 4 is `not_found`.
- **`unit.restart`**: the unit is first looked up with `systemctl show`, and a unit whose canonical name (the `Id`, which
  an alias resolves to) is `infra-agent.service` is refused (`denied`), as is a lookup that fails (`systemctl show` cannot run, times out or prints nothing). A unit that does not exist passes the lookup (systemd answers with the name it was asked for), and the restart then fails: the answer is `failed`, not `denied`. The lock is taken first and the lookup runs with it held (it is
  let go when the lookup refuses), so nothing at all runs while a configuration run holds the lock. If the restart's timeout
  passes, systemd's job carries on and the answer says so.
- **`apt.upgradable`** returns `result.packages`, a list of `{"name","current","candidate","origin"}`, `result.total`, the
  number of packages apt would install, and `result.more`, true when the list was cut. A package that is new has `current`
  empty. At most 300 packages are listed, and fewer when their JSON would pass about 40 KiB; every text is cut at 200
  bytes. The whole answer always fits a line.
- **`apt.upgrade`** cannot be cancelled. It upgrades everything and installs new dependencies but never removes
  packages. The environment adds `DEBIAN_FRONTEND=noninteractive`, `APT_LISTCHANGES_FRONTEND=none`,
  `UCF_FORCE_CONFFOLD=1` and `NEEDRESTART_MODE=l` (needrestart only lists services and never restarts `infra-agent` in
  the middle of an upgrade). A configuration file changed on the machine keeps the local version; an unchanged one takes
  the maintainer's. The configuration repository puts back the files it manages anyway.
- **`packages.repair`** (`dpkg --configure -a`) is the remedy for an interrupted package install, which is what a
  stopped agent can leave behind (see the limits below). It cannot be cancelled and uses the same environment.

## Audit

### The journal on the machine

A separate logger with the agent's log format and its level fixed at info, so that `INFRA_AGENT_LOG_LEVEL=warn` cannot
drop audit lines. Every line has message `console` and the keys `event`, `session`, `who`, `ref` and `hub`:

| `event` | Extra keys |
| --- | --- |
| `start` | `capabilities` |
| `action` | `id`, `action`, `args` (the compact JSON of the validated arguments) |
| `result` | `id`, `action`, `ok`, `exit`, `took`, `truncated`, `error` (the second line of a failed reboot also has `output`) |
| `end` | `reason`, `actions`, `seconds` |
| `refused` | `reason`: `pin`, `auth`, `protocol` or `timeout` |

```
level=INFO msg=console event=action session=3f... who=alice@example.org ref=a1b2 action=unit.restart args={"unit":"nginx.service"} hub=https://10.0.0.1:11883
```

Find them with `journalctl -t infra-agent --grep 'msg=console'`.

- Every `run` message that is well formed gets exactly one `result` line, whatever the answer: a bad argument, an
  unknown action, `denied`, `busy` (another action is running), `refused`, a failure, a success. The `result` line is
  written by the agent when the program has ended, whether or not the answer could be delivered. Which refusals have
  which other lines:
  - No `action` line and no `started` message, only the `result` line and `done`: a run in order that is answered
    `busy` (another action is running) or `refused` ("the session is ending"); a bad argument or an unknown action
    (`bad_request`); and `unit.restart` of the agent's own name (`denied`, from the name in the request).
  - An `action` line, a `started` message, the `result` line and `done`: every refusal that is found after the action was
    accepted. That is a run refused because the infra lock is held by a configuration run or by another console
    action (`refused`), or because it was let go less than 2 seconds ago (`refused`, the cool-down), and `unit.restart`
    of a unit whose canonical name is the agent's (`denied`, from the lookup).
  - The exception to "exactly one": a `system.reboot` whose command fails has a second `result` line for the same id
    (see `system.reboot`). An action that panics inside the agent still gets its one line (`ok=false`, error `internal`;
    none is added if the action had written its line already) and the session ends as a fault.
- Not audited one by one: `cancel` messages and their `error` answers, and a message that breaks the protocol (the `end`
  line carries the reason `protocol`; the detail is in the agent's log). A session that was refused before `ready` has a
  `refused` line.
- The action name in a line is cut at 64 bytes (it comes from the peer).

### The hubs

Every hub of the token gets `start`, `end` and `refused` events (above) and shows them in its status.

## Rolling it out

1. Upgrade every hub first. An older hub refuses a hub config with a `console` key (strict decoding), so do not add the key
   to a hub before it runs this release; an older hub also has no console endpoints, which an agent treats as "leave it
   alone" (a minute, doubling to an hour). A machine that gets its `console.json` before its hub has the `console` block
   listens again after at most about as long as the hub was behind, never more than an hour; restarting the agent makes
   it ask at once.
2. Upgrade the agents, one machine at a time. Nothing changes on a machine without `console.json`.
3. Add the `console` block to the hub that sits beside Rackbook, with a socket directory that Rackbook can reach.
4. Give machines a `console.json`, the development machines first; the machine that runs Rackbook and the main hub last.

## Known limits

- A session ends when the agent restarts or stops. Stopping the agent while `apt.upgrade` runs sends SIGTERM to apt and
  can leave dpkg half way, and systemd ends what is left after `TimeoutStopSec`; `packages.repair` fixes that.
- `who` and `ref` are Rackbook's statement; the agent cannot check them.
- The 30 minute limit can be exceeded by one action that cannot be cancelled, up to its own timeout (20 minutes).
- No terminal, no file access and no package install or removal in phase 1.
