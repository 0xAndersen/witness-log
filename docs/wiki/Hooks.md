# Hooks: record a coding agent's tool calls from its hook system

Claude Code (and other coding agents) can run a command before and after
every tool call, with the event as JSON on stdin. `witness-log-hook` turns
that event into a leaf. Because a hook is a fresh process each time, and a
journal admits one writer, the hook does not open the journal itself: it
sends the event to `witness-log-hookd`, a small daemon that holds the
journal open behind a Unix socket. Both ship in the `witness-log` Python
package (stdlib only; Unix sockets, so not Windows). The `witness-log` CLI
(0.7.4+) has a native client, `witness-log hook`, that takes the same
flags and records the same leaves without starting Python on every event
([below](#native-client-witness-log-hook)).

<!-- doctest -->
```sh
pip install witness-log
witness-log-hook install claude-code --journal ~/.witness-log/claude-code.jsonl
```

prints (and does not write) the entries for `.claude/settings.json`, with
the journal path your shell expanded and absolute paths for the commands
(0.7.3+: a bare `witness-log-hook` is "command not found" when the host's
PATH lacks your virtual environment, and Claude Code treats that as a
non-blocking hook error, so nothing is recorded and nobody notices). With
a `witness-log` binary that has the `hook` command on PATH (0.7.4+) the
command is the native client; `install --python` prints the Python hook
instead:

```
# Claude Code: merge into .claude/settings.json (project) or ~/.claude/settings.json (user).
# Every tool call becomes an intent leaf (PreToolUse) and a result leaf (PostToolUse).
# Native client (witness-log hook): no Python start per event; it takes the same flags and records the
# same leaves as witness-log-hook. Pass --python to install to print the Python command instead.
# Without --strict the hook FAILS OPEN: when an event cannot be journaled the tool call still runs
# (a warning goes to stderr). Add --strict to block the tool call instead.
# Nothing is witnessed without --directory <trusted.json> --submit-every N; only history that
# witnesses cosigned survives an agent that can write the journal (see docs/wiki/Hooks.md).
# Once the journal exists, run install again (or add --expect-identity <its identity>) so a
# deleted journal is never silently replaced by a new identity.
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "",
        "hooks": [
          {
            "type": "command",
            "command": "/usr/local/bin/witness-log hook --autostart --journal /home/you/.witness-log/claude-code.jsonl --python-hook /home/you/venv/bin/witness-log-hook",
            "timeout": 60
          }
        ]
      }
    ],
    "PostToolUse": [ ...the same command... ]
  }
}
```

For security use, ask for the full set once the journal exists (the
identity is read from it):

```sh
witness-log-hook install claude-code --journal ~/.witness-log/claude-code.jsonl \
    --strict --directory /etc/witness-log/trusted.json --submit-every 1
# command: /usr/local/bin/witness-log hook --autostart --journal ... --directory ... \
#          --submit-every 1 --expect-identity <64 hex> --strict --python-hook ...
```

`--autostart` starts the daemon on the first call if none is listening.
From then on every tool call is an intent leaf (`PreToolUse`) and a result
leaf (`PostToolUse`), fsynced before the hook returns. Each entry sets the
host's `"timeout"` to 60 s, above the hook's own deadline (`--timeout`,
default 30 s), so the hook decides (exit 2 under `--strict`) rather than
the host killing it. `install` warns about a command this account can
change (a `witness-log` in `~/.cargo/bin`, a virtual environment in your
home): an agent running as you could replace it.

> **What this protects against, and what it does not.** In this setup the
> hook, the daemon and the agent run as the same OS user, so the agent can
> read the identity seed (unless sealed via `WITNESS_LOG_IDENTITY_SEED_ENV`,
> and even then from the daemon's environment), kill the daemon, and
> delete or rewrite the journal and its state. **Only history witnesses
> already cosigned survives that:** a rewrite of it is caught (witnesses
> refuse it with 422, and a verifier holding the cosigned head reports it),
> while everything after the last cosigned head can be erased without
> trace: up to N−1 tool events with `--submit-every N`, everything without
> `--directory`. `--strict` blocks a tool call only when its intent cannot
> be *journaled*; [`--require-witnessed`](#witnessed-before-the-tool-runs---require-witnessed)
> also blocks it until witnesses have *cosigned* it. Both hold against
> failures and against an agent that leaves its hooks alone, **not against
> one that kills them**: the hook runs in the agent's account, and a
> killed hook does not block the tool. `--expect-identity` stops a deleted
> journal from being replaced by a fresh identity that open-enrollment
> witnesses would cosign; the deletion itself is visible only to whoever
> holds the cosigned head. To take the recorder out of the agent's reach,
> run it in [a separate account](#recorder-in-a-separate-account); to make
> the gate hold against an agent with a shell, see
> [Against an agent with a shell](#against-an-agent-with-a-shell).

An agent built on the Claude Agent SDK gets the same payloads in process,
with no hook command and no daemon:
`ClaudeAgentOptions(hooks=witness_hooks(log))` from
`witness_log.integrations.claude_agent_sdk` (see
[Framework guides](Framework-Guides#claude-agent-sdk)).

## What is recorded

Claude Code's event (`session_id`, `transcript_path`, `cwd`,
`hook_event_name`, `tool_name`, `tool_input`, plus `tool_response` on
`PostToolUse` and `tool_use_id` where the version provides it) becomes:

```
PreToolUse  -> intent leaf:  canonical_json({"profile": "hook.claude-code v1", "event": "PreToolUse",
                                              "session_id", "tool_name", "tool_input", ["tool_use_id"], ["cwd"]})
PostToolUse -> result leaf:  the same plus "tool_response"
other event -> memory leaf:  the same plus every other field of the event
```

`transcript_path` is never recorded. The generic shape
`{"tool": ..., "args": ..., "result": ...}` becomes `{"profile":
"hook.generic v1", "tool", "args", ["result"]}` (intent without `result`,
result with it; `"kind"` in the event or `--kind` overrides). Events that
carry `tool_name`/`tool_input` (and `tool_response` or `output`) without a
`hook_event_name` are read the generic way. Anything else is recorded
whole as a memory leaf under `{"profile": "hook.generic v1", "event":
...}`, so an unexpected shape is still on the record. An event canonical
JSON cannot hold exactly (`NaN` or `Infinity`, which Python's `json`
accepts, or nesting deeper than 400 levels) is recorded as `{"profile",
"inexact": <why>, "event_raw": <the text read from stdin>}`, which binds
the exact input.

The daemon builds the leaf (0.7.4+): the hook sends the text it read from
stdin (the `event` op) and `witness-log-hookd` applies the rules above, so
the Python hook and the native client, which send the same request, record
the same leaf for the same input. A hook talking to an older daemon builds
the leaf itself and sends it with `append`, as through 0.7.3.

Payloads are RFC 8785 canonical JSON, salted per leaf: `log.forget(i)`
erases one, `log.disclose(i)` reveals one to an auditor, and the daemon's
`export` writes a dossier anyone can verify with `witness-log verify`.

## Failure policy

The hook exits 0 whatever happens (daemon missing, socket refused,
malformed stdin), writing the reason to stderr, so a problem with the
audit trail never blocks the agent: it fails open. With `--strict` it
exits 2 instead; Claude Code then blocks the tool call and shows the model
the reason. Use `--strict` where an unrecorded action is worse than a
stopped one, which is any security use. `--require-witnessed` implies
`--strict` and also exits 2 for an intent witnesses have not cosigned.

Failures are explicit (0.7.3+): a socket path over the OS limit (about
104–108 bytes, including the daemon's staging name) is reported before
anything starts; an autostarted daemon's stderr goes to `<socket>.log`
(mode `0600`, next to the socket), and a daemon that does not come up is
reported with that path and its last lines (it used to be "did not come
up within 5s"); and nothing that fails opens the journal, which used to
append a key binding on every retry. With `--expect-identity <hex>` (hook
and daemon) nothing is recorded under any other identity: the daemon
refuses a journal bound to another key, refuses to create a journal (a
new identity) where the expected one was deleted unless the seed in
`WITNESS_LOG_IDENTITY_SEED_ENV` is that identity, and the hook refuses a
running daemon with another identity. The daemon's `submit` op answers
`ok: true` only when at least `--min-witnesses` (default 2) cosigned;
`refused` lists the witnesses that answered 422, meaning the journal
contradicts what they already cosigned (it was rewritten, truncated or
replaced), and a failed round is logged.

## Native client: `witness-log hook`

The host starts a hook process for every event, two per tool call. The
Python hook pays an interpreter start each time; `witness-log hook`, in
the Rust CLI, does not. Measured on a 2-CPU Linux machine with
`benches/hook_latency.py` (200 Claude Code events per client, alternating
`PreToolUse` and `PostToolUse`, one running daemon, wall clock per event
including process start; the range of three runs):

| client | median | p95 |
|---|---|---|
| `witness-log-hook` (Python) | 104–119 ms | 132–164 ms |
| `witness-log hook` (native) | 2.2–2.8 ms | 2.5–3.8 ms |
| Python, `--require-witnessed`, `PreToolUse` (3 local witnesses) | 127–143 ms | 160–207 ms |
| native, `--require-witnessed`, `PreToolUse` (3 local witnesses) | 23–27 ms | 48–63 ms |

(`PostToolUse` with `--require-witnessed` costs what it costs without it.)

It is a drop-in: the same flags (`--socket`, `--journal`, `--autostart`,
`--directory`, `--submit-every`, `--min-witnesses`, `--expect-identity`,
`--kind`, `--strict`, `--daemon-user`, `--require-witnessed`), the same
stdin formats (the daemon parses them, see above), the same checks before
anything is sent (socket path length, the per-user fallback directory,
the socket file's owner, the listening process's uid: `SO_PEERCRED` on
Linux, `getpeereid` on macOS and the BSDs), the same exit codes, and the
same `witness-log-hook: WARNING: this event was not recorded in the audit
trail: <why>` line. Everything it prints is escaped for the terminal,
replies are read up to 1 MiB, and the whole run has one deadline
(`--timeout`, default 30 s; connecting and sending at most 10 s of it),
as the Python hook's. Not accepted: argparse's abbreviations
(`--sock`), and stdin that is not UTF-8 (not recorded, as with the Python
hook under a UTF-8 locale).

It does not start the daemon. With `--autostart` and nothing listening it
executes the Python hook with the same arguments and stdin
(`--python-hook PATH`, else `witness-log-hook` next to the binary or on
PATH), which starts the daemon and records the event; only that cold
start pays for Python. The hand-over sets `WITNESS_LOG_HOOK_HANDOVER`, and
a native client that finds it set never hands over again, so a
misconfigured `--python-hook` cannot loop. A daemon older than the `event`
op is handed the event the same way. On Windows `witness-log hook` exits
2 and points to `witness-log-hook`.

## Witnessed before the tool runs: `--require-witnessed`

`--submit-every 1` witnesses every event, but the hook returns once the
event is journaled. With `--require-witnessed` (hook; implies `--strict`)
a `PreToolUse` event waits until witnesses cover its intent leaf: the
daemon appends it, runs a witnessing round (parallel events share one),
and answers `covered` when at least `--min-witnesses` cosigned a head that
includes the leaf **and** that checkpoint verifies WITNESSED against the
daemon's `--directory` (two independent operators; `--subject-org`'s own
witnesses do not count). A count of cosignatures alone is not enough: one
witness with `--min-witnesses 1` is a successful round, but not covered.
Otherwise (a witness refuses with 422, too few answer, the verdict falls
short, or the time runs out) the hook prints `witness-log-hook: BLOCKED:
intent <n> is recorded, but witnesses have not cosigned it, so the tool
must not run: <why>` and exits 2.

The gate fails closed. The daemon also holds every event it cannot
*certainly* classify as a result or memory event: an event `json` cannot
parse (a tool input nested 20,000 levels deep, which the agent writes)
gets its kind from the event's top-level members, read without recursion,
never lower than the host framed it, and is witnessed whatever that kind.
The hook lets a tool run only when the reply says `covered: true` or,
explicitly, `needs_witness: false`; anything else blocks. Results the
daemon parsed are not held: the next intent's round covers them. The
daemon needs `--directory`; one without it blocks every intent.

Time: the daemon's wait starts when the request arrives and ends at
`witness-log-hookd --witness-timeout` (default 15 s) or at the deadline
the hook sends, whichever comes first; the hook's whole run is bounded by
`--timeout` (default 30 s), below the `"timeout": 60` that `install`
gives Claude Code. A hook the host kills (for its timeout, or a signal)
does not block the tool, so the hook must finish first.

This gate holds against failures (witnesses down or refusing, a recorder
gone) and against an agent that does not interfere with its hooks. **It
does not hold against an agent with a shell in the hook's account and
PID namespace**: an independent test killed 20 of 20 such hooks with a
background `pkill -KILL -f 'witness-log hook'` loop (exit 137, which the
host treats as a non-blocking error) and 5 events were never recorded.
Make it hold with the next section.

## Against an agent with a shell

The hook process runs in the host's account, and the host reads its hook
configuration from files. An agent that can run shell commands as that
account can kill the hook, edit the configuration, or replace a hook
binary it can write. For `--strict` and `--require-witnessed` to bind
such an agent, all of these must hold:

1. **The recorder runs in its own account** ([next
   section](#recorder-in-a-separate-account)), so the journal, the seed
   and the daemon are out of the agent's reach.
2. **The hook binaries are root-owned**: `/usr/local/bin/witness-log` and
   a root-owned Python environment (`/opt/witness-log`), in directories
   only root can write. Not `~/.cargo/bin` or a virtual environment in
   your home: `install` warns when a command it prints is one this account
   can change.
3. **The hook configuration is where the agent cannot write it**: your
   host's managed (administrator) settings, a root-owned file, rather than
   a project's or the user's own settings, which the agent can edit. Check
   your host's documentation for where managed settings live and whether
   they can keep user or project settings from removing the hooks.
4. **The agent's tools cannot signal the hook process**: run them in a
   sandbox or container with its own PID namespace, or as another account
   than the host and its hooks. A shell that shares the hook's account and
   PID namespace can kill it. Check that your sandbox gives tools their
   own PID namespace; not every one does.
5. **The hook is strict**: `--strict --require-witnessed`, `--daemon-user`
   and `--expect-identity` pinned, `--timeout` below the host's hook
   timeout (`install` does this).
6. **Test it from the agent's side**: as the agent would, run `pkill -f
   'witness-log hook'`, `kill` the recorder, and try to write the settings
   file and the binaries; each must fail.

What remains: an agent can still describe its actions falsely in what the
host sends (the content is the host's), and whoever can become root or the
recorder account is out of scope.

## Recorder in a separate account

Run the daemon as its own system user and the agent's hooks as clients:
the agent's account then cannot read the identity seed or the journal,
stop the recorder, or rewrite what it recorded. The daemon takes
`--allow-client USER` (repeatable; a name or a uid) and keeps everyone
else out:

- `--socket` is required; its directory must be the recorder's own and
  writable by no one else, and every directory above it must be owned by
  root or the recorder and not writable by its group or others (sticky
  directories such as `/tmp` excepted): the daemon refuses to start
  otherwise, and a hook with `--daemon-user` refuses to connect (it checks
  the path after resolving symlinks, so give it the real socket path, not
  one through a link; the peer-uid check below still stops a fake
  recorder). The
  daemon makes the directory `0750` and the socket `0660`, both with group
  `--socket-group` (default: its primary group), the group the allowed
  users are in. Nothing is world-accessible.
- Every connection's peer uid (`SO_PEERCRED` on Linux, `getpeereid` on
  macOS and the BSDs) must be the daemon's own or an allowed client's;
  anyone else, including another member of the group, is answered with an
  error and disconnected before a request is read. A platform without
  peer credentials cannot run `--allow-client`, and a hook with
  `--daemon-user` refuses a daemon whose uid it cannot read.
- Each event records which account sent it: its payload gets
  `"recorded_from": {"uid": 1001, "user": "alice"}` (the uid the kernel
  reports; `user` when the uid has a name), so with several
  `--allow-client` accounts every leaf says whose agent it came from. The
  daemon sets it; a client's own `recorded_from` is refused. It is part of
  the committed payload (disclosed with it), not a new leaf field, so the
  leaf format and every verifier are unchanged. One recorder (and one
  journal, one identity) **per account** is still the stronger setup: no
  account's events share a history, or a connection limit, with
  another's.
- Connections are limited: `--max-connections` (default 256) in all and
  `--max-connections-per-user` (default 32) per account; extras get a
  short error and are closed at once, each request must arrive within
  10 s, and an `accept()` failure (out of descriptors, say) is logged and
  retried, never the end of the daemon (only `shutdown` or SIGTERM is). An
  account that opens connections without end locks out only itself.
- A client account gets only what recording needs:

| op | recorder's own account | allowed client | why |
|---|---|---|---|
| `event` | yes | yes | what hooks send (0.7.4+), with `require_witnessed` |
| `append` | yes | yes | what hooks sent through 0.7.3 |
| `status` | yes | yes | read-only; the hook's `--expect-identity` needs it |
| `export` | yes | no | writes `<journal>.dossier.json` and hands out the record: the operator's call |
| `submit` | yes | no | witnessing rounds on demand; a client's intents are witnessed through `event` |
| `sync` | yes | no | nothing a client needs: every append is fsynced before its reply |
| `shutdown` | yes | no | stopping the recorder is what the agent must not be able to do |
| anything else | unknown op | no | default deny: a new op is the owner's until it is listed here |

On the hook side, `--daemon-user USER` accepts a socket owned by, and a
daemon running as, that user (instead of requiring your own uid; every
other check stays), and refuses `--autostart`: a recorder in another
account is a system service. `--daemon-user` needs `--socket`.

Setup on Linux with systemd (`deploy/hooks/witness-log-recorder.service`;
replace `alice` with the account your agent runs as):

```sh
sudo groupadd --system witness-log-hook
sudo useradd --system --gid witness-log-hook --home-dir /var/lib/witness-log-recorder \
     --shell /usr/sbin/nologin witness-log-recorder
sudo usermod -aG witness-log-hook alice              # then log in again
sudo python3 -m venv /opt/witness-log && sudo /opt/witness-log/bin/pip install witness-log
sudo install -m 0755 witness-log /usr/local/bin/witness-log   # the CLI, for the native hook
sudo install -d -m 0755 /etc/witness-log
sudo install -m 0644 trusted.json /etc/witness-log/trusted.json   # witnesses you trust
# edit --allow-client in the unit (one per account), then:
sudo install -m 0644 deploy/hooks/witness-log-recorder.service /etc/systemd/system/
sudo systemctl enable --now witness-log-recorder
journalctl -u witness-log-recorder | grep identity  # pin it: --expect-identity in the unit and the hook
```

The unit runs `witness-log-hookd --allow-client alice --socket-group
witness-log-hook --socket /run/witness-log-recorder/hookd.sock --journal
/var/lib/witness-log-recorder/hooks.jsonl --directory
/etc/witness-log/trusted.json --submit-every 1` as `witness-log-recorder`
with group `witness-log-hook`, hardened as the witness unit is
(`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, no
capabilities, a system-call filter without `@privileged`), its journal in
`StateDirectory=` (`0700`), its socket in `RuntimeDirectory=` (`0750`;
`/run` is root's), `UMask=0077`, `MemoryMax=512M`, `TasksMax=512`;
`systemctl stop` (SIGTERM) runs a last witnessing round when one is due
and removes the socket. Then, as `alice`:

```sh
witness-log-hook install claude-code --daemon-user witness-log-recorder \
    --socket /run/witness-log-recorder/hookd.sock --expect-identity <hex> \
    --strict --require-witnessed
# command: /usr/local/bin/witness-log hook --socket /run/witness-log-recorder/hookd.sock \
#          --daemon-user witness-log-recorder --expect-identity <hex> --require-witnessed --strict
```

**macOS (launchd), untested:** a LaunchDaemon with `UserName` and
`GroupName` set to the recorder and the client group and the same
`ProgramArguments` runs it the same way (peer credentials via
`getpeereid`). Use `/var/db/witness-log-recorder/state/hooks.jsonl` for
the journal and `/var/db/witness-log-recorder/run/hookd.sock` for the
socket: `/var/db` (`/private/var/db`) is root's, and the path is well
under macOS's 104-byte socket limit. Not `/usr/local/var` (Homebrew may
have given `/usr/local` to your account) and not `/var/run` (emptied at
boot). launchd creates no directories: create `state` (`0700`) and `run`
(`0750`, group the client group) once, owned by the recorder, and set
`Umask` to 63 (`0077`).

> **What this protects against now.** The agent's account can no longer
> read the identity seed (the journal header and the daemon's environment
> belong to the recorder), kill or stop the recorder (also not by opening
> connections), or edit, truncate or delete the journal and its witnessing
> state: what it recorded stays recorded, witnessed or not. It can still
> **lie in what it sends**, and it can still **kill its own hook process**
> or edit the hook configuration and binaries it can write: then an event
> is not sent at all, and a killed hook does not block the tool. Only with
> the setup in [Against an agent with a shell](#against-an-agent-with-a-shell)
> (tools that cannot signal the hook, managed settings, root-owned
> binaries) does `--require-witnessed` mean that nothing runs before
> witnesses have cosigned its intent. Without it, events after the last
> witnessed head are out of the agent's reach but rest on this one machine
> until witnesses cosign them. Root on the machine, and a recorder account
> the agent can become (sudo rules, shared credentials), are out of scope.

## The daemon

```sh
witness-log-hookd --journal ~/.witness-log/claude-code.jsonl                 # foreground
witness-log-hookd --journal agent.jsonl --socket /run/user/1000/wl.sock \
    --directory trusted.json --submit-every 50                              # witness every 50 appends
```

- Socket: `--socket`, default `$XDG_RUNTIME_DIR/witness-log-hookd.sock`
  or, without `XDG_RUNTIME_DIR`, `<tmpdir>/witness-log-<uid>/hookd.sock`;
  created `0600` (`0660` for a [recorder with allowed
  clients](#recorder-in-a-separate-account)). A stale socket file is
  replaced; a live one makes the second daemon refuse. The socket carries
  every tool call's input and output in plaintext, so the daemon creates
  the `witness-log-<uid>` directory `0700` and refuses to start if it
  exists owned by another user, as a symlink or file, or with group or
  other permissions (through 0.6.0 the fallback was a socket name directly
  in the shared temp directory, which another local user could bind
  first). The hook sends nothing to a socket file another user owns, nor
  to a daemon running as another user (`SO_PEERCRED` on Linux;
  `getpeereid` on macOS and the BSDs since 0.7.4), unless that user is the
  one named by `--daemon-user`. The hook checks the `witness-log-<uid>`
  directory itself too, before it starts a daemon, so a directory another
  user created first is reported at once, not after a 5-second wait for a
  daemon that cannot start. Whenever an event is not recorded the hook
  prints `witness-log-hook: WARNING: this event was not recorded in the
  audit trail: <why>` on stderr, every time, and exits 0, or 2 with
  `--strict`. An explicit `--socket` should be in a directory only you can
  write to.
- Autostart: the daemon is started from `/` (on POSIX) with
  `PYTHONSAFEPATH=1` and absolute paths, never from the host's working
  directory: through 0.7.2 it inherited the project directory, and
  `python -m` put that first on `sys.path`, so a `tempfile.py` in a
  cloned repository ran inside the daemon.
- Journal: `witness_log.open` rules. `WITNESS_LOG_IDENTITY_SEED_ENV` in
  the daemon's environment seals it (the hook passes nothing about keys).
- Protocol, one JSON object per line: `{"op": "event", "event_raw": <the
  text read from stdin>, "kind": null|"intent"|"result"|"memory",
  "require_witnessed": false, "timeout": <seconds, optional>}` ->
  `{"ok", "index", "tree_size", "root", "leaf"}` (with `require_witnessed`
  also `"needs_witness"`, and for a leaf that needs it `"covered"`,
  `"cosigned_size"`, `"verdict"` and, when not covered,
  `"witness_error"`);
  `{"op": "append", "leaf": "intent"|"result"|"memory", "payload":
  <JSON>}` -> `{"ok", "index", "tree_size", "root"}`; `{"op": "status"}`;
  `{"op": "export"}` -> `{"path", "sha256", "bytes"}`
  (`<journal>.dossier.json`); `{"op": "submit"}` (needs `--directory`);
  `{"op": "sync"}`; `{"op": "shutdown"}`. `witness_log.hook.request(socket,
  req)` is a client for scripts. SIGTERM stops the daemon as `shutdown`
  does.
- Witnessing: with `--directory`, every `--submit-every` appends, for
  every event sent with `require_witnessed` that needs it, and on
  shutdown; rounds run
  one at a time. `--subject-org ORG` (default `$WITNESS_LOG_SUBJECT_ORG`)
  names the organisation that operates the journal, so its own witnesses
  never count as independent in the verdict (as `witness-log verify
  --subject-org`).

## Cursor and Codex

`witness-log-hook install cursor` and `install codex` print templates.
The command is the same; what differs is how each host names its events
and where its hook configuration lives, and that changes between
versions, so check the printed event names against your host's hooks
documentation before relying on them. Whatever JSON the host delivers is
recorded: with `tool_name`/`tool_input`-like fields under the generic
profile, otherwise whole as a memory leaf. Pass `--kind intent` or
`--kind result` per hook when the host does not distinguish before from
after.

For a host whose tools are MCP servers, the [MCP proxy](MCP-Proxy)
records every call at the protocol boundary and needs no hook support at
all.
