# Changelog

## Unreleased

### Vercel AI SDK 6 and 7

- `@witness-log/ai-sdk` works with AI SDK 5, 6 and 7 (peer ranges
  `ai ^5 || ^6 || ^7`, `@ai-sdk/provider ^2 || ^3 || ^4`). `witnessMiddleware`
  returns one value that `wrapLanguageModel` accepts in all three; CI runs
  `witnessTools` and the middleware on each. `witnessTelemetry` is still
  tested on AI SDK 5 only.
- **A denied tool call is recorded as denied.** AI SDK 6 added tool
  approval: a call the user refuses comes back as an `execution-denied`
  result. The middleware recorded it as outcome `ok` with a null output;
  it now records outcome `denied` and the reason. (AI SDK 5 has no denials.)
- The generation leaf's `finish_reason` stays a string: AI SDK 6+ gives
  `{ unified, raw }`; the leaf keeps `unified` and adds `finish_reason_raw`.

## 0.7.4 — 2026-12-21

### A recorder the agent cannot read or stop, and a native hook

The Claude Code hook path is witness-log's lead use: a record of what a
coding agent did that the agent cannot erase. Two things stood in the way.
Every hook event started a Python process, and the recorder ran as the
agent's own user, so the agent could read the identity seed, stop the
recorder and erase whatever had not been witnessed yet.

- **`witness-log hook`** (Unix): a native, drop-in client for the hook
  daemon, about 2.7 ms per event against about 110 ms for the Python hook.
  It sends the host's raw event to a new daemon op, `event`, so leaves are
  built in one place for both clients; older hooks and daemons keep
  working. A cold start or an older daemon hands over to the Python hook.
  `witness-log-hook install` prints the native command when the CLI is on
  `PATH`, warns about command paths the account can change, and sets the
  host's hook timeout.
- **A recorder in its own account.** `witness-log-hookd --allow-client
  USER` (repeatable) and `--socket-group` serve other accounts through a
  `0750` directory and a `0660` socket; each connection's peer uid is
  checked, and client accounts may only record events and read `status`
  (no export, submit, sync or shutdown). Every event records which account
  sent it (`recorded_from`). Connections are capped overall and per
  account (`--max-connections`, `--max-connections-per-user`), and the
  socket's directory and every directory above it must be root's or the
  recorder's. The hook talks to such a recorder with `--daemon-user USER`.
  A hardened systemd unit is in `deploy/hooks/witness-log-recorder.service`.
- **`--require-witnessed`**: the hook blocks a tool call until its intent
  is covered by a checkpoint that witnesses cosigned and that verifies
  WITNESSED against the directory (about 27 ms per call with the native
  client and local witnesses). Content can never lower an event's kind, so
  an intent is never recorded as something that skips the gate.
- `--timeout` bounds each hook run (default 30 s, under the host's 60 s).
- What this does and does not protect against is spelled out in
  [Hooks](docs/wiki/Hooks.md), "Against an agent with a shell": the hook
  process runs in the agent's account, so an agent with a shell there can
  kill it; the agent's tools must run where they cannot signal the hook,
  and the hook settings and binaries must be where the agent cannot edit
  them.

### Fixes and dependencies

- On macOS the native hook was killed by SIGPIPE when a recorder refused
  and closed the connection, instead of reporting (and blocking on) the
  refusal; it also no longer fails when macOS refuses a socket timeout on
  a closed peer.
- webpki-roots 1.0.12 (the root certificates behind HTTPS witnesses),
  rand 0.8.8; the Python bindings take ed25519-dalek 2.2.0 and zeroize
  1.9.2. rustls stays at 0.23.46 (its latest security fixes): 0.23.48
  deprecates the `ring` provider witness-log uses, because `ring` has no
  post-quantum key exchange, and moving off it is its own change.

## 0.7.3 — 2026-12-08

A security release from a full outside audit of 0.7.2: eight independent
reviews (verifiers, servers, Python and MCP, the Go and JavaScript clients,
CI and releases, deployment, the browser verifier and docs, and the
history and packages for secrets), each finding reproduced before it was
fixed. Upgrade if you verify dossiers, run a witness, or use the hook, MCP
server or commerce profiles. No secret, key or token was found in the
history or in any published package.

### Upgrading

- **Stop every 0.7.2 witness, journal or fleet process before starting
  0.7.3 on the same directory.** 0.7.3 refuses a 0.7.2 lock whose process
  is still running, and says so; on Windows a lock left by a crashed 0.7.2
  process may need deleting by hand.
- `witness serve` now refuses flags it does not know (a misspelt
  `--trusted-proxy` used to do nothing), and `witness add-log` needs the
  witness stopped.
- The GitHub Action at `@v0.7.3` needs `gh`, `git` and a token on the
  runner to check provenance; without them the step fails unless you name
  a version and set `verify-provenance: false`. Callers pinned to an older
  tag are unaffected.
- Python: `ap2.receipt_proof` (and the vi and x402 equivalents) takes
  `settlement_nonce=`; MCP `submit_to_witnesses` refuses a caller-supplied
  directory unless the operator allows it; `redact_audit_entry` needs the
  session opened in the same server process; exported files are mode 0600.
- `journal serve`'s `/submit` accepts only directories given with
  `--directory` at startup.
- Rust library: `WitnessPolicy::evaluate` refuses a report read back from
  JSON (it carries no per-operator witness times), and
  `compare_checkpoints` returns `Extends`, not `Rollback`, when the supplied
  proof shows the smaller head is a prefix (a restore to a prefix is then
  not called a rollback; compare tree sizes yourself if that matters).

### Verdicts that change (lower only)

- **A log operator's own witnesses no longer make a split view look
  safe.** `split_view_resistant` already needed the dossier's direct
  receipts to be a majority of the directory. When the subject is known
  (`--subject-org`, or the log's own key is listed in the directory), they
  must now also be a majority of the witnesses the subject does not run.
  Before, an operator running about a third of a directory could get exit
  0 on two conflicting histories. Such dossiers now exit 11. Rust, Go and
  TypeScript agree; corpus 15 has the cases. Naming a subject can still
  only lower a verdict.
- C2SP signed notes without a final newline, or over 64 KiB, are refused
  everywhere (evidence, add-checkpoint, fleet anchors, `c2sp verify`), and
  a vkey whose key ID does not match its name and key is refused.
- Go: a receipt with `"c2sp_origin": ""` is a C2SP receipt (with a wrong
  origin), as in Rust and TypeScript. Operator labels fold with a pinned
  Unicode 17.0 table in all three verifiers, so the count of independent
  operators no longer depends on the toolchain that built a release.
- `WitnessPolicy` (Rust library) judges freshness by independent
  operators' receipts only, the k-th newest for k independent operators.
  `compare_checkpoints` no longer calls a proven prefix a rollback.

### Witness, journal and fleet servers

- **One state directory, one process.** Locks are OS locks (`flock`,
  `LockFileEx`) held for the process's life, with a per-process token.
  Two containers on one volume, both PID 1, could both serve and cosign
  two roots for one size with one key; the second is now refused. The same
  lock guards the journal, the fleet and the Python `WitnessService`. The
  Docker entrypoint takes its lock for `witness serve` arguments too, and
  the compose file no longer bypasses it.
- **A restored backup cannot make a witness equivocate.** `witness.json`
  records how far the key has cosigned; `serve` refuses to start when
  `logs/` is behind it (`--i-restored-from-backup-and-accept-the-risk`
  overrides once).
- **A full disk no longer stops cosigning for known logs.** Evidence is
  capped (`--max-evidence-mib 64`, `--max-evidence-files 10000`) and
  rate-limited (`--evidence-rate 60`); below `--min-free-mib 64` or
  `--min-free-inodes 4096` new logs and new evidence are refused and known
  logs still advance. `/health` answers 503 `degraded: …` then, and after a
  failed state write. The platform configs check `/` instead and cap logs
  at 50,000 on 1 GB volumes.
- **Behind a proxy, limits apply per client.** `--trusted-proxy <CIDR>`
  (repeatable) reads the client from `X-Forwarded-For` or
  `--client-ip-header fly-client-ip`, only when the peer is trusted.
  Enrollment and evidence limits key IPv6 on /48. The systemd units and
  `fleet.py --behind-proxy` trust the local proxy.
- `journal serve` reads only directories the operator listed
  (`--directory`, repeatable), refuses non-regular files and bounds its
  error text; `/submit` no longer holds the journal's lock during network
  I/O, and each witness gets 120 s in total.
- `fleet serve` proofs are O(log² n). The HTTP client refuses control
  characters and spaces in URLs. `witness add-log` takes the lock and
  refuses a vkey that is not the one a canonical origin names. Seeds are
  read into zeroized buffers.
- Signed-note parsing is linear: 600 KB of blank lines took 30 s, now
  milliseconds, and notes are capped before parsing.

### Python, MCP server, hooks and commerce profiles

- **The hook daemon no longer runs code from the project directory.**
  Autostart ran `python -m witness_log.hookd` from the host's working
  directory, so a cloned repository's `json.py` or `tempfile.py` ran inside
  the long-lived daemon. It now starts from `/` with `PYTHONSAFEPATH=1` and
  absolute paths. Docs recommend the `witness-log-mcp` script over
  `python -m`.
- **MCP sessions are isolated.** `--session` / `WITNESS_LOG_MCP_SESSIONS`
  pins which sessions a server serves; reserved names are refused; a
  second process cannot open a session another holds; redaction needs the
  session opened in this process. Caller-supplied witness directories are
  refused before any DNS lookup unless the operator allows them
  (`--allow-caller-directories`).
- **Payment receipts no longer publish settlement data.** A receipt's
  anchor proof carried the whole settlement (card digits, cardholder,
  wallet, amount, transaction hash) in cleartext in every dossier, for
  every customer, and could not be forgotten. It now carries a salted
  commitment; the opening stays in `<journal>.receipts` (0600) and is
  erasable. Dispute bundles disclose only the disputed payment and add a
  slice and the mandate. Receipts made by 0.7.2 still verify and bind.
  `x402.bind(mandate=…)` checks only that mandate's payments.
- Exact hashing: `canonical_json` encodes any depth exactly (nesting below
  200 levels used to collapse to one string, so different tool arguments
  could hash the same), and refuses NaN in strict mode.
- Files are written through exclusive, unpredictable temp names with mode
  0600; dispute bundles are 0600.
- Framework adapters drop a kept payload when its leaf is forgotten and cap
  kept payloads at 64 MiB.
- Hook: a too-long socket path or a failed daemon start is reported with
  the daemon's own log; `submit` is ok only when the minimum cosigned;
  `--expect-identity` refuses to record under another identity; `install`
  prints the absolute script path and says that without `--strict` the hook
  fails open, and pastes into that command only a validated, quoted
  identity (the journal is writable by the agent). A resumed `open()`
  reattaches its payload store. `*.receipts` is ignored by git, Docker and
  starter projects.

### JavaScript clients (not on npm yet)

- Node `submit` follows no redirects and reads at most 64 KiB from a
  witness. The AI SDK middleware records a prompt's tool result only for a
  call this instance saw. The scaffolder's `verify.mjs` parses strictly with
  the CLI's flags and exit codes, `--install` works on Windows, and the
  scaffolder refuses to name the unpublished npm packages (`--local` is
  required until they are published).

### Browser verifier

- A file that fails to load no longer leaves the previous verdict on
  screen; changing any input hides the result. A junk receipt can no
  longer leave stale sections under a new verdict, and integers above 2^53
  reach the page exactly. File names, parse errors and table cells are
  escaped and isolated against bidi spoofing; the page enforces Trusted
  Types.

### Releases, CI and deployment

- **The GitHub Action always checks provenance for a version it resolved
  itself** (SHA pins, `@main`, `latest`), runs v0.6.1 or later only, and
  fails when it cannot check (opt out only with a named version and
  `verify-provenance: false`).
- **Releases are tied to their tag.** Every verifier binds the attestation
  to the tag's commit (`--source-digest`). `release.yml` runs only from
  main, refuses an existing tag or release, and gates publishing on
  cargo-deny and the test suite. Each release carries a Sigstore bundle
  (`witness-log-<tag>.sigstore.json`) that cosign or sigstore-python check
  without a GitHub login; images carry their own attestation and are built
  from the tag. `publish-crates.yml` uses crates.io Trusted Publishing once
  the owner enables it on crates.io (it falls back to the token until then).
- cloud-init installs one published release, binary and unit pinned by
  SHA-256, with Caddy pinned too; a failed download stops instead of
  falling back to `curl | sh` as root. Systemd units are hardened
  (`systemd-analyze security` 4.2 → 1.3). `.dockerignore` excludes keys and
  `.env` files in subdirectories.
- serde 1.0.230 replaces 1.0.229, which was yanked on 2026-12-08; the new
  release gate (cargo-deny) caught it and refused to publish until it was
  replaced.
- Bot commits are authored by github-actions[bot], not the maintainer;
  the status job runs every 6 hours. Pages uploads the verifier from a job
  that runs no test tooling. CODEOWNERS covers releases, deploy and the
  registry. Dependabot covers cargo, npm, Go, pip and Docker weekly;
  cargo-deny runs weekly.

### Docs

- The npm packages are not published: every npm instruction now builds
  from a release tag, and says so. `AGENT_SEED` (private) and
  `AGENT_IDENTITY` (public) replace the ambiguous `AGENT_KEY`. Install
  snippets stop on a failed check. A new
  [operator charter](docs/wiki/Operator-Charter.md) says what a
  cosignature means and what each side commits to. Corrections to claims
  that overstated what the code does.

## 0.7.2 — 2026-12-08

A dependency release. No verdict, exit code, leaf encoding or wire format
changes; corpora are byte-identical.

### serde_json 1.0.157

`serde_json` 1.0.157 fixes two advisories published on 2026-12-06. Both
need its `raw_value` feature, which `witness-log-network` and
`witness-log-wasm` turn on, so every build of the CLI, the Python wheel,
the Node binding and the wasm verifier had it.

- [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html):
  a crafted input could get past serde_json's nesting limit and overflow
  the stack while parsing a `Value`.
- [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html):
  a `RawValue` taken from a `Map` was not checked to hold one valid JSON
  value.

A dossier, a directory and witness evidence are all untrusted input, so
the fix ships whether or not a path to either has been shown. Upgrade if
you verify dossiers that other people hand you.

### Other changes

- `pin-project-lite` 0.2.19 replaces a yanked version.
- `cross-spawn` 7.1.2 in the JavaScript lockfile fixes three command and
  argument injection advisories that affect Windows only
  (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f). It
  comes in through the MCP SDK that the TypeScript client depends on. The
  npm packages are not published yet, so this reaches contributors who
  build from source.
- [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
  (`curve25519-dalek` 4.1.3) is recorded in `deny.toml` as not
  applicable. It affects only the AVX-512 backend, which this version
  enables only on a nightly compiler; release builds use stable. The fix
  is in `curve25519-dalek` 5.1, which needs Rust 1.85, above this
  project's 1.75 minimum; the move is planned for the next minor release.
- The `status` workflow runs hourly instead of every 10 minutes, and
  does nothing while the witness registry is empty. Fuzzing and the
  live framework checks run weekly instead of nightly.
- URL-refusal tests use a neutral path.

## 0.7.1 — 2026-11-11

A security release for anyone who runs `verify`, `bind` or `diff` on a
dossier someone else handed them. No verdict, exit code, leaf encoding or
wire format changes. Corpora are byte-identical, and Rust and Go agree on
all 301 parity cases.

### Hostile text no longer reaches the terminal or a CI log raw

A test that puts terminal control into every string of a real dossier and
directory, one at a time, found many places where the CLI printed it
unescaped. The places were the identity in `verify`, `bind` and `diff`,
every JSON parse error (serde quotes the refused string whole), operator
labels from a directory, and values echoed from arguments. A counterparty's
dossier could erase `verify`'s verdict line and print its own, reorder text
with a right-to-left override (CVE-2021-42574), or, through a newline,
start a line beginning with `::`. In a GitHub Actions log such a line is a
workflow command (`::error::`, `::add-mask::`, `::stop-commands::`). Exit
codes were always right; what a person or a CI log showed need not be.

- **Rust CLI:** everything it prints goes through one function
  (`crates/witness-log-cli/src/term.rs`). It replaces the standard print
  macros, so no call site can miss it.
  - C0 controls other than newline and tab, DEL, C1 controls, the line and
    paragraph separators and the bidirectional marks, overrides and isolates
    are written as `\uXXXX`. That is also JSON's escape, so `--json` output
    still parses to the same values.
  - A line that would start with `::` (after any Unicode white space, as
    the runner trims it) has its first colon written as `\u003a`. The
    runner's older `##[command]` form counts anywhere in a line, so every
    `##[` is written as `#\u0023[`.
  - `c2sp show --raw` still writes the note's exact bytes.
  - A closed pipe ends output quietly instead of panicking.
- **Go `witness-log-verify`:** the same rules, applied to everything it
  writes. The Go library's messages quote a session key, a payload hash or
  a fleet origin that is not hex, as they already quoted other fields.
- **Text that came from elsewhere stays on its own line:**
  - `doctor` findings, which quote directory names, operator labels and
    the software a live witness reports;
  - `witness info`, which now re-serializes the witness's JSON, or prints
    a body that is not JSON on one line;
  - arguments the CLIs echo in usage errors (`--identity`, `--threshold`,
    `--min-witnesses`, an unknown flag or `explain` topic), now quoted.
- **Library messages are one line.** `echo::bounded` now escapes line breaks,
  controls and bidirectional characters, as `echo::quoted` already did. That
  is the bounded form of a refused input that every binding returns. This
  covers parse errors from Rust, Python and the browser engine.
  `echo::one_line` and `echo::is_unsafe_in_one_line` are public.
- **Browser verifier:** dossier text is isolated with `unicode-bidi:
  isolate`, so an override cannot reorder the text around it. The page
  already escaped HTML.
- New test: `crates/witness-log-cli/tests/terminal_safety.rs` checks `verify`
  (text, `--explain`, with a directory), `bind`, `diff`, `witness
  verify-evidence`, `c2sp verify`, `doctor`, `directory build` and
  `explain`. It also checks for `::` lines (including after a no-break
  space), `##[`, and a forged check-mark line. Go has
  `TestHostileTextDoesNotDrawOnTheTerminal`. An independent review of the
  first version of this fix found the `##[` form, the Unicode white space,
  `doctor`, `witness info`, the Go library messages and the echoed
  arguments; all are fixed here.

### Also

- wasm `bind_value` and Python `bind_dossiers` cut a claimed identity longer
  than a key (64 bytes of UTF-8) to 64 characters and "…", as the CLI and
  Go do. Before, a
  hostile identity was copied whole into the result and the error message.
  This was a known residual in 0.7.0.
- Getting-Witnessed waits for both witnesses to answer `/health` instead of
  sleeping one second. Its note on `submit --min` described 0.3.6 and now
  describes the current behaviour: the default is a majority of the
  directory (never below 2), and below `--min` the exit is 20.

Known and left as is: a command-line argument that itself contains a line
break (a path or flag typed as `$'--x\nFAKE'`) can still put text on a
line of its own in a usage error. A workflow command from it is
neutralised like any other. Arguments are the operator's own input.

### Behaviour changes

- Text and `--json` output escape the characters above as `\uXXXX`. A
  `--json` consumer that parses the JSON sees the same values. One that
  reads the raw bytes sees `\u202e` where a raw U+202E used to be.
- Failure and parse-error messages that quote an input carry `\u{a}` and
  similar where the input had a line break or a control character. Usage
  errors quote the argument they refuse (`got "abc"` where they said
  `got 'abc'`). Message wording was never normative (SPEC.md §9.2).
- `witness info` prints the witness's JSON re-serialized (same values,
  this tool's formatting).
- Python `bind_dossiers` and wasm `bind_value` report a claimed identity
  over 64 characters cut, with "…".

### Packages

0.7.1 is the first release since 0.6.1, so it also carries everything
under 0.7.0 below.

- **crates** `witness-log-core`, `-network` and `-cli`: 0.7.1.
- **PyPI** `witness-log`: 0.7.1.
- **Go module** `clients/go/v0.7.1`.
- **npm:** unchanged, still unpublished.

## 0.7.0 — 2026-10-25 (not published on its own)

Prepared and tested but never released; everything below first ships in
0.7.1, together with that release's security fixes.

Ten improvements. An independent reviewer checked each one before it
landed, and everything the reviews found is fixed in this release. A final
review of the whole range looked for problems between the changes. No
leaf-encoding or verdict-rule change: every well-formed dossier verifies
as it did under 0.6.1, in all three verifiers. `bind` and the new
silence-proof commands decide differently, and every verifier input now
has one depth rule. All of it is listed under "Behaviour changes" at the
end.

### Join the public witness network

- **`witness-log witness-network log-list`** prints a `logs/v0` log list
  for a fleet log (`--fleet`), an agent's own log (`--identity`) or any
  C2SP log whose origin is its key name (`--vkey`). The rate comes from
  `--every SECS` or `--qpd`. This is the list transparency-dev's
  omniwitness polls with `--public_witness_config_url`.
- **`witness-log witness-network request`** prints the participation
  email the witness-network.org guidelines ask for. Nothing is sent.
- **Interop in CI** (`.github/workflows/interop.yml`,
  `tests/interop/omniwitness.sh`). Two omniwitness instances, built from a
  pinned transparency-dev/witness commit, are configured from a list this
  CLI wrote. They cosign an agent log until it reaches WITNESSED and grows.
  The cosignatures verify with `c2sp verify`. A rewritten history is
  refused. A fleet log anchors an agent that is not on the list.
  `WITNESS_IMPL=witness-log` runs the same checks against witness-log's
  own witness. The job runs weekly and on every Rust change.
- `directory add` takes the full add-checkpoint URL that witness about
  pages give. An add-checkpoint 404, 403 or 429 says what it means: not
  enrolled, another key, or busy. A witness's response body reaches the
  terminal bounded, on one line, with control and bidi characters escaped.
  Before, a hostile witness could print a forged "✓ cosigned" line.
- `fleet init` refuses Unicode whitespace in an origin, because
  omniwitness refuses the whole list that holds one.
- New guide: docs/wiki/Public-Witness-Network.md.

### Agent payments: x402 and AP2, witnessed and disputed

- **`examples/agent-payments`** (`make payments`, and a step in CI). A
  buyer agent pays a seller agent over x402 under an AP2-style mandate.
  Each side records the mandate, the payment, the settlement receipt and
  the delivered bytes in its own log. Three local witnesses cosign both
  logs, and `bind` binds the two. Each dispute is then asserted by its
  exit code: another amount, a grant only one side logged, a rewrite and
  an edited leaf. All payment data is fictional, and nothing leaves
  127.0.0.1.
- **`bind` matches one to one and checks both sides.** This was found
  while building the example. `bind` read B's leaves only as counterparts
  to A's, so a grant, revocation or handoff that only B recorded was
  ignored. The same two files could give exit 0 in one order and 30 in the
  other. Several leaves could also bind the same counterpart. Now each
  leaf binds at most once, in index order. Anything left over on either
  side is a failure, and it is reported the same way in either order. The
  fix is in all four implementations: the CLI, Python `bind_dossiers`, Go
  `Bind` and wasm `bind_value`. SPEC §3 describes how a tool matches two
  whole dossiers.

### Write receipts and silence proofs from the CLI and Python

Witnesses stop a log from rewriting what they cosigned. They do not stop
it from leaving out an event it accepted. A write receipt is the log's
signed promise that an event will be at a given index. A silence proof
checks that promise against witnessed history.

- **`witness-log log receipt <journal> <index>`**: the operator signs a
  write receipt for an entry the journal holds and hands it to the
  counterparty.
- **`witness-log prove-silence <receipt.json> --dossier D... --directory T`**
  is the counterparty's offline check. Exit codes: 0 PRESENT, 20
  INCONCLUSIVE, 30 CENSORED, 31 MISPLACED (the event is in the witnessed
  history at another index than promised), 2 usage. `--json`,
  `--identity`, `--min-checkpoints` (default 2), `--subject-org` and
  `--revocations` are supported.
- **Python:** `write_receipt_json(index)` on `JournaledLog` and
  `WitnessLog`, and `witness_log.prove_silence(...)`.
- **The rule.** A dossier counts only when four things hold:
  - its checkpoint is signed by the receipt's key;
  - it is larger than the receipt;
  - it is cosigned by two independent operators;
  - its leaves reproduce its own checkpoint.

  Leaves come only from the largest counted dossier and must reproduce
  every counted root, so a fork across sizes is named and is INCONCLUSIVE.
  PRESENT requires the event at the promised index. A revocation of the
  receipt's key is applied only when it is in effect: it must be a v2
  statement, and a counted checkpoint must have reached its `as_of_index`.
  A log therefore cannot cancel an accusation with a revocation that cuts
  off nothing. SPEC §9.4 and Threat-Model "Proving an omission" state all
  of this.
- The library gains `silence_proof_in_context`, `SilenceContext`,
  `silence_proof_over_dossiers` and `SilenceProofResult::Misplaced`.
  `silence_proof` and `silence_proof_for_subject` keep their signatures.

### OpenTelemetry: any traced agent writes a witness-log

- **Python `witness_log.integrations.otel.WitnessLogSpanProcessor`**
  (`pip install "witness-log[otel]"`) reads spans in the GenAI semantic
  conventions or in OpenInference. Those come from Google ADK,
  pydantic-ai, Strands, OpenLLMetry, and the instrumentors for LangChain,
  LlamaIndex, OpenAI Agents and CrewAI.
  - A tool span becomes an intent leaf when it starts and a result leaf
    when it ends. Instrumentors that set the span kind only at the end
    write the intent late, marked `late: true`.
  - A model or agent span becomes one memory leaf: model, provider, usage
    and outcome. Prompts and completions are left out unless you pass
    `record_content=True`.
  - Every leaf carries trace and span ids.
  - The processor sits next to an existing exporter. A failed append
    never breaks tracing. At most 10,000 open tool spans are held, and
    payloads are not kept by default.
- **TypeScript:** `witnessTelemetry(log, { otherInstrumentations: true })`
  in `@witness-log/ai-sdk` records the same spans from Mastra,
  LangChain.js or OpenInference JS. It does not record the AI SDK's own
  spans twice.

### subject_org on every surface that computes a verdict (closes #21, #18)

Since 0.6.0 the verifiers take the organisation that operates the log
being checked, and that organisation's own witnesses never count as
independent. Four surfaces still scored without it:

- **MCP server:** a `subject_org` argument, or one value set by the
  operator with `WITNESS_LOG_SUBJECT_ORG` or `--subject-org`. A tool call
  cannot override the operator's value.
- **MCP proxy** and **`witness-log-hookd`:** `--subject-org`.
- **`Log.submit(subject_org=)`** in Python.
- **Browser verifier:** a "Who operates this log?" field.

`witness_log.normalize_label` exposes the verifier's label rule. Every
surface passes the label to the verifier exactly as given. Cleaning it
first with Python's `split()` or JavaScript's `trim()` let an operator's
own witness count as independent (U+001F, U+FEFF). The CLI and the page
now say when the named operator matches no witness in the directory.

### One depth rule for every verifier input

Since 0.6.1 a dossier text may nest at most 1000 levels. Directories,
revocations, evidence, write receipts and the wasm options object were
left to each JSON library, so the same file could be read by one verifier
and refused by another. Every input now follows the dossier's rule. A
deeper input is a usage error (exit 2, or a library error), never a
verdict.

- Evidence items are read by one rule in Rust, Go and TypeScript:
  - of a key given twice, the last copy counts;
  - other members are only syntax-checked;
  - no unpaired surrogate escape is allowed in keys or proof strings.

  SPEC §9 states the rule.
- Go refuses a directory or revocations file that is JSON `null`, as the
  reference does.
- The Go and Rust wasm builds read the options object with exact keys.
- TypeScript options take JSON text as well as values. TypeScript
  `revocations` and `evidence` take a single item.
- Report fields no longer echo hostile input whole:
  - `verify --json` and `bind` cut `identity_pubkey` to 64 characters;
  - `fleet_anchor.origin` is null when it is over 255 bytes.
- Corpus 17 gains 36 `inputs` cases, and every verifier runs them.
  Corpora 01–16 are byte-identical.

### TypeScript reader memory

On hostile text, a member of the wrong kind is now checked without being
built. After the first refused item, a list keeps nothing more, and
unknown keys are counted, not kept. Peak memory on a million-item hostile
dossier is now 12–30 MB, down from 110–580 MB. A test bounds it in a child
process. Verdicts and messages were unchanged on 84,488 generated texts.

### Docs that run (closes #17)

`docs/doctest.py` now runs 44 marked blocks on 11 pages, up from 13 on 4.
CI and `make docs` run them. Running them found and fixed the following:

- The payments tutorial reopened a journal it still held, raced its
  witnesses and showed wrong output.
- The TypeScript quickstart read the wrong file.
- Five commands rejected `--help`.
- `witness-log-hook install` wrote the journal to `./~/.witness-log/`.
- Stale "planned for 0.4.0" notes are gone.

`--help` and `-h` are now a help request only when they are the sole
argument after a command or subcommand. Anywhere else they are an
ordinary argument. Before, `verify d.json --identity --help` and
`prove-silence r.json --dossier -h` exited 0.

### One-click independent witnesses (issue #1)

- **Render** (`render.yaml`, the Deploy to Render button) and **Fly.io**
  (`deploy/fly/fly.toml`) build `deploy/witness/Dockerfile` from this
  repository. Each runs one instance with `/state` on a persistent disk
  and a `/health` check. `WITNESS_ORG` is left for the operator to fill
  in, and a push here never redeploys anyone's witness.
- **The entrypoint** creates a key only on a mounted `/state` (exit 78
  otherwise). Starting as root, it hands `/state` to uid 10001 and drops
  privileges with `setpriv`. With `WITNESS_PUBKEY` set, it refuses a
  volume holding another key or none (78; a malformed value gives 64).
  Fly's `auto_start_machines` is off, so a stopped copy cannot cosign
  after a snapshot was taken.
- **CI** (`deploy-configs`): `deploy/check_configs.py` checks both
  configurations against the image. `deploy/smoke-test.sh` then runs the
  image the way each platform does, checking:
  - health, the vkey and a cosignature;
  - uid 10001 with no capabilities;
  - the same key after a stop, a kill and a new container;
  - a second container refused.
- Operator-Onboarding starts with "Deploy in one click".

### Dependencies and CI

- **TLS advisories:** rustls-webpki 0.103.16 and webpki-roots 1.0.11
  (RUSTSEC-2026-0382, RUSTSEC-2026-0381).
- **thiserror 2.** Patch releases stay at what the MSRV, Rust 1.75, can
  build, and `.cargo/config.toml` keeps `cargo update` from raising it.
- **npm lockfile:** body-parser 2.4.0 and fast-uri 3.1.9 (GHSA-27r3-jxmh-p828
  and four fast-uri advisories). Both are dev and MCP-SDK dependencies,
  not shipped in a package.
- **testnet:**
  - `testnet up` after `testnet down` starts again;
  - a witness that cannot start is reported at once, with its log;
  - each witness gets 60 s to come up.

### Found by the release review

- `prove-silence` printed a hostile receipt's `sig_alg` and `payload_hash`
  raw. Both are now quoted and bounded, and the receipt file follows the
  depth rule. Python's `prove_silence` gets the same 64 KiB cap.
- The MCP server serialized a pinned directory at Python's default
  recursion limit. Below Python 3.13 that is less than 1000 levels.
- `bind` labelled a leaf "B" when A's identity was long enough to be cut.

Known and left as is:

- wasm `bind_value` and Python `bind_dossiers` report identities uncut,
  as before.
- `prove-silence --revocations` is read under the CLI's general 512 MiB
  input cap, as `verify` reads it. Only the receipt has the 64 KiB cap.

### Behaviour changes

- `bind` can now return 30 where 0.6.1 returned 0 or 10. That happens
  when one side holds a grant, revocation, scope change or Received
  handoff the other side does not match, or when two leaves claim one
  counterpart. The result no longer depends on argument order.
- `--help` and `-h` count only as the sole argument after a (sub)command.
- A directory, revocations or evidence file, or a wasm options text,
  nested more than 1000 levels is refused (exit 2). A `null` directory or
  revocations file is refused by Go too.
- Evidence members other than the four named ones are no longer decoded
  by the reference: an ignored `1e400` no longer refuses the item.
- wasm `VerifyOptions.revocations` and `.evidence` are raw JSON per input.
  They accept a single item, and the options object has exact keys.
- TypeScript `verifyDossier` options accept JSON text. `revocations` and
  `evidence` take one item or an array.
- `verify --json`'s `identity_pubkey` is cut to 64 characters with "…"
  when longer, and `fleet_anchor.origin` is null over 255 bytes.
- `SilenceProofResult` has a new `Misplaced` variant. This breaks code
  that matches it exhaustively. `silence_proof` and
  `silence_proof_for_subject` now return `Present` only when the event
  sits at the receipt's index, in leaves that reproduce a counted
  witnessed checkpoint. The event at another index is `Misplaced`, and a
  match anywhere else is `Inconclusive`.
- `WriteReceipt` is read from a JSON object only.
- `fleet init` and `witness-network --fleet` refuse Unicode whitespace in
  an origin.
- The MCP server refuses a tool call naming a `subject_org` other than
  the one the operator configured.
- The OTel span processor no longer reads OpenInference
  `tool.parameters`. In TypeScript, recording other instrumentations is
  opt-in.
- The deploy entrypoint exits 78 instead of creating a key when `/state`
  is not a mount point. The from-source Dockerfile has no `VOLUME`.

### Packages

- **crates:** `witness-log-core`, `-network` and `-cli` 0.7.0.
- **PyPI:** `witness-log` 0.7.0.
- **Go module:** `clients/go/v0.7.0`.
- **npm:** `@witness-log/client` 0.6.0. `@witness-log/node` (and its
  platform packages), `@witness-log/ai-sdk` and `create-witness-log`
  0.5.0. These are versioned, but publishing to npm still needs the
  owner's token.

## 0.6.1 — 2026-10-18

Fixes from an outside code review of 0.5.0 (review III) and a security
and sensitive-data sweep of 0.6.0. No wire-format, leaf-encoding or
verdict-rule change: every well-formed dossier verifies as it did under
0.6.0, in all three verifiers. What changes is what the verifiers and
tools refuse; the behaviour changes are listed at the end.

### Accusations (review III, H1 and M1)

- **A censorship accusation must be bound to the witnessed history.**
  `silence_proof` counted witnessed checkpoints after a write receipt and
  looked for the event in a caller-supplied list of leaves, without
  joining the two. Anyone holding a genuine write receipt and the log's
  real witnessed checkpoints could leave the event out of the list (or
  pass no list) and get `Censored` against an honest log. The leaves must
  now reproduce the root of every witnessed checkpoint counted and cover
  the largest; otherwise the answer is `Inconclusive` with a reason.
  `silence_proof_for_subject` returns a `SilenceProofReport` with the
  bound size and root, so an accusation names the exact history it is
  about. Two witnessed roots for one size are reported as equivocation,
  not as a silence proof.
- **A checkpoint counts toward an accusation only with two independent
  operators**, the same bar as a WITNESSED verdict; it counted on one
  trusted receipt. Project-operated witnesses and the accused log's own
  operator (`subject_org`) never count.

### Verifiers agree on hostile input (review III, H2, H3, M3, P3)

- **The TypeScript verifier is strict Ed25519.** It used `node:crypto`
  alone, which accepts small-order points: 18 of 49 degenerate signatures
  the reference refuses passed, so a checkpoint signed by the identity
  point was UNANCHORED instead of INVALID, and a receipt from a
  small-order witness key counted toward WITNESSED. It now refuses a
  small-order key or `R` in any encoding, `s ≥ L`, and a key that is not
  a curve point, as ed25519-dalek's `verify_strict` does. Go already
  matched on every signature; both Go and TypeScript accepted a key
  binding whose session key is not a curve point, which the reference
  refuses, and now refuse it. New corpus vector
  `16_ed25519_strict.json` (49 signatures, 12 dossiers) pins all of it;
  SPEC §6 now states exactly what `verify_strict` accepts (mixed-order
  points included).
- **One rule for reading a dossier.** The TypeScript verifier threw on
  hostile input (`tree_size: 3.5`, text that is not JSON, `null`), gave
  verdicts for texts the reference refuses (`witness_receipts: {}` was
  UNANCHORED) and rounded integers above 2^53. Go matched keys
  case-insensitively and accepted nulls and duplicate fields; the Rust
  reference read a struct written as a JSON array. All three now follow
  serde's rule, written out in SPEC §9 and pinned by
  `17_dossier_parsing.json`. A text the reference cannot read
  never gets a verdict other than INVALID: `verifyDossier` (TypeScript)
  returns INVALID with "not a dossier: …" and never throws; the CLIs exit
  2; the libraries and bindings return an error.
- **Numbers and hex.** TypeScript inclusion proofs and fleet anchors use
  exact BigInt arithmetic (fleet trees beyond 2^53 were refused), and u64
  fields are `number | bigint`. Hex comparisons already matched the
  reference field by field; corpus 17 now pins each.
- The npm packages move with it: `@witness-log/client` 0.5.0 (the u64
  typing is a breaking change for code doing arithmetic on those fields),
  `@witness-log/node`, `@witness-log/ai-sdk` and `create-witness-log`
  0.4.0.

### Tools (review III, M2, P1, P2)

- **The outside swarm's exit code reflects what its personas check.**
  Security expectations were notes that never failed the run; every
  check is now an expectation, and a failed one fails the run. CI proves
  the gate works by running it with `--inject-fault weak-verifier` and
  `--inject-fault lax-witness` and requiring a failure.
- **Directories are built only from valid entries.**
  `registry/build_directory.py` concatenated entries unchecked; it now
  applies `validate.py`'s checks and refuses (exit 1, nothing printed) if
  any entry fails. `witness-log directory build` applies the same checks
  (https URLs, canonical keys, organisation names, required fields, no
  unknown fields or duplicate names) to every entry and reports every
  problem; `--allow-insecure` accepts http and loopback URLs for a local
  testnet, and `--url` also needs https without it.
- **The MCP server can pin its trust anchor.** With
  `WITNESS_LOG_TRUSTED_DIRECTORY` or `witness-log-mcp
  --trusted-directory`, that file is the only directory the tools use,
  and a directory passed in a tool call is refused rather than silently
  ignored. Every verdict carries `directory_source` (`pinned`, `default`,
  `caller` or none), and the tool descriptions say a directory must come
  from the operator, never from tool output or the counterparty. The MCP
  proxy takes its directory only from its own `--directory`.

### Security sweep of 0.6.0

The sweep found no secrets, private keys or vulnerable dependencies in
the tree or its history (gitleaks, a history-wide pattern scan,
`cargo deny` and `cargo audit` on all three Rust workspaces, `npm
audit`). It found the following, now fixed:

- **`journal serve` and `fleet serve` refuse browser requests.** On
  loopback, a web page in the operator's browser could append to the
  journal (or erase a payload) by a cross-site `fetch` or DNS rebinding.
  Both servers now answer 403 to a request with an `Origin` header or a
  `Host` that is not `localhost` or a loopback address on their own port.
  curl and the clients send neither, so they are unaffected;
  `--allow-remote` turns the check off.
- **MCP `submit_to_witnesses` cannot be pointed at internal addresses.**
  The witness client no longer follows redirects (a POST could be
  bounced to a GET anywhere, and part of the answer went back to the
  model). A directory passed in a tool call may not name link-local or
  cloud-metadata addresses, nor loopback or private ones unless the
  operator sets `WITNESS_LOG_ALLOW_PRIVATE_WITNESSES=1`; the connection
  goes only to the addresses vetted, so DNS rebinding cannot redirect it.
- **The MCP proxy starts the wrapped server without the identity seed**
  (`WITNESS_LOG_IDENTITY_SEED_ENV` and the variable it names).
- **The hook socket lives in a private directory.** Without
  `XDG_RUNTIME_DIR` it is `<tmp>/witness-log-<uid>/`, created 0700 and
  refused if foreign-owned or a symlink; the hook checks the socket's
  owner, and on Linux the daemon's uid, before sending anything.
- **Identifiers anchored with `$` accepted a trailing newline** (MCP
  session id and witnessed-head root, registry key, AP2 ids, VI network
  label); all use a full match now.
- **Python extras' minimum versions** start at releases with the
  published advisory fixes: `mcp>=2.2.0`, `langchain-core>=1.3.3`,
  `langgraph>=1.0.10`, `pydantic-ai-slim>=2.52.0`,
  `claude-agent-sdk>=0.2.121`.
- **The CLI's atomic writes no longer follow a planted symlink**: the
  temporary file has an unpredictable name and is created exclusively.
- **`testnet down` only signals a witness it started**: the pid must be
  in range and, on Linux, still be a `witness-log witness serve` process.
- **Deploy**: a `.dockerignore` keeps keys, journals and `.env` files out
  of the image build context; the image keeps the default per-address
  limits (only the Caddy-fronted compose service raises them);
  cloud-init checks the systemd unit it downloads against a pinned
  SHA-256, and CI checks the pin. `.gitignore` covers journals, salts,
  witness state and env files. `doctor --witness` documents the one probe
  file it writes.
- **The browser verifier has a Content-Security-Policy**, and its test
  fails on any violation. Its Go engine, and CI's Go jobs, now build with
  a supported toolchain (go1.26.9; the module still builds with Go 1.22).
- **Release provenance.** Every GitHub release asset now carries a SLSA
  build-provenance attestation. The GitHub Action checks it before
  trusting `SHA256SUMS` for v0.6.1 and later (`verify-provenance`,
  default `true`; skipped with a notice when there is no `gh` or token),
  as do the Docker image build and the witnessed report. SECURITY.md
  shows the command.
- **CI**: every action is pinned to a commit SHA; dispatch inputs reach
  scripts only through validated environment variables; the benchmark
  job runs with a read-only token; checkouts that never push keep no
  credentials; tokens go in headers, not URLs; `cargo deny` also covers
  the Node binding; npm publish jobs skip dependency install scripts.
- Swarm reports no longer record build-machine paths or the kernel.

### A second, independent audit of these fixes

An auditor who had not seen the work re-checked every fix above (including
a randomized probe of 10,780 tampered-leaf combinations against
`silence_proof`, none Censored, and 31 header variants against `journal
serve`) and found six low-severity gaps, and a few hardening points, now closed:

- **The address guard unwraps IPv4 carried in IPv6.** `64:ff9b::a9fe:a9fe`
  (NAT64 for 169.254.169.254), `64:ff9b::7f00:1` and `::a9fe:a9fe`
  passed; mapped, compatible, SIIT, NAT64, 6to4 and Teredo forms are now
  checked as the IPv4 address they deliver to.
- **Registry entries**: text fields must be JSON strings (validate.py
  converted them with `str()`); `name`, `operator_org` and
  `compute_provider` may not contain invisible or control characters (a
  zero-width space made one operator look like two); an IP-address host
  must be a public address in ordinary notation (`2130706433`, `127.1`,
  `[::ffff:127.0.0.1]` and `169.254.169.254` were accepted). validate.py
  and `directory build` share one explicit list, so they refuse the same
  entries.
- **`testnet down` checks the pid on macOS and Windows too**, not only on
  Linux.
- **`save_snapshot` creates its temp file exclusively, mode 0600, and
  removes it if the rename fails**; it held the identity seed and was left
  behind.
- **One nesting limit in all three verifiers.** Go refused unknown keys
  nested 10,000 deep, which Rust and TypeScript read, and the TypeScript
  parser kept a frame per level: a 10 MB text with an ignored key nested 5
  million deep took over 1 GB, a fatal out-of-memory on a small heap. A
  dossier text now nests at most 1000 arrays and objects deep (SPEC §9;
  honest dossiers nest at most 5, a fleet anchor 127); deeper is not a
  dossier, everywhere. TypeScript keeps nothing for ignored keys and fails
  that text in 9 ms.
- **Numbers at binary64's edge.** The reference refused a `fleet_anchor`
  holding a finite number near f64::MAX ("number out of range") that Go
  and TypeScript read; serde_json now rounds correctly (`float_roundtrip`),
  as Go and JavaScript do. A literal that rounds to infinity is refused by
  all three.
- **Echoed input is bounded.** A 10-million-digit `tree_size` took 2.9 s in
  TypeScript and came back whole in `failures[0]`; Rust and Go echoed
  10 MB strings in parse errors. Messages quote at most 64 characters of
  an input, and its length.
- **The object-only rule cannot be bypassed from another crate.** The wire
  types' derives sit on private mirror types, so `Dossier::deserialize(d)`
  called by path no longer reads a struct written as an array.
- Corpus 17 gains 16 cases for all of the above (136 texts). New API:
  Rust `Dossier::from_json` (the depth check, then serde; plain
  `serde_json::from_str::<Dossier>` does not check depth),
  `DossierParseError`, `MAX_DOSSIER_DEPTH` and `witness_log_core::echo`;
  Go `MaxDossierDepth`. The depth rule covers dossier text: a trusted
  directory, evidence or revocation file nested more than 10,000 deep is
  still refused by Go and read by Rust (files the caller supplies).
- **Provenance checks pass `--deny-self-hosted-runners`**; the witnessed
  report keeps no credentials in its checkout; git gets tokens only
  through its environment; the release image's build context is only its
  binaries and entrypoint.

### A third check

A third reviewer re-checked the second round (0 disagreements over 348
depth texts and the regenerated corpora) and found one more verifier
divergence and some loose ends, now fixed:

- **Go read some huge `fleet_anchor` literals as finite.** `strconv.ParseFloat`
  keeps 800 mantissa digits and misplaced the decimal point of a literal
  with more digits than that before the point: `1` + 800 zeros + `e-491`
  (1e309) was 1e308 in Go and infinite in Rust and TypeScript, so Go
  returned UNANCHORED where the others refused the text. Go now reads the
  literal as `0.<digits>e<exponent>`. Three corpus 17 cases (139 texts).
- **Registry URLs are read by one strict rule in both validators**:
  printable ASCII, no backslash; the host a DNS name (an IDN in its xn--
  form) or a bracketed IPv6 address; no user info or percent-encoding.
  Hosts like `10.0.0.%31`, fullwidth digits, `10.0.0.1\@evil.example` or
  a tab inside an address, which clients decode to a private address,
  were accepted; `3fff::/20` is refused too. A differential run of 3,351
  generated entries: validate.py and `directory build` now agree on every
  one (348 disagreed before), and validate.py no longer crashes on a
  list-valued name.
- **The address guard**, with `WITNESS_LOG_ALLOW_PRIVATE_WITNESSES=1`,
  still refuses the local-use NAT64 prefix, GCP's IPv6 metadata address
  and Azure's WireServer; site-local `fec0::/10` counts as private.
- **`testnet down`** signals only the process serving that member's own
  state directory, not any witness.
- **The witnessed report** runs in a read-only job; a separate job, which
  runs none of the downloaded code, commits the report.

Known and left as is: the TypeScript reader can still use 20 to 40 times
a hostile dossier's size in memory for some shapes (Rust and Go are in the
same range); verifiers that read untrusted dossiers should cap the input
size. Report fields (not failure messages) still echo a dossier's
`identity_pubkey` and a fleet anchor's `origin` whole.

### Behaviour changes

- `silence_proof` returns `Inconclusive` where 0.6.0 returned `Censored`
  on leaves that do not reproduce the witnessed roots, or on checkpoints
  with fewer than two independent operators.
- A dossier (or directory, checkpoint, revocation list) written with a
  struct as a JSON array is refused by the Rust reference, as the schema
  always said; TypeScript `verifyDossier` returns INVALID instead of
  throwing on a non-dossier, and validates the directory and revocations
  passed in its options (a `TypeError` if malformed).
- A dossier text nesting more than 1000 arrays and objects deep is not a
  dossier (exit 2; INVALID in TypeScript), in all three verifiers.
- `witness-log directory build` refuses entries `validate.py` refuses
  (http, loopback and non-public IP URLs among them) and an http `--url`,
  unless `--allow-insecure`.
- `journal serve` and `fleet serve` refuse requests with an `Origin`
  header or a non-loopback `Host` unless `--allow-remote`.
- The MCP server refuses a tool-call directory that names loopback or
  private witnesses unless `WITNESS_LOG_ALLOW_PRIVATE_WITNESSES=1`, and
  any tool-call directory when a directory is pinned.

## 0.6.0 — 2026-10-18

No wire-format, leaf-encoding or verdict-rule change: every dossier
verifies as it did under 0.5.0 unless the caller passes one of the new
inputs below. One removal: `--no-strict` (announced in 0.5.0). Two
behaviour changes for operators: the CLI now speaks `https://`, and a
witness with a damaged record keeps serving its other logs instead of
refusing to start. Malformed `--evidence` items, which some verifiers
ignored, are now a usage error everywhere.

### Verification

- **`--subject-org`: a log's own operator never counts as independent of
  it.** The independence rule excluded the subject's operator only when
  the trusted directory listed the log's own key, which an ordinary agent
  key never is, so an organisation running both an agent and a witness
  counted as one of its own two independent operators (two organisations,
  each with an agent and a witness, reached WITNESSED for each other's
  logs with one genuinely independent cosigner each). Every verifier now
  takes the log's operator from the caller, normalised like
  `operator_org`, and counts its witnesses as receipts but never as
  independent operators; it can only lower a verdict. Rust
  `VerifyContext.subject_org` and `evaluate_quorum_for_subject`; CLI
  `--subject-org` (and a reminder when it is absent); Go
  `Options.SubjectOrg`, `EvaluateQuorumForSubject`, `--subject-org`;
  TypeScript and Node `subjectOrg`; wasm `subject_org`; Python
  `verify_dossier_json(subject_org=)`; the GitHub Action's `subject-org`.
  `verify --json` gains `subject_org`. Corpus 13 gains four cases with
  expected independent-operator counts.
- **`verify --json` has a schema**: `spec/verify-output.schema.json`, with
  the stability rule written down (fields only added, consumers ignore
  unknown ones, failure wording not part of the contract). CI validates
  the reference CLI's output and the bindings' report against it.

### Breaking

- **`--no-strict` is removed**, as RFC-0002 announced (it restored the 0.4
  exit codes for one release, 0.5.x). `witness-log verify --no-strict` and
  `witness-log-verify --no-strict` are now a usage error (exit 2) that names
  the replacement: `--allow-sub-majority` accepts a sub-majority WITNESSED
  (exit 11) as 0. `--strict` is still accepted and does nothing. The
  `strict` field of `verify --json` stays, always `true`.

### Security review of 0.5.0 (round 3)

An internal review against the released 0.5.0 found no way to forge an
equivocation accusation against an honest identity; it found verdict
divergences, a fail-open and concurrency regressions. Fixed, each with a
regression test:

- **The TypeScript verifier ignored evidence in the format `witness
  serve` writes** (`{"kind":"equivocation","proof":{...}}`): `verifyDossier`
  returned WITNESSED where the Rust verifier returned DIVERGED for the same
  inputs. One rule now applies in Rust, Go and TypeScript: an evidence item
  is a JSON object, the proof itself or the proof under `"proof"`, with
  string `origin`, `log_vkey`, `earlier_note` and `conflicting_note`;
  anything else is a usage error (exit 2, or an exception).
- **Equivocation proofs are parsed alike.** Rust took the key ID from the
  file's `log_vkey`; it is now derived from the origin and the file's must
  equal it (THREAT_MODEL: nothing about the key comes from the file). All
  three cap a note at 64 signature lines, refuse a signature line whose key
  name is empty or contains `+` or Unicode White_Space (as
  `golang.org/x/mod/sumdb/note` does), validate the 8-hex key ID, and
  decode base64 strictly; Rust no longer reads a JSON array as a proof.
- **Go CLI flags** are parsed exactly as the Rust CLI's: an unknown flag
  (`--known-heads`, `--evidance`) exits 2 instead of being skipped with the
  argument after it, the last of a repeated flag wins, the last of
  `--strict`/`--no-strict` wins, and `--min-witnesses 0`, a non-hex
  `--identity` and Go-only number forms exit 2. `--threshold 0` now means
  zero. Go `Options.ThresholdSet`.
- **Known heads** above 2^53 are accepted by TypeScript and reported
  unchecked, as in Rust and Go; a byte-order mark around one is refused
  everywhere.
- **Operator labels** normalise alike: TypeScript splits on exactly
  Unicode White_Space (it treated U+FEFF as whitespace and U+0085 as not),
  and Go applies the Final_Sigma and U+0130 lowercase rules. SPEC §7 states
  the normalisation.
- **The browser verifier** ticked "consistent with your known heads" for an
  INVALID dossier and for heads it never compared; it now shows those rows
  only when the heads were compared.
- **Corpus vector 15** (`15_evidence_and_args.json`, 51 cases) pins all of
  the above, including which inputs a verifier must refuse, for every
  verifier's test suite.
- **Python `WitnessService` could deadlock the process** (regression in
  0.5.0): `add_log` waited for the service's lock while holding the GIL,
  and `log_count` retook the GIL while holding that lock; a witness serving
  `GET /` and POSTs while `add_log` ran froze within a second. The binding
  now never waits for one of its locks with the GIL held and never holds
  one while retaking the GIL (`lock_py` and its blanket `unsafe impl Send`
  are gone).
- **`forget()` could return True while the payload survived** in
  `.payloads` (regression in 0.5.0): a concurrent append's payload record
  could land after the forget. Appends and forgets now take the payload and
  journal locks in one order, the store refuses a record for a forgotten
  index, and `payload(i)` returns None for a redacted leaf.
- **MCP `verify_chain_integrity` could never report a rewritten journal**:
  the witnessed head was passed as a known head only when the journal still
  reproduced it. It is now always passed (with the cosigned head from
  `.witnesses.json`), a journal shorter than its witnessed head is a tamper
  alert, and `witnessed_size` always comes from the file. The proxy's
  `audit__export` had the same blind spot and now returns `tamper_alerts`.
- **MCP proxy: a call sent during a server restart ran on the new server
  but was reported and journaled as failed** (regression in 0.5.0), so a
  host retry ran it twice. Pending calls now record which server process
  they were written to, and only calls written to the dead one are failed;
  `initialize` reaches the new server before any call.
- **MCP proxy: a failed respawn wedged the proxy.** It now counts against
  `--max-restarts`, fails pending calls, and exits non-zero with the reason.
- The MCP tools and `audit__export` report `split_view_unsafe` next to every
  witnessed verdict.

### CLI

- **`https://` witnesses.** The built-in client refused every `https://`
  URL, while the public registry requires `https://` and cloud-init
  registers its witness as `https://<ip>.sslip.io`, so `witness-log
  submit` could not reach a registered witness at all. It now speaks TLS
  (rustls on ring, Mozilla roots compiled in; `WITNESS_LOG_CA_FILE=<pem>`
  trusts exactly the CAs in that file instead), for `submit`, `directory
  build --url` and `testnet`. Behind the default `https` feature. The
  binary grows from about 2.5 to 4.4 MB.
- **`witness-log doctor`** checks a setup and prints the fix for each
  problem, changing nothing: whether this binary reaches `https://`
  witnesses; whether a journal replays, is private, has a stale lock, and
  stands behind, level with, or **contradicting** the head witnesses
  cosigned; whether WITNESSED is reachable with a directory at all and
  whether every witness answers with the key the directory lists; whether
  a witness state directory is sound. Exit 0 / 1 / 2; `--json`.
- `witness verify-evidence --help` said 30 for "not proven"; it exits 40.

### Witness

- **Records are read on demand.** `witness serve` no longer reads every
  per-log record at startup: it lists `logs/` by name and loads a record
  when its log next submits, with a 4,096-record cache. Measured: 100,000
  logs start in about 0.5 s (was 7–10 s cold) in 3.3 MiB (was 148 MiB).
  The on-disk format is unchanged. A record that cannot be read now fails
  its own log closed (HTTP 500) and is never treated as a new log; before,
  it stopped the whole witness at startup. Do not delete a damaged record
  to clear the error: restore it (OPERATORS.md, "Start-up time and
  memory").

### Integrations

- **Claude Agent SDK**: `witness_log.integrations.claude_agent_sdk`
  (`witness_hooks(log)` is the `hooks=` value for `ClaudeAgentOptions`):
  every tool call as an intent and a result leaf with the payloads
  `witness-log-hook` writes, paired by `tool_use_id`, `strict=True` to deny
  a call that could not be recorded, subagent routing with
  `AgentJournals`. Extra `witness-log[claude-agent-sdk]` (>= 0.1.50).
- **GitHub Action**: `uses: 0xAndersen/witness-log@v0.6.0` downloads the
  released CLI, checks it against `SHA256SUMS`, runs `verify`, and gates
  the job on the verdict, with outputs and a job summary
  (docs/wiki/GitHub-Action.md).

### Experimental: fleet checkpoint log (RFC-0001)

Not part of the spec; nothing changes for a caller who does not opt in.
One append-only log per organisation whose entries are its agents'
checkpoint notes, so an existing transparency-log witness can be enrolled
once per organisation instead of once per agent (docs/wiki/Fleet-Log.md).
`witness-log fleet init / serve / witness`: the fleet log refuses a
same-size fork of any agent (422 with an equivocation proof, like a
witness) and gets its own checkpoint cosigned by ordinary witnesses
through `add-log` and add-checkpoint. `submit --fleet <url>` writes a
dossier with an optional `fleet_anchor`. `verify --accept-fleet-anchor`
(requires `--subject-org`; Go, TypeScript, Node, wasm and Python take the
same opt-in) also counts directory witnesses that cosigned the fleet
checkpoint, deduplicated by key across both paths; a failed anchor is
reported and adds nothing; fleet cosigners never make a dossier
split-view resistant, so WITNESSED through the fleet alone exits 11. The
report gains `fleet_anchor`, `witnessed_via` and `witness_paths`. Corpus
vector 14. No tiles yet. Whether transparency-log operators will enroll
such a log is the RFC's open question 3; the operator email drafts in
docs/outreach ask it.

### Operators and adoption

- **Three-organisation pilot**: `examples/pilot-triangle/run.py` (CLI
  only, localhost, runs in CI) and docs/wiki/Pilot-Three-Organisations.md:
  three organisations with one witness each is the smallest group in which
  every member's logs reach WITNESSED without anyone else.
  docs/outreach/founding-operators.md is the one-page ask and three email
  drafts for recruiting the first two outside operators.

### Packages

crates `witness-log-core`, `-network`, `-cli` 0.6.0; PyPI `witness-log`
0.6.0; Go module `clients/go/v0.6.0`; npm `@witness-log/client` 0.4.0,
`@witness-log/node` 0.3.0, `@witness-log/ai-sdk` 0.3.0,
`create-witness-log` 0.3.0 (versioned; publishing to npm still needs the
owner's token). TypeScript: `KnownHead.tree_size` is `number | bigint`
(sizes above 2^53), and `parseEvidence` is exported.

### Docs and contributing

- **Docs that run.** `docs/doctest.py` runs every code block marked
  `<!-- doctest -->` in CI (13 so far: README, Quickstart-CLI,
  Quickstart-Python, Getting-Witnessed). It found that Quickstart-Python
  section 4 reopened a journal its own section 1 still held (OSError for
  anyone following along), that Getting-Witnessed's "complete" script had
  no journal, and that both hand-run witness scripts raced their
  witnesses' startup; all fixed.
- `make check` runs what CI's main jobs run and skips missing toolchains;
  a dev container (Rust, Go, Node, Python) for Codespaces.
- SPEC: the verify output contract (§9.2); three "planned for 0.4.0"
  statements that shipped in 0.4.0 now say what exists.

## 0.5.0 — 2026-10-14

Breaking. RFC-0002 is implemented: a failed check is a new verdict,
INVALID (exit 40); DIVERGED (exit 30) now means only that a valid dossier
contradicts evidence the verifier brought; and strict mode is the default,
so a WITNESSED dossier cosigned by fewer than a strict majority of the
trusted directory exits 11. No wire-format, leaf-encoding or dossier
change: every historically issued dossier verifies with the same
cryptographic result, and only the name and exit code of a failure change.
SPEC §9.1–§9.2 carry the normative text.

### Breaking

- **Five verdicts; INVALID split from DIVERGED.** `witness-log verify`,
  `Dossier::verify` and every binding report **INVALID, exit 40**, when a
  check fails: checkpoint signature, identity (including a wrong
  `--identity`), leaf structure, key bindings or revocations, Merkle
  continuity (tampered, reordered, dropped or appended leaves). These were
  DIVERGED, exit 30. **DIVERGED, exit 30**, is narrowed to a dossier that
  passes every check and contradicts evidence the verifier supplied: a
  `--known-head` it does not reproduce, or an `--evidence` witness
  equivocation proof that verifies for this identity. Without either
  input, `verify` cannot return DIVERGED. Precedence: INVALID beats
  everything (contradictions are only checked for a valid file); DIVERGED
  beats WITNESSED, CONSISTENT-UNWITNESSED and UNANCHORED. Rust:
  `Verdict::Invalid` is a new variant.
- **Strict is the default: exit 11.** A WITNESSED verdict whose cosigning
  witnesses are not a strict majority of the trusted directory exits
  **11** instead of 0: a conflicting history could have been cosigned by
  the rest. The verdict word stays WITNESSED. `--allow-sub-majority`
  accepts it as 0; `--no-strict` restores the 0.4 reading (no 11) for one
  release and does not turn 40 back into 30; `--strict` is still accepted
  and does nothing. Unlike the RFC's draft, `--min-witnesses N` with 2N at
  or below the directory size is not a usage error: the gate applies as
  written, and a sub-majority WITNESSED result exits 11.
- **Other commands moved from 30 to 40** (a failed check, not a
  contradiction): `diff` when either copy is invalid or tampered (two
  valid, conflicting copies still exit 30); `c2sp verify` when a supplied
  key does not verify or none does ("REJECTED (exit 40)"); `c2sp export`
  with nothing to export; `witness verify-evidence` NOT PROVEN (PROVEN is
  still 0). `demo --tamper` exits 40, and `submit --allow-partial` exits
  40 for a dossier that fails a check. A `bind` mismatch stays 30.
- **Report and JSON.** The report (`verify --json`, field `report`) gains
  `split_view_unsafe` (bool), `failures` (why INVALID; empty otherwise;
  wording not normative), `contradictions` (why DIVERGED) and
  `known_heads_unchecked` (`"<size>:<root>"`); `report.verdict` adds
  `"invalid"`. The top-level `verify --json` object gains `strict`,
  `allow_sub_majority` and `exit_code`. Rust: `VerifyContext` gains
  `known_heads` and `evidence`, so a struct literal needs both.
- **TypeScript (`@witness-log/client`).** The `Verdict` type adds
  `"INVALID"` and `EXIT_CODES` gains `INVALID: 40`. `verifyDossier`
  returns INVALID, not DIVERGED, for a malformed or tampered dossier, and
  `failures` is filled for INVALID; `exitCode` can be 11 or 40; `ok` is
  true only for WITNESSED with exit 0. `WitnessLogCLI.diff` returns
  `exitCode` 40 for a tampered copy.
- **Go.** `Verdict` adds `Invalid` (`ExitInvalid` 40,
  `ExitSplitViewUnsafe` 11). `VerifyDossier` returns `Invalid`, not
  `Diverged`, for unparseable input, and `Report.Failures` is filled for
  `Invalid` and always serialised. `witness-log-verify` exits 11 and 40
  like the Rust CLI.
- Python (`verify_dossier_json`), Node (`verifyDossierNative`), wasm and
  the browser verifier report `invalid` / INVALID where they reported
  `diverged` / DIVERGED for a failed check; the MCP server's
  `verify_chain_integrity` verdict list adds `invalid`.

### Added

- **`verify --known-head <size>:<root hex>`** (repeatable): a head the
  verifier already trusts for this identity. A dossier whose first
  `<size>` leaves give a different root is DIVERGED. A head larger than
  the dossier cannot be checked; it is listed in
  `report.known_heads_unchecked`, not an error.
- **`verify --evidence <file>`** (repeatable): a witness equivocation
  proof, as `witness serve` writes it (`{"kind":"equivocation","proof":{...}}`)
  or bare. It counts only if it verifies under the key named by the
  canonical origin `witness-log/<identity hex>` (the proof's own
  `log_vkey` must be that key); then the verdict is DIVERGED.
- **`verify --allow-sub-majority`** and **`verify --no-strict`** (above).
- **Corpus vector 13** (`corpus/13_verdicts.json`), a verification vector
  rather than an encoding vector: whole deterministic dossiers, a trusted
  directory, three equivocation proofs (one valid for the identity, one
  signed by a stranger's key under the identity's origin, one valid but
  about another identity) and 20 cases with the expected verdict, exit
  code, `split_view_unsafe`, `internally_consistent`, whether `failures`
  is non-empty, the counts of `contradictions` and
  `known_heads_unchecked`, and `valid_receipts`. Generated by `cargo run
  -p witness-log-network --example generate_verdict_corpus`; run by the
  Rust, Go, TypeScript, Node (native and TypeScript) and wasm verifiers.
  It is not part of `witness-log conform`, which compares the encoding
  vectors 01–12.
- **The same inputs in every binding.** Go: `Options.KnownHeads`,
  `Options.Evidence`, `ParseKnownHead`, `Report.ExitCode(allowSubMajority)`,
  `Report.SplitViewUnsafe`, `Failures`, `Contradictions`,
  `KnownHeadsUnchecked`; `witness-log-verify --known-head`, `--evidence`,
  `--allow-sub-majority`, `--no-strict`. TypeScript: `verifyDossier(d, {
  knownHeads, evidence, allowSubMajority })` returns `{ verdict, exitCode,
  ok, splitViewUnsafe, failures, contradictions, report }`;
  `WitnessLogCLI.verify` takes `allowSubMajority`, `knownHeads`,
  `evidence` and `revocations`. Node: `verifyDossierNative` takes the same
  options and returns the same result. Python: `verify_dossier_json(...,
  known_heads=None, evidence_json=None)`. wasm: `VerifyOptions` gains
  `revocations`, `known_heads` and `evidence`, and `exit_code` honours
  `allow_sub_majority`.
- **Equivocation proof verification in Go and TypeScript**:
  `(*EquivocationProof).Verify()` and `verifyEquivocationProof`, keyed by
  the canonical origin as in Rust; TypeScript also exports
  `parseKnownHead` and `EXIT_SPLIT_VIEW_UNSAFE` (11).
- **MCP server**: `verify_chain_integrity` passes the last witnessed head
  as a known head when the chain has grown since, so a journal rewritten
  after witnessing reports `diverged`, with a `contradiction:` tamper
  alert.
- **`examples/rewrite-attack/run.py` step 9**: `verify rewritten.json
  --known-head 4:<honest root>` exits 30, and `verify honest.json
  --evidence <witness evidence file>` exits 30.
- Docs: SPEC §9.1–§9.2, the CLI reference, Verification and verdicts,
  the glossary, troubleshooting, the threat model and the client READMEs
  describe the five verdicts; RFC-0002 is marked Implemented (0.5.0) with
  the resolution of its open questions.

### Fixed (100,000-agent swarm against this release)

`examples/swarm/reports/outside-100k-0.5.0.md` has the run: 100,000
agents, 37 personas, 4.63 million operations, 0 crashes, and no regression
from the 0.4.3 leaf and journal changes. Its two findings, plus one from
the 10,000-agent confirmation run, are fixed with regression tests:

- **Python: the GIL was held across fsync.** `JournaledLog.sync`,
  `forget`, `close`, `create`/`resume` and `WitnessService` request
  handling held the GIL while the disk flushed, so one thread's `sync`
  stalled every Python thread in the process (a 1 ms sleep loop next to
  eight syncing threads ran at a 44 ms median gap on the swarm host; it is
  now 1.2 ms). They release it, as do `verify_dossier_json`,
  `to_dossier_json`, `inclusion_proof`, `leaves_json` and the
  add-checkpoint and dossier-from-responses calls. A thread waiting for a
  log another thread is using waits without the GIL.
- **`Witnesser.request()` blocked** (0.8% of calls over 50 ms, up to
  ~0.5 s). It read the log's size and took the state lock, so it queued
  behind the background round and the GIL. It now sets a flag and posts a
  wakeup; the background thread reads the size. 0 of 2,310 calls over
  50 ms in the confirmation run (max 0.2 ms).
- **MCP proxy `audit__export` handed on an unwitnessed dossier** when it
  arrived while a periodic `--submit-every` round was still covering an
  older head (16 of 582 proxy agents). It now waits for that round, then
  witnesses the head it did not cover.
- **MCP proxy crash recovery**: the crashed call's error reached the host
  before the replacement server was running, so a host that retried at
  once could get "server unavailable". The error now goes out after the
  restart, host messages wait for a restart in progress, and a proxy that
  hits `--max-restarts` always exits non-zero.
- **`verify` validated every leaf twice** since the INVALID split (once
  for the boolean, once for the failure text): ~15% of a 10,000-leaf
  verify, which tripped the overhead budget. Once now.

### Changed

- npm packages: `@witness-log/client` 0.3.0, `@witness-log/node` 0.2.0
  (and its platform packages), `@witness-log/ai-sdk` 0.2.0,
  `create-witness-log` 0.2.0, whose templates' `verify.mjs` take
  `--known-head` and `--allow-sub-majority` and exit 40 when the two
  verifiers disagree.
- CI: every action on its first Node 24 major (no Node 20 deprecation
  warnings); runners pinned to `ubuntu-24.04` ahead of the
  `ubuntu-latest` move to 26; staticcheck pinned; the Pages deploy runs
  only once `PAGES_ENABLED` is set, so `main` is not red while Pages is
  off; Dependabot for actions and Cargo.
- `CODE_OF_CONDUCT.md`, a pull request template, and an issue-template
  config pointing questions to Discussions and vulnerabilities to private
  advisories. `RELEASING.md` covers the Go module tag
  (`clients/go/vX.Y.Z`) and the npm tags.
- The README demo GIF shows the tamper case as INVALID, exit 40.

### Migration

A script that treated exit 30 as "tampered" should treat `>= 30` as "do
not trust": 40 is a failed check, 30 is a valid file that contradicts
evidence you supplied, and neither is safe to accept. `-ge 20` still
means "do not trust this". A script that gates on `== 0` now also rejects
11, a WITNESSED dossier cosigned by fewer than a strict majority of the
directory; pass `--allow-sub-majority` if a sub-majority gate is what you
mean, or verify against a directory of the witnesses you actually submit
to. `--no-strict` restores the 0.4 reading of 11 for one release.
`verify --json` consumers that match on `report.verdict` need an
`"invalid"` arm; TypeScript code that switches over `Verdict` or
`EXIT_CODES` needs an `INVALID` case, and Go code that switches over
`Verdict` needs `Invalid`.

## 0.4.3 — 2026-10-14

Non-breaking. Closes the last open item from security review round 2 and
lands RFC-0005 as an experimental extension.

### Fixed

- **A failed append no longer leaves memory ahead of the journal** (review
  round 2, P1). If the journal or the salt sidecar refuses a write after a
  leaf entered the in-memory tree, the leaf is rolled back and any partial
  record is cut off the file, so a checkpoint can only sign a head a
  restart reproduces and the append can be retried at the same index. If
  the partial record cannot be cut off, the journal refuses further writes
  until it is reopened. Journaled `forget` now writes the tombstone first
  and erases the salt second: a failure either changes nothing or leaves a
  recorded erasure that `resume` completes.

### Added

- **RFC-0005, index-based revocation (experimental).** A revocation can
  name the tree size at which it takes effect (`as_of_index`), signed
  under a distinct `witness-log-revoke-v2` message. Every verifier (Rust,
  Go, TypeScript, Python, Node, browser) rejects leaves at or past the
  index and heads larger than it, whatever their timestamps; a verifier
  older than 0.4.3 rejects the statement outright (fails closed). Issuing
  one needs an explicit opt-in.
- **`witness-log log revoke`**: sign a revocation from the shell
  (`--reason`, `--as-of-ms`, `--out`; `--experimental --as-of-index N |
  --at-current-size` for RFC-0005). Previously revocations could only be
  issued from Rust. Python: `JournaledLog.revoke_json(...)`.
- **Verifier-supplied revocations everywhere**: `verify --revocations`
  accepts one statement or an array; Python `verify_dossier_json(...,
  revocations_json=)`, Node `revocations`, TypeScript `revocations`, Go
  `Options.Revocations` / `--revocations`. The Go and TypeScript verifiers
  now also apply the 0.4.2 checkpoint-timestamp cut-off.
- **Corpus vector 12** (`12_revocation.json`): v1 and v2 messages and
  signatures, and six cut-off cases.
- **Torn-write coverage**: an exhaustive test truncates a journal with
  every record shape, and its salt sidecar, at every byte;
  `fuzz_journal_damage` runs the same invariants on fuzzer-chosen
  histories nightly.

## 0.4.2 — 2026-10-12

A second security review of core and the verify path
(`docs/reviews/round-2-core-and-verify.md`: 1 high, 3 medium, 5 low, 4
info), every finding pinned by a test that asserted the defect and now
asserts the fix, plus the open-issue sweep. No wire-format change; two
validation rules tightened (below) that every verifier applies.

### Fixed (security review)

- **A crash between a journal record and its newline could lose a
  committed leaf** (high). Records were written as two `write(2)` calls;
  a record left without its terminator was accepted on resume, the next
  record was glued onto it, and the resume after that dropped the merged
  line as a torn tail, taking a leaf that may have been witnessed with
  it. Records are now one write; an unterminated last record is kept and
  terminated before anything else lands; the same in the salt sidecar; a
  tear inside a multi-byte character is healed instead of refused.
- **Equivocation proofs trusted the key inside the file** (medium): a
  proof signed with a stranger's key under a victim's canonical origin
  verified and `witness verify-evidence` printed PROVEN. The key is now
  taken from the origin (`EquivocationProof::verify`) or supplied by the
  checker (`verify_with_key`, `verify-evidence --vkey`).
- **Revocations** (medium): a checkpoint signed at or after `as_of_ms`
  is no longer evidence of anything, and a verifier can supply
  revocations it knows about (`VerifyContext::revocations`,
  `verify --revocations <json>`) so a dossier that omits one is judged the
  same way. The timestamp cut-off is still holder-controlled; an index
  cut-off witnesses can pin is RFC-0005.
- **Leaf validation** (low), in the Rust, Go and TypeScript verifiers:
  fields of another leaf type are rejected (they are not committed by the
  root, so they were free to edit and still displayed); markers must
  commit the all-zero hash; a redaction must name an earlier leaf.
  `forget` refuses an ExternalAnchor leaf, whose content lives in
  cleartext in the leaf (SPEC §2, §8).
- `old <size>` in a witness request must be a canonical integer; a note
  signature with no signature bytes is refused.

### Fixed (issues)

- #12 `testnet up` clears the inherit flag on its own stdio before
  spawning witnesses, so a parent reading it through a pipe sees EOF on
  Windows; the six integration tests run on Windows again.
- #11 `clients/go/interop`: witness-log notes and cosignatures verified
  by the reference libraries the ecosystem runs (`golang.org/x/mod`
  signed notes, `transparency-dev/formats` cosignature/v1) on the corpus
  vector and a live `c2sp export`; a CI job.
- #10 the three SCITT/C2SP community questions as post-ready mails
  (`docs/launch/community-questions.md`).
- #5 the npm workflows publish from an `NPM_TOKEN` secret until trusted
  publishing exists; #2 `image-public-check.yml` proves an anonymous pull.

## 0.4.1 — 2026-10-12

Findings from a 100,000-agent swarm run against 0.4.0 (`examples/swarm/outside_0_4.py`,
37 personas covering every surface shipped in 0.4.0), each fixed with a
regression test. No wire-format, leaf-encoding or verdict change.

### Fixed

- **Python: `verify_handoff_binding` and `verify_authorization_binding` return
  `bool`.** They returned `None` for success and the reason for failure, so
  the natural `if witness_log.verify_handoff_binding(...)` read a bound pair
  as false. The reason is now `handoff_binding_error` /
  `authorization_binding_error` (`None` when bound). Breaking for code that
  tested `is None`.
- **Node: `canonicalJson` is RFC 8785.** It escaped every non-ASCII character
  as `\uXXXX`, so a payload with a non-ASCII key or value hashed differently
  in Node and in Python; it now emits literal UTF-8 and the same `"nan"` /
  `"inf"` strings for non-finite numbers. Tests pin the bytes to the Python
  package's output.
- **Python: `log.witnessed_dossier_json()`.** `to_dossier_json()` never holds
  receipts, so an export taken after a successful `submit` (the MCP proxy's
  `audit__export`, the hook daemon's `export`) came out CONSISTENT-UNWITNESSED.
  `submit` and the `Witnesser` now save the round's responses in
  `<journal>.witnesses.json` (`last_round`; the CLI ignores the field) and
  `witnessed_dossier_json()` rebuilds the dossier with its cosignatures. The
  proxy and the daemon witness the current head before exporting and export
  that dossier.
- **`witness-log-hookd` releases the journal before removing its socket**, so
  a client that waits for the socket to disappear and then opens the journal
  no longer races the lock.
- **MCP proxy `audit__export`** witnesses the current head before exporting
  and gates its verdict on the cosignature count `submit` used instead of
  0.66 of the directory (against a 20-witness directory no export could be
  WITNESSED). Same count gate in the hook daemon.
- **`witness-log-hookd` no longer changes the process umask** around its
  socket bind (it bound in a private directory and moves the socket into
  place); an in-process daemon had made sibling threads' CLI output 0600.
- `@witness-log/node` and the proxy/hook docs updated accordingly. Report:
  `examples/swarm/reports/outside-100k.md`.

## 0.4.0 — 2026-10-12

Driven by two outside evaluations of 0.3.6: a newcomer could not get from
`cargo install` to a WITNESSED dossier without writing code; framework
developers and an MCP gateway team found the Python package and MCP
server short of disclosure, submit and sealing helpers. No wire-format,
leaf-encoding or verdict change; the two-operator rule is unchanged.

### Added (CLI, core, network)

- **`witness-log testnet up|status|down`.** N local witnesses (default 3)
  as child processes of the binary, each with its own key, operator name
  (`testnet-a`, `testnet-b`, ...) and loopback port, plus the directory
  file listing them (`--out`). `down` stops them by pid file (SIGTERM then
  SIGKILL; `taskkill` on Windows); keys and state are kept. Linux, macOS
  and Windows CI.
- **`witness-log log init|append|forget|export|disclose|info`.** A journal
  from the shell: `append` takes `--intent|--result|--memory` with the
  payload as an argument, `@file` or `-` (stdin), and `--outcome ok|error`
  for results; `disclose <index>` prints the leaf, its payload hash and
  its salt so a verifier recomputes `SHA256(bucket_pad(payload) || salt
  || index)` for that one entry; `export` writes an unwitnessed dossier.
  `--sealed` journals never hold their seed.
- **`witness-log submit`** as a top-level alias of `witness submit`.
- **`witness-log journal serve <journal> --listen 127.0.0.1:7390`.** An
  HTTP front for one journal: `POST /append {kind,payload,outcome?}`,
  `POST /forget {index}`, `POST /submit {directory_path?,want?,min?}`,
  `GET /dossier`, `GET /info`. Loopback only unless `--allow-remote`.
- **`witness-log directory build [--registry DIR | --url URL]
  [--include-project] --out trusted.json`** reads one entry per file,
  the layout and output schema of `registry/build_directory.py`, and
  **`directory add <trusted.json> --vkey <c2sp vkey> --org --url
  [--compute]`** adds a witness by its verifier key.
- **`--identity-seed-env NAME` / `--identity-seed-file F`** on `submit`,
  every `log` command, `journal serve`, `c2sp show` and `c2sp export`:
  sealed journals are first-class from the CLI, and the seed is never a
  command-line argument.
- **`verify --strict`**: exit **11** unless the verdict is WITNESSED and
  the cosigning witnesses are a strict majority of the directory. Opt-in;
  without the flag every exit code is as before.
- **`witness init --json`** prints one JSON object (`identity`, `vkey`,
  `org`, `name`, `url`, `data_dir`, `entry`) and nothing else on stdout.
- **`c2sp export <dossier.json> [--directory trusted.json] [--sign-with
  <journal>] --out note.txt`** writes the C2SP signed note with the
  dossier's cosignatures attached (and the log's own signature with
  `--sign-with`).
- `WitnessReceipt.witness_name` (network): the directory name of the
  witness that issued a receipt, written by `submit`. Display only, never
  signed, never consulted by `verify`; absent from and ignored in older
  dossiers, which verify unchanged (tested against
  `examples/sample-dossier.json`).
- Core: `SaltStore::salt_for(index)` (default `None`; implemented by the
  file and in-memory stores), `WitnessLog::salt_for`,
  `redaction::payload_hash(payload, salt, index)` and
  `redaction::verify_disclosure(leaf, payload, salt)`.
- `docs/wiki/CLI-Reference.md`: every subcommand, flag and exit code.

### Changed

- **`submit` is fail-closed.** `--min` defaults to `max(2, N/2 + 1)` for a
  directory of N witnesses instead of 1, so a dossier that would not
  verify WITNESSED is not a success. Any witness answering **422** (the
  history does not extend what it cosigned) makes the exit status **20**,
  whatever `--min` says; fewer than `--min` cosignatures is exit 20 too.
  `--allow-partial` restores the old behaviour's spirit: it verifies the
  dossier just written against the directory with the count gate at
  `--min` and exits by that verdict (0/10/20/30). A one-witness directory
  now needs an explicit `--min 1`. CI scripts that relied on exit 1 for
  "below min" should check for 20 (or for non-zero).
- **`WitnessLog::evidence_window` returns `Result`.** A window that runs
  past the tree or has `start > end` is `Err(EvidenceWindowError)`
  instead of being clamped silently, so a request for leaves 100..200 of
  a 150-leaf log is refused rather than answered with 50 entries that
  look complete. Callers that passed `0..u64::MAX` for "everything"
  should pass `0..log.tree_size()`.
- `c2sp verify`'s exit status now covers every key supplied: a note whose
  cosignatures all verify passes with witness keys alone (it exited 30),
  and a run in which none of the supplied keys verifies any signature is
  a rejection (exit 30).
- Dossiers, directory files and notes written by the CLI (`submit`, `log
  export`, `directory`, `testnet up`, `c2sp export`) are mode 0644 on
  Unix instead of 0600: they are meant to be handed on. Keys, journals,
  salt sidecars and client state stay 0600.
- `witness verify-evidence` is listed in `witness-log --help`.

### JavaScript

- **`@witness-log/node` 0.1.0** (`clients/node`): the Rust core as a
  prebuilt napi-rs addon for Linux x64/arm64, macOS x64/arm64 and Windows
  x64 (`optionalDependencies`, no toolchain). `openLog(path, {identitySeed,
  seal, storePayloads})`, `appendIntent`/`appendResult`/`appendMemory`
  (bytes, string or JSON), `appendHandoff`, `appendAuthorizationEvent`,
  `appendExternalAnchor`, `forget`, `disclose` (payload hash, salt and,
  with `storePayloads`, the plaintext), `exportDossier`, `info`, `step`,
  and `submit(directory, {want, min})` over `fetch` with the same 409
  resync, Retry-After handling, cosignature checking, state file and
  equivocation safety rule as the CLI and the Python `Witnesser`.
  `verifyDossierNative` runs the Rust verifier; `verifyDossier` is
  re-exported from `@witness-log/client`. Tests include a mocked
  `tlog-witness` server reaching WITNESSED. Workflow
  `.github/workflows/npm-node.yml` builds the five platforms and publishes
  on `node-v*` tags with trusted publishing.
- **`@witness-log/client` 0.2.0**: `verifyDossier`, an offline verifier in
  pure TypeScript (`node:crypto`), independent of the Rust code and checked
  against the conformance corpus: leaf encoding, Merkle root, checkpoint
  signature, key bindings and revocations, native and C2SP receipts, quorum
  and operator diversity, the four verdicts and the CLI's exit codes. The
  pieces (`leafCanonicalBytes`, `merkleRoot`, `verifyInclusion`,
  `payloadHash`, `verifyDisclosure`, `verifyReceipt`, `evaluateQuorum`, ...)
  are exported. Known difference, documented: `node:crypto` does not reject
  small-order Ed25519 components (SPEC §6 strictness); honest signatures
  are unaffected.
- **`@witness-log/ai-sdk` 0.1.0** (`clients/ai-sdk`), for the Vercel AI
  SDK v5: `witnessTools(tools, log)` (intent before `execute`, result
  after, fail-closed, streaming tools supported), `witnessMiddleware(log)`
  (`LanguageModelV2Middleware`: tool calls, tool results and generations at
  the model boundary, `wrapGenerate` and `wrapStream`),
  `witnessTelemetry(log)` (an OpenTelemetry span exporter for
  `experimental_telemetry`). Tested against the real `ai` package with
  `MockLanguageModelV2`.
- **`create-witness-log` 0.1.0**: `npm create witness-log [dir] [--
  --template plain|ai-sdk]` generates a project that appends, exports and
  verifies (both verifiers), with tests; its own test suite generates and
  runs both templates.
- `clients/` is now an npm workspace (one lockfile) so the packages link to
  each other locally; each is still published on its own.
- Docs: `docs/wiki/Quickstart-TypeScript.md`; READMEs for the three new
  packages.

### Go and wasm

- `clients/go`: an independent Go implementation of the verifier (standard library only) — `VerifyDossier`, `Bind`, `VerifyHandoffBinding`, `VerifyAuthorizationBinding`, `VerifyDisclosure`, C2SP note parsing and cosignature verification, RFC 6962 proofs — with every corpus vector as a table-driven test and golden dossiers regenerated from the Rust CLI; `cmd/witness-log-verify` returns the same exit codes as `witness-log verify`. `go.yml` runs vet/test/staticcheck on three OSes and diffs Go reports against the Rust CLI.
- `crates/witness-log-wasm`: `verify_dossier`, `verify_dossier_with_options`, `verify_disclosure`, `bind` over the canonical Rust verifier for the browser; host-side conformance tests so `cargo test --workspace` covers it.
- `web/`: a static offline verifier page (drop a dossier and a trusted directory; verdict, receipts, leaves, disclosure check, bind) with two interchangeable engines (Rust wasm, Go wasm) and a Playwright test; `pages.yml` deploys it to GitHub Pages.

### Added (Python)

- **Disclosure (SPEC §8).** `log.disclose(i)` returns `{index, leaf,
  payload_hash, salt}` and, when the journal was opened with
  `store_payloads=True`, the `payload`; `witness_log.verify_disclosure(leaf,
  payload, salt_hex)` and `witness_log.payload_hash(payload, salt, index)`
  let a third party check an entry against the leaf without trusting the
  log. Tested against corpus vector 11 and an independent Python reference
  of `SHA256(bucket_pad(payload) || salt || index)`.
- `witness_log.open(path, ..., store_payloads=True)` keeps payloads in an
  erasable `<journal>.payloads` sidecar (`0600`); `forget(i)`
  zero-overwrites and drops the record. `session="reuse"` returns the log
  this process already has open instead of resuming (a resume mints a new
  session key and takes about a millisecond).
- **`WITNESS_LOG_IDENTITY_SEED_ENV`.** Names an environment variable holding
  a 32-byte hex seed; every `open()` without a seed argument then seals
  the journal. Honoured by the package, the MCP server, the proxy and the
  hook daemon. `witness_log.identity_seed_from_env()` reads it.
- `log.submit(directory, want=None, min=None, timeout=10)` and `await
  log.asubmit(...)`: one blocking witnessing round (409 resync,
  `Retry-After`, refuse-to-equivocate) returning `{dossier, verdict,
  cosignatures, contacted, tree_size, outcomes}`.
- `JournaledLog.path()`, `.leaf_json(i)`, `.salt_hex(i)`, `.payload(i)`,
  `.enable_payload_store()`, `.payload_store_path()`.
- **`witness-log-mcp-proxy`** (`witness_log.mcp_proxy`): wraps any stdio
  MCP server; passes JSON-RPC through; records an intent leaf before and a
  result leaf after every `tools/call` under profile `"mcp.tools/call v1"`
  (SHA-256 of the RFC 8785 form of the arguments and of the result or
  error; byte layout in `docs/wiki/MCP-Proxy.md`); restarts a crashed
  server (bounded) and replays `initialize`; per-call timeout;
  `--directory --submit-every N` periodic witnessing; injects
  `audit__status` and `audit__export` into `tools/list`.
- **`witness-log-hook` and `witness-log-hookd`** (`witness_log.hook`,
  `witness_log.hookd`): a hook that reads Claude Code's
  `PreToolUse`/`PostToolUse` event (or a generic `{tool, args, result}`)
  from stdin and appends through a Unix-socket daemon holding the sealed
  journal; `--autostart`; `--strict` to block the tool call when the trail
  cannot be written; `install claude-code|cursor|codex` prints the
  settings snippet.
- Wiki pages `MCP-Proxy` and `Hooks`.

### Changed (Python)

- **`canonical_json` is RFC 8785 (JCS).** Object keys sort by UTF-16 code
  units, numbers use ECMAScript `Number::toString` (`10.0` -> `10`,
  `1e21` -> `1e+21`), non-ASCII is literal UTF-8. Any JCS implementation
  reproduces the bytes `@step` hashes, which disclosure needs. The
  pre-0.4.0 encoding (`json.dumps(sort_keys=True, separators=(",", ":"))`)
  is `witness_log.sorted_json`, for recomputing hashes of leaves written
  by earlier releases. Still never raises. Tested against the RFC's
  Appendix B number table and §3.2.3 examples. Payloads of strings,
  booleans, small integers and ASCII keys take a fast path through the C
  encoder (its output is already JCS for those); the per-call cost of
  `@step` grows by about a microsecond, and the overhead baseline was
  re-measured on the runner.
- `@step` and `Recorder.intent` record the call time as `t_ms` (integer
  milliseconds) instead of `t` (float seconds): integers canonicalise
  identically in every language and stay on the fast path.

### Changed (MCP server)

- `record_authorization.kind` is a JSON-schema enum of the six SPEC §3.2
  kinds; `scope` accepts a JSON object (committed as RFC 8785 canonical
  JSON) or a string (its UTF-8 bytes).
- `export_dossier` also writes `<session>/dossier.json` and returns
  `path`, `sha256` and `bytes`.
- New tool `audit_this_session(session_id)` -> `{leaf_count, root,
  identity, witnessed, last_verdict, witnessed_size, journal}`. Eleven
  tools.
- Journals are opened through `witness_log.open`, so
  `WITNESS_LOG_IDENTITY_SEED_ENV` seals every session. One journal per
  server process is kept open; a regression test counts key bindings so a
  per-call reopen cannot come back.

## 0.3.6 — 2026-10-12

Driven by a fresh-eyes evaluation of the published 0.3.5 packages
(integrator, adversary and hostile-input personas working only from the
README, `pip install witness-log` and `cargo install witness-log-cli`).
The adversary found no way to a dishonest verdict: tampering, truncation,
reordering, forged and re-signed logs, stolen receipts, duplicated
receipts, dossier-supplied directories and forks submitted to witnesses
all ended where they should (DIVERGED, UNANCHORED, CONSISTENT-UNWITNESSED,
or a 422 with verifiable evidence). The integrator and hostile-input
personas found the defects below; each fix has a regression test that
fails on 0.3.5. No wire-format or verdict change.

### Fixed

- **A bad anchor URL bricked the journal.** `append_external_anchor`
  committed a non-http(s) URL that the verifier rejects: every later
  dossier was DIVERGED and `resume` refused the journal. Now refused
  before the leaf exists (`JournaledLog`, and `WitnessLog::try_append_external_anchor`);
  the validation error names the URL rule instead of "64 lowercase hex".
- **Handoff and authorization counterparties were not checked.** Any
  string ("zz", "") was committed as the other agent's key, producing a
  leaf that verifies but can never `bind`; an uppercase key never bound
  either. `JournaledLog` refuses non-keys; keys are stored lowercase.
- **Expired TTL sessions made honest logs DIVERGED.** After
  `resume_with_ttl`'s binding expired the log kept writing under it. The
  next append now rotates to a fresh session bound with the same TTL.
- **The MCP server read local files.** `submit_to_witnesses` followed any
  URL scheme in a caller-supplied directory and returned the first 200
  bytes of the response, so `file:///path#` disclosed local files to the
  caller. Witness URLs must be http(s) (MCP, `Witnesser`, entry builders,
  `witness init`).
- **MCP witnessing did not stick.** After a successful
  `submit_to_witnesses`, `verify_chain_integrity` said
  `consistent_unwitnessed` and `export_dossier` had no receipts. The
  witnessed dossier is kept and used while the head is unchanged
  (`witnessed_size` / `witnessed_verdict` after). The MCP witness state
  now uses the CLI's `<journal>.witnesses.json` format (it shared the path
  with a different format) and the CLI's refuse-to-equivocate rule.
- MCP tool errors carried no reason ("Error executing tool X"); they now
  say what to fix.
- `@witness_log.step` raised `TypeError`/`ValueError` into the agent for
  values `json` cannot encode with sorted keys (mixed key types, cycles),
  after the tool had run, losing its return value. `canonical_json` never
  raises and always emits valid JSON (NaN/infinity become strings).
- `witness-log verify /dev/zero` (or a FIFO) read until the OOM killer
  ended it; inputs are capped at 512 MiB with a message.
- `witness submit` ignored unknown flags (`--mni 2` meant `--min 1`);
  `witness init` accepted an empty `--org` (scored as an operator) and a
  non-http `--url`; `verify` silently ignored directory entries with
  malformed keys (now a warning); `witness_entry_independent` accepted a
  pubkey of "zz" and an empty org; `select_witnesses` rejected the bare
  list form `verify_dossier_json` accepts.
- `conform` only worked from a checkout's root: `--reference <corpus>`.
- `from witness_log import *` exported `open`, shadowing the builtin.

### Fixed (routed from the operator-kit and launch-content work)

- **A witness in a container never restarted after `docker kill`.** Its
  lock file named pid 1, the restarted witness was pid 1 again, the
  liveness check saw itself and refused forever. A lock naming the
  process's own pid is now treated as stale (it cannot be held by a live
  witness: this process has not taken it yet).
- **`diff` hedged on a whole-history rewrite.** Two dossiers under one
  identity diverging at leaf 0 printed "usually means these are two
  SEPARATE logs" and never "EQUIVOCATION DETECTED". Under the canonical
  origin the key names the log, so it is equivocation (witnesses refuse
  it the same way); the output now says so and names the same-seed case.
- `bind` printed authorization kinds in Rust Debug form (`Some(GrantedByMe)`);
  it now prints `granted_by_me` etc.
- **No Linux ARM binary was released**, so the Oracle Always Free path
  (Ampere A1) had nothing to download. `aarch64-unknown-linux-gnu` is now
  built, and Linux binaries are built on Ubuntu 22.04 for older glibc.
- `registry/validate.py` rejects loopback URLs (`witness init` without
  `--url` writes `http://127.0.0.1:7380`).
- SPEC §0 said every leaf is signed by a session key; leaves are not
  individually signed. SPEC §1 claimed a wire-compatibility aim with the
  agent-record draft and an IETF working group's conclusion; both are
  corrected.

### Operators

- Public witness status page, every 10 minutes, on the `status` branch
  (`STATUS.md`, `status.json`); empty registry rendered honestly.
- `ghcr.io/0xandersen/witness-log` multi-arch image that initialises
  itself from `WITNESS_ORG` on first start (docker one-liner).
- cloud-init survives offline steps (IP fallback, Caddy optional, ARM
  compile fallback); a QEMU end-to-end workflow (manual).
- Operator onboarding page with current, cited hosting facts; a Founding
  operators list in GOVERNANCE.md; `witnessed-report` workflow that writes
  the first independent-WITNESSED report only when two outside
  organisations are registered and up.

### Launch material

- `examples/rewrite-attack/run.py`: the same-key history rewrite refused
  by two witnesses with 422, evidence verified, `diff` flagging
  equivocation, in under a second on localhost.
- Per-project comparison pages (Tessera, Microsoft AGT, Signet, immudb,
  Agent Receipts, SCITT) from primary sources; SCITT RFC 9943 mapping with
  the agent-record divergence list; a runnable AP2 mandates tutorial.

### Added

- `witness_log.Witnesser`: background witnessing for a journal.
  `request()` never blocks or raises; retries with exponential backoff,
  honours `Retry-After`, follows 409 resyncs, pins the head it submits
  while the agent keeps appending; `status()` with a structured
  `last_error`; `flush(timeout)` and `await aflush(timeout)`; state shared
  with the CLI. `witness_log.submit_round` is one synchronous round.
- Sized heads: `root_hex_at`, `add_checkpoint_body_at`,
  `dossier_from_responses_at` (Python); `root_at`,
  `consistency_proof_between`, `c2sp_checkpoint_at`, `checkpoint_at` (Rust).
- The MCP server ships in the package: `pip install "witness-log[mcp]"`,
  then `witness-log-mcp` (or `python -m witness_log.mcp_server`).
  `integrations/mcp/witness_mcp_server.py` remains as a launcher. New
  tool `record_result`: intent before acting, result after.
- Framework adapters as extras: `witness-log[langchain]`
  (`WitnessLogCallbackHandler`), `witness-log[openai-agents]`
  (`WitnessLogHooks`), `witness-log[crewai]` (`witness_crewai`).
- `@witness-log/client` (`clients/typescript`): typed verdicts from the
  CLI and `WitnessLogMCP` (`step`, `forget`, `exportDossier`, `verify`,
  `submit`) over the MCP server. Published by `npm.yml` on `ts-v*` tags.
- Benchmarks with a budget (`bench.yml`, `benches/`), proptest properties
  for inclusion and consistency proofs, `docs/SECURITY-AUDIT-BRIEF.md`.

### Docs

- Framework guides point at the adapters; the OpenAI Agents SDK snippet
  raised `KeyError` when one tool was called twice in parallel, and the
  LangChain snippet recorded every result under the name "tool".
- MCP pages: nine (now ten) tools, not seven; state lives in
  `<session>/journal.jsonl`; leaves are not individually signed.
- Quickstart: Python uses `Witnesser`, shows the intent payload as it
  really is, and explains `min_witnesses` against a two-witness setup;
  Quickstart: CLI shows how to build `trusted.json` from `witness init`
  output and says that `submit` contacts every witness in the directory.

## 0.3.5 — 2026-10-11

### Changed

- **License: Apache-2.0** (was AGPL-3.0-only through 0.3.4). The outside
  evaluation's second-ranked blocker: copyleft on an in-process library
  fails most enterprise and payment-company legal review, and every
  comparable project is MIT/Apache. Openness of the network rests on the
  public spec, the conformance corpus and the C2SP witness protocol, not
  on the license. `NOTICE` records the relicensing and reserves the name.

## 0.3.4 — 2026-10-11

Driven by an independent three-persona evaluation of 0.3.3 (agent
developer, transparency-log engineer, agent-commerce infrastructure lead;
each built it, attacked it, and ran competitors on the same tasks). Every
core claim held; six defects were found, all fixed here.

### Fixed — security and correctness

- **Verifier hang on absurd tree sizes.** `largest_power_of_two_lt_u64`
  doubled `k` until `k * 2 >= n`; for `n > 2^63` the multiplication wraps
  to 0 and the loop never ends, so a dossier claiming `tree_size = 2^63+1`
  hung `verify` (release) or panicked it (debug) with no valid proof
  needed. Now bit arithmetic; test covers `u64::MAX`.
- **Anchor proofs were not bound to their hash.** An `ExternalAnchor`
  leaf carrying `anchor_proof_json` is now rejected unless
  `SHA-256(anchor_proof_json) == anchor_proof_hash`
  (`LeafValidationError::AnchorProofMismatch`), and `anchor_url` must be
  an http(s) URL. `verify` lists how many anchors a dossier records and
  states plainly that it does not fetch or check them with the provider.
- **Split views passed a sub-majority gate silently.** With
  `--threshold 0.5` or `--min-witnesses N <= directory/2`, two conflicting
  histories cosigned by disjoint halves of a directory both reached
  WITNESSED and nothing said so. `QuorumResult.split_view_resistant`
  (`2 × receipts > directory`) is reported in JSON; the CLI warns when the
  dossier's cosigners are not a majority and, separately, when the chosen
  gate would admit one. THREAT_MODEL.md has the row; the live test
  `split_view_below_a_majority_is_reported_not_hidden` reproduces it.
- `witness submit --out dossier.json` from the journal's own directory
  wrote the file and the cache, then reported "No such file or directory"
  and exited 1 (`Path::parent()` of a bare filename is `Some("")`).

### Added

- **Sealed journals**: `JournaledLog::create_sealed` /
  `resume_with_identity` and Python `open(path, identity_seed=, seal=True)`
  keep the identity seed out of the journal; the header pins only the
  public key and the seed comes from your KMS / secrets manager on every
  start. Resume without it, or with the wrong seed, is refused.
- **Cross-agent features everywhere, not just Rust.** Python:
  `append_authorization_event(kind, scope, counterparty)`,
  `append_external_anchor`, `verify_handoff_binding`,
  `verify_authorization_binding`. MCP: `record_handoff` and
  `record_authorization` tools. CLI: `witness-log bind <a.json> <b.json>
  [--json]` matches two agents' handoff and authorization leaves (exit 0
  bound, 30 mismatch, 10 nothing to bind).

### Docs

- README no longer claims `pip install witness-log` / `cargo install
  witness-log-cli` work before publication; measured cost is stated as
  tens of microseconds; leaves are described accurately as unsigned
  records under an identity-signed checkpoint; a "Where it sits" section
  positions the project under AP2 / verifiable-intent / x402 mandates and
  beside SCITT (RFC 9943).
- Wiki: named comparison (Tessera, Microsoft AGT, Signet, immudb,
  agent-receipts, mandate schemes, SCITT), sealed journals, `bind`, split
  views; quickstarts rewritten as educational walkthroughs; ten new pages.
- README restructured around a 15-second demo GIF and stage graphics.

## 0.3.3 — 2026-10-11

Found by `examples/swarm/outside.py`: 1,000 concurrent agents in 18
personas against a 100-witness, four-operator network.

### Fixed — verification did not scale to a registry-sized directory

- `VerifyContext.min_receipts`, CLI `--min-witnesses N`, Python
  `verify_dossier_json(..., min_witnesses=)`, MCP `min_witnesses`: an
  absolute receipt-count gate. `--threshold` as a fraction of the directory
  meant 66 cosignatures per checkpoint against a 100-witness directory.
  `QuorumResult.count_gate` reports which gate applied; the CLI warns when
  a fraction is used against a directory of 16 or more.
- `select_diverse_witnesses` now picks, within each operator, the witness
  determined by the subject's identity key, so a thousand agents spread
  across an operator's witnesses instead of all choosing its first entry
  (which tripped enrollment rate limits and left most of the network idle).
  New `select_witnesses` (Rust and Python) fills to `want` round-robin
  after one per operator. The MCP `submit_to_witnesses` tool contacts at
  most `max_witnesses` (default 8) chosen this way instead of the whole
  directory.
- `witness submit` and the MCP client honour `Retry-After` up to 60 s on
  429/503 instead of giving up.

### Added

- `deploy/witness/fleet.py` (init/serve/status N witnesses on one host),
  `witness-log-witness@.service` template, `AGENT_OPERATOR.md` (a playbook
  an agent can execute end to end on free always-on compute).
- `registry/`: the public witness list, PR-registered, validated in CI
  (`validate.py`), with `build_directory.py` for verifiers.
- `examples/swarm/outside.py` and the 1,000-agent reports.

### Removed

- `crates/witness-log-network/examples/agent_witness.rs` (a pre-protocol
  sketch superseded by `witness serve` / `WitnessService`).

### Compatibility

`VerifyContext` gained a field; code constructing it with a struct literal
adds `min_receipts: None` or uses `..Default::default()`. No wire-format
change.

## 0.3.2 — 2026-10-10

Found by four independent integrators (Rust service, Python agent loop,
witness operator, auditor) using only the public 0.3.1 release, and by
the 100-scenario swarm in `examples/swarm`. No wire-format change: every
0.3.1 dossier, journal, corpus vector and cosignature is accepted
unchanged.

### Fixed — redaction after a restart (high)

`forget()` returned `false` for every leaf written before the last
process restart on the journal path, because salts lived only in memory.
`JournaledLog` now persists salts in a `<journal>.salts` sidecar (one
record per payload leaf, `0600`); `forget` erases the salt from that file
by rewriting it (temp file, fsync, rename) before the 0x03 marker is
journaled, and `resume` reconciles the sidecar against the replayed tree.
Journals from 0.3.1 resume as before; only their pre-0.3.2 leaves have no
salt to forget. New: `JournaledLog::can_forget`, `WitnessLog::can_forget`,
`redaction::FileSaltStore`, `SaltStore::{sync, take_error}` (defaulted);
Python `JournaledLog.can_forget`.

### Fixed — a crashed agent could not resume without a human (high)

A journal lock left by a process that died (`kill -9`, OOM) required
`force_unlock`, which Python did not expose. On Linux `resume` now
recovers a lock whose recorded PID is no longer running (never one that
is live, never one it cannot read), confirms it still holds the lock
after a settle, and only ever deletes a lock file that still carries its
own PID. Python gains `JournaledLog.force_unlock(path)` for the other
platforms.

### Fixed — `evidence_window(0..u64::MAX)` hung the process (high)

The range was iterated element by element. It is clamped to the tree.

### Fixed — a journal could accept a leaf it could never replay

`append_external_anchor` with a proof over the 16 MiB line cap wrote a
line `replay` refuses, bricking the journal. The budget is checked before
the leaf enters the tree (`InvalidInput`), and `LeafJournal::append`
refuses an oversized line as a last resort.

### Fixed — empty payloads were not salted

`append_*(b"")` committed the all-zero hash, revealing which entries were
empty and leaving them unforgettable; SPEC §8 defines `payload_hash` for
the empty payload (vector 11). Only the marker types 0x03/0x04 commit the
zero hash now. SPEC §8 says so.

### Fixed — witness state could be inherited by the wrong key

`WitnessState` now records `witness_pubkey` (`bind`/`check_bound_to`);
the Python `WitnessService` refuses a state file bound to another key, and
`witness.json` records the key `init` generated so `serve` refuses a
swapped `witness.key`. A key restored without its `logs/` cannot be
detected by software: `deploy/witness/OPERATORS.md` and THREAT_MODEL.md
state the backup rule.

### Changed — `verify` output and report

- `DossierReport` gains `identity_pinned`, `internally_consistent` and
  `bindings_asserted`. `QuorumResult::operators_represented` is renamed
  `independent_operators_represented` (its contents were already the
  independent set; the old name is accepted on input).
- Text output now shows the key-binding check (the one failure that was
  invisible outside `--json`), names the gate that kept a verdict at
  CONSISTENT-UNWITNESSED (no directory receipts / count below threshold /
  fewer than two independent operators), distinguishes "identity bound to
  --identity" from "self-consistent, not pinned", and warns when a
  WITNESSED or CONSISTENT-UNWITNESSED verdict was reached without
  `--identity`. The UNANCHORED line no longer claims `--identity` was
  missing when it was supplied; the DIVERGED line no longer calls every
  failure tampering.
- `explain witnessed` / `consistent-unwitnessed` / `unanchored` /
  `diverged` now state the real rules: two distinct independent operators,
  `--directory` lifts the ceiling, `--identity` names the party.
- `--identity` must be 64 hex characters (usage error 2 otherwise);
  `--threshold` is likewise validated in Python (`ValueError`).
- `--directory` accepts a bare JSON array of entries as well as
  `{"witnesses": [...]}` (CLI `verify`, `witness submit`, Python).

### Added

- `witness-log --version`; `verify --help`; `witness <sub> --help`.
- `witness-log witness verify-evidence <file>`: check an equivocation
  proof from `evidence/` (exit 0 proven, 30 not).
- `witness-log c2sp show --raw` (body only, pipeable) and
  `--sign-with <journal>` (a signed note `c2sp verify` accepts); unknown
  flags on `c2sp show`/`verify` are errors; `c2sp verify` with only a
  witness key says the note itself is unverified.
- `witness init` warns when `--org` is omitted.
- `witness serve` stops cleanly on SIGTERM/SIGINT (finishes the in-flight
  decision, releases `witness.lock`, exits 0); the CLI no longer panics
  with a backtrace when its output pipe closes (`| head`).
- `deploy/witness/`: Dockerfile, docker-compose with TLS proxy, hardened
  systemd unit, `OPERATORS.md`.
- `examples/swarm/`: 100 named scenarios against the released CLI and
  wheel, with ten live witnesses; writes a JSON and Markdown report.
- Python type stubs (`_core.pyi`, `py.typed`) checked against the
  runtime surface by a test.
- SPEC §5 documents `custody` (unsigned, informational); the JSON Schema
  accepts all seven custody values. `crates/witness-log-network/README.md`
  describes the real witness protocol instead of the 0.2 pull model.
- rustdoc builds with `-D warnings` in CI (misattached and broken doc
  comments fixed).

## 0.3.1 — 2026-10-09

Found by running ten live witnesses (8 Rust, 2 Python) through ten
interaction scenarios over real sockets (`examples/live-network`).
**0.3.0 must not be used for witnessing.**

### Security — witnesses cosigned forks (critical)

`merkle::verify_consistency` rebuilt only the NEW root from a consistency
proof. When the old size was not a power of two the trusted old root was
never consulted, so any self-consistent fork that grew past such a size
verified. Live: all ten witnesses cosigned a forked history at 10 → 12
leaves. Every fork-detection path depended on this (witnesses,
`compare_checkpoints`, silence proofs). Replaced with RFC 9162 §2.1.4.2,
which rebuilds both roots. New exhaustive test: every `1 <= m < n <= 64`,
honest proofs accepted, forks at the first/middle/last old leaf rejected,
tampered/short/long proofs rejected; it fails against the old code at
m=3, n=4. Proof *generation* is unchanged; `/corpus` is byte-identical.

### Fixed — cosignatures from real witnesses never counted (critical)

`cosignature_to_receipt` produced receipts that `Dossier::verify`
re-checked against the native receipt message and silently dropped, so
no `tlog-witness` witness could ever produce WITNESSED. Receipts now carry
`c2sp_origin` and verify offline against the `cosignature/v1` message
(SPEC §9.3). Only the identity's canonical origin
`witness-log/<identity key hex>` counts, which also gives witnesses open
enrollment with no key exchange and stops an agent from showing different
forks to different witnesses under different names. Native receipts are
unchanged on the wire.

### Fixed — c2sp.org/tlog-witness conformance

- 409 body is now just the size and a newline, `Content-Type:
  text/x.tlog.size` (was `old <size>\n<root hex>`; real C2SP clients
  could not resync).
- Old size larger than the checkpoint is now 400 `StaleCheckpoint`, not a
  422 "misbehaviour evidence" accusation — a late-arriving genuine
  checkpoint (a client retry) looks identical. `AddCheckpointOutcome` is
  now `#[non_exhaustive]`.
- 422 for a proof sent from size 0, and for a size-0 checkpoint without
  the empty-tree root. More than 63 proof lines is rejected.
- 200 bodies end each cosignature line with a newline.

### Added — a runnable witness and client

- `witness-log witness init | serve | add-log | info | submit`. The server
  persists each new record (fsync, atomic rename, directory fsync) before
  releasing a cosignature and withholds it if that fails; one process per
  state directory (lock, stale-lock recovery on Unix); refused forks to
  `evidence/` (one self-contained proof per log); bounded headers, bodies, time, connections (total and
  per client address), enrollments and evidence size; `Retry-After` on
  429/503. Std-only HTTP, no new network dependencies.
- `WitnessService::{enroll_canonical, export_state, from_state,
  set_known_log, remove_log, log_count}`, `WitnessState`,
  `EquivocationProof`, `AddCheckpointOutcome::is_misbehaviour_evidence`
  narrowed to provable equivocation, `add_log` returns `bool`,
  `AddCheckpointOutcome::http_body`, `c2sp::{canonical_origin,
  identity_from_canonical_origin}`, `NoteSignature::parse` is public.
- Python: `WitnessService(name, seed, state_path=None,
  open_enrollment=False, max_logs=100000)` persists before cosigning and
  records fork evidence; `handle_add_checkpoint_http` returns the content
  type; `log.canonical_origin()`, `log.add_checkpoint_body(old_size)`,
  `log.dossier_from_responses(...)` give Python agents the whole client
  side.
- `examples/live-network`: the ten-witness, ten-scenario pressure test.
- CI integration test running real witness processes on all three OSes;
  fuzz target `fuzz_witness_request`.

### Fixed — independent security review of the above (not in any release)

- `WitnessService::add_log` on an already-known log reset it to size 0;
  a startup script that reloads state and then re-adds its logs would
  then cosign a fork (confirmed: 200 for a fork after restart). It now
  refuses and returns `false`.
- Any failed consistency proof was treated as "misbehaviour evidence", so
  anyone could relay an honest log's checkpoint with a junk proof and get
  it recorded as a fork (and fill the evidence cap so real evidence was
  dropped). Evidence is now only provable equivocation: `ConsistencyFailed
  { equivocation: Some(EquivocationProof) }`, two log-signed notes for one
  size, checkable with `EquivocationProof::verify`. Witnesses keep the
  last log-signed note they cosigned (`KnownLog::checkpoint_note`).
- Python witness: single-writer lock on the state file; a missing state
  file is an error (`WitnessService.create_state(path)` creates one);
  key names validated; temp files 0600; `add_log` persists.
- Server: refuses to start with a missing state directory; re-checks it
  still holds its lock before every cosignature; stale-lock removal only
  if the file still names the dead pid; IPv6 clients keyed by /64;
  slowloris bound is now exactly the 10 s deadline; bare CR/LF inside a
  header line is rejected; chunk-size overflow in the client is an error.
- Re-review: checkpoint bodies over 1 KiB are refused (stored notes and
  proofs stay small; was up to 64 KiB per log), evidence is one file per
  log in `evidence/` so it can never crowd out other logs', lock takeover
  settles 250 ms and re-checks ownership before loading state, and
  `witness submit` refuses to publish a journal that contradicts what
  witnesses already cosigned for the identity (an honest agent restoring
  an old backup would otherwise be recorded as equivocating).

### Fixed — final pre-publish review (independent, whole codebase)

Three ways to produce a **false accusation**, closed:

- `witness-log diff` reported EQUIVOCATION for an honest copy plus a copy
  whose leaves had been edited after signing (it checked both signatures
  but never that each copy's leaves reproduce its own root). Anyone with
  one honest copy could frame the log. Both copies must now be
  internally consistent before divergence is called equivocation;
  otherwise the tampered copy is named.
- `compare_checkpoints` returned `Diverged` ("equivocation") without
  verifying either signature. New `CheckpointRelation::InvalidSignature`.
- `silence_proof` took a plain checkpoint as the "write receipt", which
  commits to no event, so any payload hash could be "proven" censored
  against any witnessed log. New `WriteReceipt` (signed by the log
  identity over the payload hash, size and time; `WitnessLog::
  write_receipt(index)` issues one) is now required, and tampered or
  foreign receipts prove nothing.

Also:

- `c2sp verify` exited 0 with a forged cosignature from a `--vkey` the
  caller supplied (printed FAILED, ignored for the verdict). Known-key
  cosignature failures now fail the gate; such lines are no longer
  counted as "unknown keys ignored".
- `verify_inclusion` accepted leaf indices outside the tree (RFC 9162
  §2.1.3.2 step 1).
- Journal resume computed `header + 1` for every resume, so sessions
  after the first all shared number 1; now one past the highest bound.
  Three `+ 1` sites that could panic in debug builds at `u64::MAX`
  (no-panic contract) are saturating.
- Witness server: a 422 on first contact left a phantom in-memory
  enrollment counting toward `--max-logs`.
- Exit code for unreadable/unparsable input is 2 as documented (was 1).
- SPEC §8 described a different `bucket_pad` than the code computes (a
  spec-following reimplementation would have produced different
  `payload_hash`es and nothing in the corpus caught it). Spec corrected;
  new corpus vector `11_payload_hash.json` pins the function, verified
  by an independent reimplementation from the spec text.
- SPEC §9.2 and the `Verdict` docs described the old ≥50%-diversity gate;
  the code requires ≥2 independent operators. Docs corrected.
- `--explain` claimed timestamps are checked for order; they are not.
  README Python example used `WitnessService(...)` instead of `.new`.
  `--help` named `evidence.jsonl`; evidence lives in `evidence/`.

### Fixed — journal resume failed on Windows (first CI run)

`LeafJournal::open_for_append` reopened the journal append-only and then
called `set_len` to heal a torn tail; on Windows an append-only handle
cannot truncate, so every `JournaledLog::resume` failed with "Access is
denied" (7 tests, all the same cause). The journal is now opened for
write and positioned at the end; the lock already guarantees a single
writer. CI no longer cancels the other platforms when one fails.

### Packaging and release (publish-readiness pass)

- Every crate and the Python wheel/sdist now ship the AGPL `LICENSE` text
  (none did); crates.io README, keywords and categories added; Python
  metadata uses PEP 639 (`License-Expression`, embedded license file) and
  passes `twine check`.
- `release.yml`: on a `v*` tag, builds abi3 wheels (manylinux x86_64 and
  aarch64, musllinux, macOS Intel and Apple Silicon, Windows) and an sdist,
  publishes to PyPI via Trusted Publishing, and attaches CLI binaries and
  `SHA256SUMS` to a GitHub Release. A locally built wheel is
  `manylinux_2_34` and would not install on older Linux; CI builds portable
  ones. `RELEASING.md` has the exact publish order.
- Fixed a timing-dependent test that failed in `--release` (two
  checkpoints signed in the same millisecond correctly compare as
  `Unproven`, not `Rollback`; the test assumed different timestamps).
- README install instructions point at crates.io / PyPI / release binaries.

### Found and fixed during the live run (not in any release)

Enrollment rate limit of 30/min/address blocked 50 agents behind one
address (now 600, configurable); an open-enrollment witness answered a
forged canonical-origin signature with 404 instead of 403; the accept loop
would spin on EMFILE; one client could occupy every connection slot with
idle sockets; fork evidence was unbounded; the reference Python witness's
listen backlog (5) refused connections from 50 concurrent agents.

## 0.3.0 — 2026-10-08 (superseded: do not use for witnessing)

First tagged release. **Breaking:** `JournaledLog::create(path, identity)` now takes the identity (the old one-argument form silently generated a throwaway key); use `create_ephemeral(path)` for the old behaviour. `create_with_identity` is deprecated.

### Fixed — launch-blocking packaging and CI defects

- **Python bindings: PyO3 0.20 → 0.29, built as abi3 (stable ABI).** 0.20
  refused to build on Python 3.13+ and was affected by RUSTSEC-2025-0020
  and RUSTSEC-2026-0177. One wheel now serves every CPython ≥ 3.9.
  Binding objects are now safe to share across Python threads (inner
  state behind a mutex); 8 threads × 500 appends lands exactly 4,000
  leaves. `requires-python` is now `>=3.9`.
- **CI would have failed on first push:** cargo-deny rejected the
  project's own AGPL-3.0 license and `unicode-ident`'s Unicode-3.0;
  Rust 1.97 clippy flagged `cloned_ref_to_slice_refs`; the fuzz crate
  could not build (Cargo workspace conflict). All fixed and verified
  locally with the same tool versions CI uses.
- CI now tests Python 3.9 and 3.13 and runs cargo-deny on the Python
  crate's separate dependency tree too.
- Inter-crate path dependencies now carry versions, so
  `cargo publish` of `witness-log-network` / `witness-log-cli` is accepted.
- Journal deletion/replacement tests are Unix-only (Windows cannot delete
  an open file and has no inode to compare).

### Fixed — `compare_checkpoints` made false rollback accusations

Ordering two checkpoints by timestamp alone made the verdict depend on
argument order whenever they shared a millisecond — routine for an agent
that appends and checkpoints quickly. `compare(small, big)` returned
`Unproven`; `compare(big, small)` returned `Rollback`. A rollback verdict
is an accusation, so this is the most serious kind of false positive.
Now orders by `(timestamp, tree_size)`, since logs only grow; a property
test asserts every relation is symmetric. Found while evaluating whether
same-timestamp checkpoints should be flagged as a rewrite tell — they
shouldn't, and the investigation turned up the real bug instead.

### Fixed — deleting a journal under a live process lost writes silently

On Unix an open handle to a deleted or replaced file keeps writing to an
unlinked inode, and every append is lost when the process exits.
`sync()` now re-checks that the path still names the file it opened
(device + inode on Unix) and fails loudly if not. Detection, not
prevention — but it turns silent loss of audit data into an error at the
exact point the caller asked for durability.

### Documented — concurrency and session numbers

`WitnessLog` is `Send` but not `Sync`; share it with
`Arc<Mutex<WitnessLog>>`. `session_number` on raw `resume` is
caller-managed and unenforced.

### Deliberately not fixed

Two review findings were evaluated and rejected because fixing them
would make the product worse: rejecting a witness receipt timestamped
before its checkpoint (routine clock skew between witness and log), and
rejecting duplicate leaves (agents legitimately repeat actions). Every
false-accusation bug this project has had came from treating an honest
but unusual condition as tampering.


### Fixed — double-resume corrupted the journal (HIGH)

Two live handles on one journal both appended, interleaving two sessions'
leaves with conflicting indices. A supervisor restarting a
crashed-but-not-dead process would hit this. Journals now take an
exclusive `O_EXCL` sidecar lock; a second open fails with
`AlreadyExists` and a clear message. `JournaledLog::force_unlock`
recovers from a stale lock after a hard crash — explicit, because
silently stealing a lock is how two processes end up writing one file.

### Added — regulator-facing evidence APIs

Found by a three-perspective review (skeptic / integrator / regulator,
ten scenarios each). The regulator's most common requests had no direct
API:

- `WitnessLog::inclusion_proof(index)` — "prove this one action was
  logged." Was: rebuild the Merkle tree by hand.
- `WitnessLog::consistency_proof(earlier_size)` — "prove nothing was
  deleted between these two checkpoints."
- `WitnessLog::evidence_window(range, key)` — "show me Q3 only." A
  verifiable partial export: every leaf in the window proven against the
  full signed checkpoint, nothing outside it disclosed. `verify()` names
  any tampered entry by index. Previously a windowed request yielded
  either over-disclosure or a non-verifiable subset.
- `compare_checkpoints(a, b, proof)` → `Extends | Identical | Rollback |
  Diverged | Unproven | DifferentIdentity`. Rollback detection from two
  dossiers was by hand.
- `QuorumResult::operators_represented` — WHICH operators cosigned, not
  just how many.

### Three-perspective findings recorded, not fixed

- A witness receipt timestamped before its checkpoint is accepted. Both
  timestamps are self-asserted so there is no ground truth, but it is
  worth surfacing.
- Two checkpoints from one key at one timestamp with different sizes is
  a rewrite tell that nothing flags.
- Deleting a journal under a live Unix process loses writes silently;
  not fixable in-library.
- `WitnessLog` is `Send` but not `Sync` (correct) and `session_number`
  is caller-managed on raw `resume` — both undocumented.
- Duplicate leaves with corrected indices verify. Not a bug: agents can
  legitimately repeat an action.

Every skeptic attack — receipt replay, reordering, truncation,
revocation bypass, foreign bindings, cross-log leaf mixing, tombstone
tampering, inflated tree size — was caught.


### Breaking — `JournaledLog::create` now takes the identity

`create(path)` used to invent an identity internally with no way to
supply your own. Nothing failed; the resulting dossiers simply belonged
to a key nobody chose and nobody could reproduce. The 1,000-agent cohort
hit this on every crash-restart agent. The constructor whose name
newcomers reach for now does the right thing: `create(path, identity)`.
The bare form is `create_ephemeral(path)`, named for what it does.
`create_with_identity` is deprecated and delegates to `create`.

### Added — `WitnessEntry::independent` / `::project_operated`

Building a `WitnessEntry` by hand puts `is_project_operated: false` into
every copied example — the one field whose honesty the entire diversity
model depends on. Newcomers should be choosing a constructor whose name
says what they're declaring, not typing a boolean they don't understand.

### Python bindings brought to parity

The bindings were four sessions behind and exposed none of: journaling
(so Python users had the restart-as-forgery bug with no fix available),
C2SP, witness selection, the `tlog-witness` transport, or the honest
`WitnessEntry` constructors. Most agents are Python; this was the one
genuine launch blocker.

Added: `JournaledLog` (create/create_ephemeral/resume/append_*/forget/
sync/to_dossier_json, all with binding history correct across restarts),
`WitnessService` (full `tlog-witness` service: add_log,
handle_add_checkpoint returning `(http_status, body)`),
`select_diverse_witnesses`, `witness_entry_independent`,
`witness_entry_project_operated`, and on both log classes
`c2sp_checkpoint_text`, `sign_c2sp_checkpoint`, `c2sp_vkey`,
`all_bindings_json`. A pytest exercises the whole surface including a
Python `WitnessService` refusing an equivocating log with HTTP 422.

Also fixed a leftover from the project rename: the `ContinuityError`
exception's `__module__` was the hyphenated `witness-log` rather than
`witness_log`.


### Fixed — a restarted agent was reported as a forger (CRITICAL)

Resuming a log mints a NEW session key, but leaves written before the
restart were signed by the OLD one — and session keys are ephemeral and
never persisted. A dossier carrying only `current_binding()` therefore
left every pre-restart leaf uncovered, and verification returned
`Diverged`: *"evidence of tampering"* for an agent that merely rebooted.

This was previously documented as a "known limitation" of
`Dossier::key_bindings`. The 1,000-agent cohort showed what the
limitation actually meant: **10% of the cohort followed a crash-restart
profile and 100% of them were flagged as forged.** Restart is normal, not
exceptional.

- `WitnessLog::all_bindings()` returns the full binding history; this,
  not `current_binding()`, is what a dossier should carry
- Binding history is persisted across snapshots (`LogSnapshot.key_bindings`,
  `serde(default)` so older snapshots still load) and across journal
  replays (a new untagged `JournalRecord::Binding` line — leaf lines keep
  their exact existing shape, so older journals replay unchanged)
- Every dossier builder in the tree now uses `all_bindings()`

### Fixed — an operator witnessing itself counted as independence

200 witnesses all run by `hyperscale-a`, cosigning an agent *also* run by
`hyperscale-a`, scored a nonzero independent-operator count. It failed to
reach `Witnessed` only because the floor is 2 — an operator with two
sub-brands would have cleared it. `evaluate_quorum` now excludes
witnesses sharing the subject log's operator from the independence count.
Self-attestation is not independence, however many keys it holds.

### Added — `JournaledLog::create_with_identity`

`create()` calls `WitnessLog::new()`, which generates its own identity,
and offered no way to supply your own. So the documented model — a
long-lived identity, generated once and persisted as a seed — was
**incompatible with the main persistence path**: any dossier built from a
journaled log was attributed to an identity the caller never chose and
could not reproduce. Found when the cohort's crash-restart agents failed
identity binding for exactly this reason.

### Added — 1,000-agent cohort simulation

`crates/witness-log-network/tests/cohort_1000.rs`, built to surface
product-viability problems rather than crashes. Realistic conditions:
a power-law operator distribution (3 hyperscalers run 50% of agents, a
195-operator long tail runs the rest), five behavior profiles (chatty,
sparse, crash-restart, heavy-checkpoint, 16KB-payload), clock skew, and
single-operator collusion at scale.

Headline result, and a documentation gap worth acting on: **naive witness
selection (nearest peers) reaches the independence floor only ~53-62% of
the time; operator-aware selection reaches 100%.** Under a power-law
distribution, neighbouring agents frequently share an operator. Witness
selection must be operator-aware or `WITNESSED` is unreliable in
production — this needs to be documented guidance, not something each
integrator rediscovers.


### Fixed — Sybil vector in operator diversity (CRITICAL)

Operator and compute-provider labels were compared as raw strings, so
case and whitespace variants of one name counted as separate operators.
Because `distinct_independent_operators` gates `Verdict::Witnessed`, this
was the cheapest possible attack on the entire trust model: **no
cryptography, no extra infrastructure, just the shift key.**

Measured before the fix: **100 witnesses run by a single operator,
labeled with case and whitespace variants of one name, scored as SEVEN
independent operators** — a 7x inflation of the security parameter, and
enough to clear `production()`'s 3-operator bar with one party.

Labels are now normalized for bucketing (trim, lowercase, collapse
internal whitespace runs) on both diversity axes and, critically, in the
set that gates the verdict. Normalization is deliberately conservative:
over-collapsing would be worse than the bug, because it would silently
merge genuinely independent operators. A test asserts five similar but
distinct names (`acme-corp`, `acme-corporation`, `acmecorp`, …) still
count as five.

**Known limitation, documented not solved:** Unicode homoglyphs. A
Cyrillic "а" in "аcme" is a different codepoint and still buckets
separately. Defending that needs a UTS #39 confusables table — a
dependency and maintenance commitment not taken on here. Directory
curators should treat visually-identical operator names from different
parties as a review item.

### Fixed — memory documentation was a 2.5x under-estimate

The integration contract claimed "~200 bytes per leaf", reasoning from
the two 64-character hex strings each `Leaf` carries. **Measured: ~500
bytes per leaf**, stable and linear from 25k to 200k leaves. The derived
figure ignored `String` headers, `Option` fields, `Vec` capacity slack,
and allocator overhead. Anyone sizing a deployment from the old number
would have under-provisioned by more than half. Corrected to the measured
value, with a soak test that fails if it drifts by an order of magnitude.

### Added — Sybil and soak test suites

`crates/witness-log-network/tests/sybil_and_soak.rs` (9 tests):

- Sybil resistance: case variants, whitespace variants, internal
  whitespace, compute-provider variants, a 100-witness single-operator
  fleet, project-operated collapse under label manipulation, and a
  guard that genuinely distinct operators are NOT over-collapsed
- Soak: 200,000 leaves with periodic checkpointing, asserting that both
  memory and per-leaf time stay linear (measured 0.94x per-leaf cost
  ratio end-to-start) and that a 200k-leaf log still verifies its own
  continuity
- Checkpoint cost independence: 100x more leaves must cost well under
  10x per checkpoint — the direct assertion of the O(log n) root
  property, where an O(n) regression would show as ~100x


### Fixed — witness diversity did not scale (found by 100-agent simulation)

`Verdict::Witnessed` required `diversity_fraction >= 0.5`, where the
denominator is every distinct operator in the trusted directory. That
made a **larger witness network harder to verify against**: at 1,000
known operators the rule demanded 500 cosignatures on a single
checkpoint. The metric punished exactly the network growth the project
is trying to cause.

Found by a new 100-agent concurrent fleet simulation. Five genuinely
independent operators cosigned a checkpoint and scored 5/12 = 0.42, so
**zero of 100 agents could reach WITNESSED**. Every prior unit test used
3–4 witness directories where 3/4 = 75% passed trivially, so nothing
smaller than fleet scale would have surfaced it.

- `QuorumResult::distinct_independent_operators` added: the absolute
  count of distinct non-project-operated operators. This is what
  actually delivers equivocation resistance, and its meaning does not
  change as the network grows.
- The verdict now gates on that count (`MIN_INDEPENDENT_OPERATORS_FOR_WITNESSED
  = 2` — the floor at which equivocation is detectable at all, since a
  single operator cannot contradict itself).
- `WitnessPolicy::min_independent_operators` added; `production()` sets
  it to 3 and drops `min_operator_diversity` to 0.0, since 0.66 was
  unreachable on any network of meaningful size.
- `diversity_fraction` is still reported — it is a useful *coverage*
  measure over a small, fixed, known witness set — but is documented as
  unsuitable for gating, and the policy error message says so.

After the fix: 100 of 100 agents reach WITNESSED. A regression test pins
verdict stability across directory sizes from 4 to 4,000.

### Added — 100-agent fleet simulation

`crates/witness-log-network/tests/agent_fleet_simulation.rs`. Real OS
threads, five phases, invariant violations collected rather than fatal so
one failure doesn't mask the rest:

1. Concurrent construction of 100 agents x 20 actions (~17ms)
2. 100 cross-agent handoffs, each verified to bind — and verified NOT to
   bind when attributed to the wrong counterparty
3. Reciprocal witness mesh: every agent cosigns 5 peers (500 receipts, ~29ms)
4. All 100 dossiers verified, both unanchored and anchored, with quorum
   arithmetic bounds-checked (~61ms)
5. Adversaries inside the fleet: impersonation, self-authored witness
   directories, cross-fleet receipt replay, and a genuine equivocating
   fork — all producing cryptographically *valid* artifacts that lie


### C2SP transparency-log interoperability

New `witness_log_core::c2sp` module implementing `c2sp.org/signed-note`,
`c2sp.org/tlog-checkpoint`, and `c2sp.org/tlog-cosignature` (v1), so that
witnesses already running in the Certificate Transparency ecosystem can
cosign WitnessLog checkpoints without implementing anything
WitnessLog-specific. This is the answer to the witness cold-start
problem: inherit an installed base rather than recruit one from zero.

Conformance is verified against the specs' **own published example
vectors** — the implementation parses the spec's signed note, verifies it
against the spec's verifier key, re-encodes it byte-for-byte, and
independently recomputes the spec's key ID from its public key. Those
tests prove interoperability against bytes this project did not produce,
which round-trip tests cannot.

Documented normatively in SPEC.md §9.3, including the consequence that a
C2SP checkpoint carries no timestamp: time comes only from cosigners, so
a log structurally cannot assert its own.

### Performance

`MerkleTree` now maintains an incremental right spine. `root()` was O(n)
— it rehashed the entire tree on every call — making `checkpoint()` O(n)
and a log that checkpoints per leaf O(n²) overall. Measured on this
machine:

- append + checkpoint every leaf: 1K → 10K → 100K leaves now costs
  0.71ms → 8.5ms → 106ms (linear, was quadratic)
- `root()` on a **million-leaf tree: 696 nanoseconds**, previously ~1M
  SHA-256 operations per call

All 9 corpus vectors are byte-identical after the rewrite, and a
reference-oracle test validates the incremental root against the original
recursive implementation at every size from 1 to 200 plus every
power-of-two boundary through 1025. A separate test asserts the spine
stays logarithmic, so a regression to linear behaviour fails the build
rather than silently degrading.

### Integration contract

`witness-log-core` now states and enforces what it promises to the
process it is embedded in: no panics on explicit panic paths (`unwrap`,
`expect`, `panic!`, `todo!`, `unimplemented!` denied at compile time in
non-test code, and none present), `append` never touches disk or network,
`checkpoint` is O(log n), no background threads or ambient state.

Honestly scoped: `clippy::indexing_slicing` and
`clippy::arithmetic_side_effects` would currently fail this crate and are
listed as commented-out with an explanation, not silently omitted. Slice
indexing and unchecked arithmetic remain real panic surfaces. Enabling
those lints requires auditing every index and arithmetic site — contained
work, not yet done.

### C2SP wired end to end

- Corpus vector `10_c2sp_checkpoint.json`: a WitnessLog checkpoint as a
  C2SP signed note plus a witness cosignature, deterministic from the
  fixed seed. The generator verifies every signature before writing, so a
  broken generator cannot emit a corpus that merely looks right. Included
  in `witness-log conform`, so C2SP conformance is now part of the
  interoperability gate rather than a library detail. Note the vector's
  `log_vkey` contains `+` characters in its base64 payload — the exact
  shape that broke the original parser, now permanently pinned.
- `witness-log c2sp show` renders a dossier's checkpoint as a C2SP
  checkpoint body and derives the log's verifier key. Never touches
  private keys; signing stays in the process that holds them.
- `witness-log c2sp verify` verifies signed notes and cosignatures
  against supplied verifier keys, reports how many unknown-key signatures
  were ignored (and why that's correct), and refuses to run with no
  `--vkey` at all — a note verified against no keys proves nothing.

### Integration contract hardened

`clippy::indexing_slicing` is now **enabled**, not aspirational. Every
slice-indexing site in library code was converted to a checked slice
pattern or `get`, including routing all seven `JournaledLog` append paths
through a single checked lookup. Out-of-bounds access is now a
compile-time impossibility rather than a runtime risk.

`clippy::arithmetic_side_effects` remains off, documented, with the
reason stated: unchecked arithmetic is pervasive in index and tree-size
computation, and converting it is invasive work that has not been audited
here. The gap is named rather than hidden.

Added: explicit memory budgeting (~200 bytes per leaf, ~200 MB at a
million leaves, with `JournaledLog` as the long-lived path) and async
guidance — nothing here is `async` and nothing needs to be, except
`sync()`, which fsyncs and belongs in `spawn_blocking`.

### Fixed

- **C2SP verifier keys failed to parse for roughly 60% of real keys.**
  `+` is both the vkey field separator and a member of the standard
  base64 alphabet, and the parser split from the right — cutting into the
  base64 payload whenever it contained a `+`. Caught only because the
  verification pass ran the suite twice with fresh random keys; a single
  run passes ~40% of the time. Now splits from the left at exactly two
  separators, which is unambiguous because the spec guarantees the name
  and key ID are separator-free. Regression covered by a deterministic
  fixture (random keys were the bug's disguise) plus a 200-sample sweep.


### New commands

- **`witness-log demo`** — a zero-argument, self-contained walkthrough:
  builds a log, redacts a leaf, signs a checkpoint, gathers witnesses,
  then verifies the same bytes twice to show what changes when
  verification is anchored to something outside the file. Runs entirely
  in memory; writes nothing to disk and makes no network calls (there's
  a test asserting the empty-working-directory property, since the demo
  generates real keypairs).
- **`witness-log demo --tamper`** — builds a genuinely convincing forgery
  (attacker's own key, invented history, victim's pubkey on the label,
  self-generated "auditors", own witness directory) and shows it failing
  on identity binding despite flawless cryptography.
- **`witness-log diff <a> <b>`** — the equivocation check. Compares two
  copies of one log and reports the first divergent leaf. This closes a
  real gap: detecting equivocation is the reason witnesses exist, and
  until now there was no command for it. Deliberately refuses to cry
  wolf — two independent logs recording identical content diverge at
  leaf 0 because payload hashes are salted per instance, and that case is
  detected and explained rather than reported as a finding.
- **`witness-log explain [verdict] [--json]`** — verdict semantics as a
  queryable command, including what each verdict does NOT prove. The
  `--json` form exists so an agent that hits an unexpected verdict can
  ask why programmatically instead of fetching documentation.

### Changed

- **Exit codes are now semantic**: the verdict IS the exit status
  (`0` WITNESSED, `10` CONSISTENT-UNWITNESSED, `20` UNANCHORED,
  `30` DIVERGED, `2` usage). Gating on verification no longer requires
  parsing JSON. Codes are spaced by 10 so intermediate states can be
  added later without renumbering anything a caller depends on.
- **Progressive disclosure**: an `UNANCHORED` result now prints the exact
  anchored command to run next, with the identity filled in — and says
  plainly that reading the identity out of the dossier is fine for trying
  it out but proves nothing in real use.
- Bare `witness-log` with no arguments points at the demo rather than
  dumping usage text.
- Unrecognized flags and extra positional arguments are rejected by every
  subcommand rather than being silently ignored.

### Fixed

- `explain --json` with no topic returned nothing, because `--json` was
  being consumed as the topic name. Flags are no longer parsed as
  positional arguments — the same bug class an earlier review caught in
  `verify`, which recurred in new code and now has permanent test
  coverage.
- Diversity percentages in demo output read as self-contradictory
  ("100% diversity" printed directly above "1 of these is
  project-operated"). Both numbers were correct — the project bucket
  collapses on both sides of the fraction — but the presentation invited
  a misread, which in a security tool is a wrong trust decision. Now
  shows the collapsed bucket counts explicitly.
- `witness-log diff` printed "Leaves 0–0: identical" immediately before
  "Leaf 0: DIVERGENT".

### Notes

- Restoring from a snapshot and re-appending the same content produces a
  genuine cryptographic fork, because salts are excluded from snapshots
  by design (so a restore fails toward "can no longer redact" rather than
  toward exposure). Two branches that redo the same work will therefore
  sign different roots at the same tree size — which `diff` correctly
  reports as equivocation. This is an operational hazard worth knowing
  about: prefer the journal over snapshot-and-redo for long-lived logs.
  Pinned by a test.

## 0.2.0 — wire-format break, post-external-review remediation

**Breaking wire-format change.** A dossier, snapshot, or journal produced
by 0.1.0 will not verify against 0.2.0, and vice versa. There is no
migration path — 0.1.0 was never publicly released with real user data,
so this is treated as a clean break rather than something requiring
compatibility shims. Every change below is reflected in `spec/SPEC.md`
(now versioned to match) and in the regenerated `/corpus/*.json`.

### Wire format

- **Leaf encoding (SPEC §3)**: every variable-length field is now
  length-prefixed (4-byte BE count), and every optional field — including
  the handoff/authorization/anchor fields — is preceded by an explicit
  presence byte. Previously, adjacent unprefixed fields could concatenate
  ambiguously (two structurally different leaves could hash identically),
  and an unconditionally-assumed-present field contributed zero bytes
  when actually absent.
- **Checkpoint signing (SPEC §6)**: the signed message now includes
  `sig_alg` and `signer_pubkey` (domain separator bumped `-v1` → `-v2`).
  Previously neither was covered by the signature, leaving the
  crypto-agility algorithm selector itself unauthenticated.
- **Witness receipts (SPEC §7)**: the signed message now includes
  `witness_pubkey` and the log's own `signer_pubkey` (domain separator
  bumped `-v1` → `-v2`). Previously a receipt attested only to
  `(tree_size, root_hash, witnessed_at_ms)` with no cryptographic
  statement about who witnessed it or whose log it was.
- **Key binding (SPEC §5)**: the spec text now matches what the
  implementation always emitted — a presence byte before the optional
  `not_after_ms` field.
- **New leaf type**: `ExternalAnchor` (0x07) — commits
  `anchor_proof_hash = SHA256(anchor_proof_json)`, not just the anchor
  URL. See SPEC §3.3.
- **Dossier shape (SPEC §9)**: gained optional `key_bindings` and
  `revocations` fields.

### Trust model

- `Dossier::verify` now takes a `VerifyContext`. A dossier's own embedded
  `identity_pubkey` and `witness_directory` are never sufficient on their
  own to reach the `Witnessed` verdict — a verifier must supply
  `expected_identity_pubkey` and/or `trusted_directory` from outside the
  artifact under test. See SPEC §9.1 and `THREAT_MODEL.md`.
- Introduced the four-valued verdict (`Witnessed` / `ConsistentUnwitnessed`
  / `Unanchored` / `Diverged`), replacing a binary verified/failed result.
  See SPEC §9.2.
- Witness receipts are deduplicated by key before counting, and only
  count when the key is present in the caller's trusted directory.

### Correctness

- Leaf structural validation (`validate_sequence`) now runs on every
  ingest path — dossier verification, snapshot loading, and journal
  replay — not dossier verification alone.
- `WitnessLog::append` clamps `timestamp_ms` to be non-decreasing at
  write time. `validate_sequence` no longer treats a non-monotonic
  timestamp as a hard verification failure at all — timestamps are
  self-asserted metadata (see `THREAT_MODEL.md`), and a wall clock
  stepping backward (NTP correction, VM live-migration, suspend/resume)
  must never classify an honest log as tampered.
- Merkle inclusion proofs now require the full proof slice consumed in
  both directions, closing a malleability gap where extra leading
  elements were silently ignored.
- `u64` tree sizes and indices are no longer truncated through `usize` on
  32-bit targets.
- `silence_proof` now counts distinct, correctly-attributed witnessed
  checkpoints — not receipts, not duplicate observations of the same
  checkpoint, and not checkpoints from an unrelated log.
- Journal replay physically truncates a torn tail write before further
  appends, rather than leaving it in place to be overwritten or
  permanently misread as mid-file corruption.
- Snapshot and journal files are created at `0600`, not the default
  `0644`.

### Repository

- `SECURITY.md` added.
- CI gained clippy, rustfmt, MSRV, and release-mode test jobs.
- Fuzz coverage extended to the Merkle proof verifiers and the CLI render
  path.
- Full remediation of two rounds of external security review — see
  `crates/witness-log-network/tests/review_regressions.rs` and
  `review_regressions_round2.rs` for the regression suite each round
  produced.

## 0.1.0

Initial internal draft. Not publicly released.
