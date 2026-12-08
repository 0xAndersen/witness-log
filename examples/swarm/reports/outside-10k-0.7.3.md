# Outside swarm: 10,000 agents, 37 personas, 20 witnesses (0.4.0)

- target: `witness-log` (witness-log 0.7.3), witness_log 0.7.3, 2 cpu, Linux x86_64
- 10,000 agents in 287 s (34.8 agents/s), 2 x 24 in flight, 462,676 operations, 10,271 verdicts
- agents finished cleanly: 10,000/10,000; operations failed: 0/462,676
- expectations checked: 58,813; failed: 0
- witness add-checkpoint statuses: {200: 25377}
- verdicts: {'witnessed': 7158, 'unanchored': 2970, 'invalid': 143}
- per-agent wall time: p50 0.77 s, p95 3.47 s, max 21.3 s

## Failed expectations (every one fails the run)

None.

## Expectations checked

| expectation | checked | failed |
|---|---|---|
| Go and Rust agree on a witnessed dossier | 112 | 0 |
| Go and Rust agree with one receipt | 112 | 0 |
| Go and Rust both verify a tampered dossier INVALID (exit 40) | 112 | 0 |
| MCP append_audit_step returns the indices and checkpoint size it wrote | 595 | 0 |
| MCP audit_this_session before submit: 6-7 leaves, not witnessed | 134 | 0 |
| MCP audit_this_session.witnessed is true after a WITNESSED submit | 134 | 0 |
| MCP export_dossier's sha256 is the file's | 134 | 0 |
| MCP record_authorization (object scope) returns the leaf index | 134 | 0 |
| MCP record_authorization refuses an unknown kind | 134 | 0 |
| MCP record_handoff returns the leaf index | 134 | 0 |
| MCP record_result returns the leaf index | 134 | 0 |
| MCP redact_audit_entry erases a live entry | 119 | 0 |
| MCP verify_chain_integrity raises no tamper alert on an honest chain | 119 | 0 |
| Node canonicalJson agrees with Python canonical_json | 34 | 0 |
| Node canonicalJson runs | 34 | 0 |
| Node: disclose works before forget and returns nothing after | 100 | 0 |
| Node: the TypeScript and native verifiers agree | 100 | 0 |
| Python resumes a Node-written journal | 24 | 0 |
| `bind --json` prints JSON | 239 | 0 |
| `bind --json` prints no Rust Debug text | 239 | 0 |
| `bind` on a matching pair exits 0 | 239 | 0 |
| `bind` refuses a pair whose handoff state hash was tampered | 239 | 0 |
| `c2sp export` exits 0 | 133 | 0 |
| `c2sp show --raw --sign-with` prints the signed note | 189 | 0 |
| `c2sp verify` accepts an exported note with its cosignatures | 133 | 0 |
| `c2sp verify` accepts the log's own signed note | 189 | 0 |
| `diff` of a dossier and its tampered copy exits 40 | 374 | 0 |
| `diff` of two identical copies exits 0 | 500 | 0 |
| `directory add` appends the witness its vkey names | 109 | 0 |
| `directory add` by vkey exits 0 | 109 | 0 |
| `directory build --include-project` keeps every entry | 109 | 0 |
| `directory build` of valid entries exits 0 | 109 | 0 |
| `explain <verdict> --json` exits 0 | 500 | 0 |
| `journal serve` GET /dossier is 200 | 121 | 0 |
| `journal serve` GET /info is 200 | 121 | 0 |
| `journal serve` POST /append (intent) is 200 | 605 | 0 |
| `journal serve` POST /append (result) is 200 | 605 | 0 |
| `journal serve` POST /forget is 200 | 121 | 0 |
| `journal serve`: the dossier after /submit verifies WITNESSED | 121 | 0 |
| `log append --intent` exits 0 | 2,244 | 0 |
| `log append --result` exits 0 | 2,244 | 0 |
| `log disclose` exits 0 and prints the salt | 374 | 0 |
| `log forget` exits 0 | 374 | 0 |
| `log info --identity-seed-file` opens a journal Python sealed | 263 | 0 |
| `log info` exits 0 | 374 | 0 |
| `log init` exits 0 | 121 | 0 |
| `log init` exits 0 and prints the identity | 374 | 0 |
| `submit --min 3` of an honest journal exits 0 | 374 | 0 |
| `verify --json` prints a JSON report | 374 | 0 |
| `verify --strict` after `submit` is WITNESSED (exit 0, or 11 below a strict majority) | 374 | 0 |
| `verify --strict` on an unwitnessed dossier exits 10 | 197 | 0 |
| `verify` (no --strict) on an unwitnessed dossier exits 10 | 197 | 0 |
| `verify` of the dossier `submit` wrote, against the same directory, exits 0 (WITNESSED) | 500 | 0 |
| `verify` on a file that is not JSON is a usage error (exit 2) | 197 | 0 |
| `witness init --json` exits 0 | 109 | 0 |
| `witness init --json` prints JSON | 109 | 0 |
| `witness submit` of an honest journal exits 0 | 556 | 0 |
| `witness submit` refuses to publish a history rolled back from a backup | 56 | 0 |
| a 70 KiB add-checkpoint body is refused with 413 | 492 | 0 |
| a checkpoint edited by 1 ms verifies INVALID | 143 | 0 |
| a contradicted --known-head verifies DIVERGED (exit 30) | 374 | 0 |
| a dispute export holds dossier, disclosures, bindings and MANIFEST | 936 | 0 |
| a dossier stays internally consistent after redactions | 608 | 0 |
| a forgotten payload is removed from the .payloads sidecar | 399 | 0 |
| a junk add-checkpoint body is refused with 400 | 492 | 0 |
| a sealed journal does not resume with the wrong seed | 263 | 0 |
| a sealed journal does not resume without its seed | 263 | 0 |
| a sealed journal's header does not contain the seed | 263 | 0 |
| a sealed journal's header names the identity | 263 | 0 |
| a snapshot round trip reproduces the root | 247 | 0 |
| a stranger's untouched dossier is not INVALID or DIVERGED | 374 | 0 |
| a tampered dossier verifies INVALID (exit 40) | 571 | 0 |
| an honest dossier cosigned by the network verifies WITNESSED | 1,340 | 0 |
| an inclusion proof for a logged leaf verifies | 4,880 | 0 |
| ap2.mandate_hash is sha256(canonical_json(mandate)) | 234 | 0 |
| audit__export's sha256 is the file's | 57 | 0 |
| audit__status after a crash counts the restart and every call | 57 | 0 |
| bind_profile_ap2 does not call a different mandate equal | 234 | 0 |
| bind_profile_ap2 on an honest pair: mandate hashes equal, scope not widened | 234 | 0 |
| bind_profile_ap2 reports a verified settlement anchor tied to the mandate | 234 | 0 |
| both sides of a handoff commit to SHA-256 of the same state | 358 | 0 |
| canonical_json agrees with the strict profile encoder (profiles._jcs) | 231 | 0 |
| disclose() after forget says the leaf was forgotten | 399 | 0 |
| disclose() returns the stored payload | 3,192 | 0 |
| every dispute MANIFEST digest matches its file | 936 | 0 |
| every synced leaf survives a crash | 398 | 0 |
| every witness refuses a same-size fork with 422 | 246 | 0 |
| exit 11 comes with split_view_unsafe in the report | 322 | 0 |
| forget() after a restart erases a pre-restart leaf | 608 | 0 |
| forget() erases a live payload leaf | 1,824 | 0 |
| forgotten salts are removed from the .salts sidecar | 608 | 0 |
| hookd export writes the dossier | 134 | 0 |
| hookd status after 13 events: ok, 13 leaves | 134 | 0 |
| log.asubmit after growth reaches WITNESSED | 331 | 0 |
| log.submit of an honest journal reaches WITNESSED | 331 | 0 |
| no witness cosigns a fork of a head it cosigned | 246 | 0 |
| one key binding per session, across a crash | 398 | 0 |
| one key binding per session, over five sessions | 298 | 0 |
| payload_hash(payload, salt, index) equals the leaf's payload_hash | 3,192 | 0 |
| resume after a clean close drops nothing | 608 | 0 |
| the Go verifier's exit code equals the Rust CLI's | 133 | 0 |
| the Recorder records ten calls without an error | 235 | 0 |
| the Recorder writes intent, result pairs | 235 | 0 |
| the Rust CLI verifies a Node-written dossier UNANCHORED (exit 20) | 100 | 0 |
| the Witnesser produces a dossier after flush() | 231 | 0 |
| the Witnesser writes its state file | 231 | 0 |
| the Witnesser's dossier verifies WITNESSED | 231 | 0 |
| the crashing child syncs 20 leaves, then dies with os._exit(137) | 398 | 0 |
| the dossier `submit` writes is mode 0644 | 374 | 0 |
| the dossier asubmit returns verifies WITNESSED | 331 | 0 |
| the hook --strict without a daemon exits non-zero | 134 | 0 |
| the hook dossier verifies UNANCHORED without a directory | 134 | 0 |
| the hook exits 0 on PostToolUse | 804 | 0 |
| the hook exits 0 on PreToolUse | 804 | 0 |
| the hook without a daemon is not fatal without --strict | 134 | 0 |
| the identity is unchanged across a sealed resume | 263 | 0 |
| the payload store is readable after resume | 399 | 0 |
| the proxy answers a call the server crashed on as an error | 57 | 0 |
| the proxy keeps isError on a failed call | 57 | 0 |
| the proxy lists the server's tools plus audit__status and audit__export | 57 | 0 |
| the proxy passes a tool result through unchanged | 228 | 0 |
| the proxy recovers after the server crashes | 57 | 0 |
| the proxy with --submit-every 3 exports a WITNESSED dossier | 57 | 0 |
| the salt of a leaf written before a restart survives resume | 608 | 0 |
| the sample dossier verifies WITNESSED against its trusted directory | 143 | 0 |
| verify_authorization_binding accepts a matching pair | 239 | 0 |
| verify_disclosure accepts the disclosed payload and salt | 3,192 | 0 |
| verify_disclosure refuses a payload that is not the committed one | 3,192 | 0 |
| verify_handoff_binding accepts a matching pair | 239 | 0 |
| verify_handoff_binding refuses a handoff paired with an authorization | 239 | 0 |
| vi.bind on an honest pair: mandate hashes equal | 234 | 0 |
| without a directory the sample is UNANCHORED, never witnessed | 143 | 0 |
| x402.bind on an honest pair: mandate hashes equal | 234 | 0 |

## Failed operations, crashes and notes (clustered by signature, most frequent first)

None.

## Per persona

| persona | agents | crashed | expectations checked | failed | notes |
|---|---|---|---|---|---|
| adversary | 246 | 0 | 1,476 | 0 | 0 |
| auditor | 374 | 0 | 2,192 | 0 | 0 |
| big_payload | 181 | 0 | 0 | 0 | 0 |
| c2sp_export | 133 | 0 | 399 | 0 | 0 |
| c2sp_user | 189 | 0 | 378 | 0 | 0 |
| cli_nocode | 374 | 0 | 7,106 | 0 | 0 |
| cli_only | 500 | 0 | 2,000 | 0 | 0 |
| coder | 1,340 | 0 | 1,340 | 0 | 0 |
| commerce | 234 | 0 | 3,276 | 0 | 0 |
| crash_restart | 398 | 0 | 1,194 | 0 | 0 |
| directory_builder | 109 | 0 | 654 | 0 | 0 |
| discloser | 399 | 0 | 13,965 | 0 | 0 |
| evidence_window | 131 | 0 | 0 | 0 | 0 |
| go_verifier | 112 | 0 | 336 | 0 | 0 |
| handoff_pair | 239 | 0 | 1,673 | 0 | 0 |
| hook_user | 134 | 0 | 2,278 | 0 | 0 |
| jcs_user | 231 | 0 | 299 | 0 | 0 |
| journal_serve | 121 | 0 | 1,815 | 0 | 0 |
| mcp_0_4 | 134 | 0 | 938 | 0 | 0 |
| mcp_proxy_user | 57 | 0 | 627 | 0 | 0 |
| mcp_user | 119 | 0 | 833 | 0 | 0 |
| multisession | 298 | 0 | 298 | 0 | 0 |
| node_user | 100 | 0 | 324 | 0 | 0 |
| operator | 54 | 0 | 0 | 0 | 0 |
| pipeline | 358 | 0 | 358 | 0 | 0 |
| recorder | 235 | 0 | 470 | 0 | 0 |
| researcher | 503 | 0 | 0 | 0 | 0 |
| rollback_victim | 56 | 0 | 112 | 0 | 0 |
| schema | 133 | 0 | 0 | 0 | 0 |
| sealed | 263 | 0 | 1,578 | 0 | 0 |
| snapshot | 247 | 0 | 247 | 0 | 0 |
| strict_verifier | 197 | 0 | 788 | 0 | 0 |
| submitter | 331 | 0 | 993 | 0 | 0 |
| support | 608 | 0 | 4,864 | 0 | 0 |
| trader | 488 | 0 | 4,880 | 0 | 0 |
| verifier_only | 143 | 0 | 429 | 0 | 0 |
| witnesser | 231 | 0 | 693 | 0 | 0 |

## Latency per operation (ms; successful calls)

| op | n | p50 | p95 | p99 | max | failed |
|---|---|---|---|---|---|---|
| append_intent | 158,054 | 0.00 | 0.02 | 0.04 | 294.9 | 0 |
| append_result | 146,400 | 0.00 | 0.01 | 0.03 | 197.9 | 0 |
| witness.add-checkpoint | 25,377 | 70.26 | 291.64 | 545.98 | 1676.2 | 0 |
| append_memory.40k | 20,120 | 0.04 | 0.06 | 1.25 | 543.4 | 0 |
| step.edit_file | 20,100 | 0.02 | 0.08 | 0.17 | 1003.3 | 0 |
| sync | 8,888 | 22.50 | 154.92 | 307.17 | 1678.6 | 0 |
| open | 8,387 | 38.76 | 189.98 | 362.88 | 1768.7 | 0 |
| verify_dossier_json | 7,654 | 0.66 | 100.98 | 245.55 | 1241.4 | 0 |
| inclusion_proof | 4,880 | 0.08 | 3.68 | 50.97 | 350.3 | 0 |
| verify_inclusion | 4,880 | 0.01 | 0.02 | 0.04 | 84.9 | 0 |
| dossier_from_responses | 3,292 | 0.65 | 55.35 | 140.21 | 862.7 | 0 |
| disclose | 3,192 | 0.02 | 0.06 | 0.10 | 120.3 | 0 |
| verify_disclosure | 3,192 | 0.00 | 0.01 | 0.01 | 0.1 | 0 |
| append_memory | 3,040 | 0.01 | 0.04 | 0.08 | 128.2 | 0 |
| recorder.intent | 2,350 | 0.01 | 0.07 | 0.12 | 147.7 | 0 |
| forget | 2,335 | 15.17 | 129.78 | 287.34 | 1206.6 | 0 |
| witnesser.request | 2,310 | 0.00 | 0.00 | 0.00 | 2.8 | 0 |
| scheduler.noop | 2,310 | 0.00 | 0.00 | 0.00 | 0.0 | 0 |
| checkpoint | 2,259 | 0.04 | 0.07 | 6.20 | 172.7 | 0 |
| cli.log.append.intent | 2,244 | 88.54 | 319.67 | 658.55 | 1739.8 | 0 |
| cli.log.append.result | 2,244 | 91.81 | 307.69 | 564.14 | 1352.0 | 0 |
| to_dossier_json | 1,948 | 0.14 | 16.53 | 91.01 | 1183.5 | 0 |
| recorder.result | 1,645 | 0.01 | 0.03 | 0.07 | 48.6 | 0 |
| resume | 1,007 | 10.43 | 119.60 | 342.18 | 1496.6 | 0 |
| cli.submit | 930 | 197.38 | 650.12 | 1089.57 | 1609.0 | 0 |
| cli.diff | 874 | 44.34 | 189.88 | 375.55 | 1499.0 | 0 |
| open.b | 831 | 19.70 | 138.27 | 280.84 | 491.0 | 0 |
| hook.pre | 804 | 107.86 | 387.32 | 663.65 | 1453.9 | 0 |
| hook.post | 804 | 108.77 | 407.56 | 868.57 | 1749.9 | 0 |
| recorder.result.error | 705 | 0.01 | 0.02 | 0.06 | 0.1 | 0 |
| can_forget | 608 | 0.00 | 0.00 | 0.02 | 1.7 | 0 |
| forget.after_restart | 608 | 12.01 | 131.73 | 253.07 | 981.6 | 0 |
| append_handoff_sent | 597 | 0.03 | 0.06 | 0.20 | 41.6 | 0 |
| append_handoff_received | 597 | 0.01 | 0.03 | 0.06 | 0.5 | 0 |
| append_result.2MiB | 543 | 2.68 | 165.02 | 358.39 | 647.1 | 0 |
| cli.verify | 500 | 79.19 | 348.37 | 822.64 | 1144.1 | 0 |
| cli.explain | 500 | 53.47 | 254.67 | 484.61 | 1655.2 | 0 |
| cli.log.init | 495 | 98.51 | 336.12 | 525.30 | 1279.3 | 0 |
| open.store_payloads | 399 | 50.30 | 222.05 | 351.10 | 535.4 | 0 |
| disclose.after_resume | 399 | 0.04 | 0.08 | 0.24 | 5.4 | 0 |
| resume.after_crash | 398 | 17.66 | 114.29 | 227.51 | 854.1 | 0 |
| cli.log.forget | 374 | 90.54 | 299.93 | 464.29 | 721.4 | 0 |
| cli.log.disclose | 374 | 58.94 | 266.49 | 472.18 | 886.4 | 0 |
| cli.log.info | 374 | 60.98 | 263.99 | 391.16 | 455.8 | 0 |
| cli.verify.strict | 374 | 116.27 | 323.50 | 614.83 | 1220.7 | 0 |
| cli.verify.other | 374 | 34.91 | 101.09 | 189.01 | 464.6 | 0 |
| cli.verify.tampered | 374 | 32.89 | 89.05 | 144.42 | 196.0 | 0 |
| cli.verify.known_head | 374 | 30.10 | 86.97 | 112.71 | 192.2 | 0 |
| submit | 331 | 1020.16 | 2190.17 | 2678.46 | 2967.0 | 0 |
| asubmit | 331 | 1349.20 | 2963.56 | 3316.83 | 3494.1 | 0 |
| cli.c2sp.verify | 322 | 53.84 | 272.64 | 466.87 | 1607.3 | 0 |
| cli.log.info.seed_file | 263 | 57.10 | 266.43 | 841.24 | 1246.6 | 0 |
| mcp.session | 253 | 2628.93 | 3978.76 | 4455.13 | 4662.7 | 0 |
| generate | 247 | 0.06 | 0.13 | 10.00 | 15.7 | 0 |
| save_snapshot | 247 | 29.27 | 166.58 | 291.54 | 331.0 | 0 |
| load_snapshot | 247 | 0.20 | 0.49 | 2.24 | 291.5 | 0 |
| verify_continuity | 247 | 0.09 | 0.13 | 0.18 | 0.2 | 0 |
| append_authorization_event | 239 | 0.01 | 0.01 | 0.04 | 0.1 | 0 |
| append_authorization_event.b | 239 | 0.01 | 0.01 | 0.03 | 0.0 | 0 |
| verify_handoff_binding | 239 | 0.01 | 0.03 | 0.06 | 0.2 | 0 |
| verify_authorization_binding | 239 | 0.01 | 0.01 | 0.03 | 0.2 | 0 |
| cli.bind | 239 | 54.43 | 216.40 | 515.33 | 647.8 | 0 |
| cli.bind.tampered | 239 | 64.75 | 287.53 | 432.39 | 711.4 | 0 |
| ap2.mandate_hash | 234 | 0.05 | 0.08 | 0.11 | 0.6 | 0 |
| ap2.record_grant | 234 | 0.05 | 0.09 | 2.38 | 38.5 | 0 |
| ap2.record_grant.b | 234 | 0.02 | 0.05 | 0.10 | 0.3 | 0 |
| ap2.record_receipt | 234 | 21.10 | 163.01 | 279.70 | 326.0 | 0 |
| ap2.bind_profile_ap2 | 234 | 0.23 | 0.33 | 0.41 | 2.6 | 0 |
| ap2.dispute_export | 234 | 135.78 | 507.39 | 1330.95 | 1660.5 | 0 |
| x402.record_grant | 234 | 0.07 | 0.11 | 0.19 | 3.7 | 0 |
| x402.record_grant.b | 234 | 0.03 | 0.05 | 0.06 | 0.2 | 0 |
| vi.record_grant | 234 | 0.02 | 0.05 | 0.08 | 0.4 | 0 |
| vi.record_grant.b | 234 | 0.02 | 0.03 | 0.07 | 42.5 | 0 |
| x402.bind | 234 | 0.27 | 0.48 | 72.50 | 991.2 | 0 |
| vi.bind | 234 | 0.15 | 0.34 | 5.06 | 64.4 | 0 |
| witnesser.flush | 231 | 1099.21 | 2257.21 | 3045.55 | 3552.9 | 0 |
| proxy.tools_call | 228 | 65.78 | 286.61 | 542.73 | 1284.0 | 0 |
| cli.verify.strict.unwitnessed | 197 | 57.46 | 209.17 | 342.41 | 593.5 | 0 |
| cli.verify.strict.plain | 197 | 55.53 | 248.95 | 364.02 | 475.2 | 0 |
| cli.verify.invalid | 197 | 66.86 | 269.72 | 417.66 | 593.7 | 0 |
| cli.verify.garbage | 197 | 54.57 | 308.83 | 711.03 | 884.9 | 0 |
| sign_c2sp_checkpoint | 189 | 0.05 | 0.10 | 0.50 | 0.9 | 0 |
| cli.c2sp.show | 189 | 62.23 | 320.81 | 593.38 | 1470.4 | 0 |
| sync.after_burst | 181 | 40.07 | 177.76 | 425.41 | 554.2 | 0 |
| hook.generic | 134 | 98.24 | 439.73 | 932.67 | 1539.3 | 0 |
| hook.status | 134 | 26.40 | 200.25 | 513.84 | 1076.6 | 0 |
| hook.export | 134 | 1287.02 | 2916.91 | 3607.31 | 3854.1 | 0 |
| hook.submit | 134 | 1154.40 | 2817.85 | 3034.98 | 3335.9 | 0 |
| cli.c2sp.export | 133 | 88.66 | 249.87 | 625.03 | 664.4 | 0 |
| go.verify | 133 | 132.69 | 331.74 | 721.34 | 850.4 | 0 |
| jsonschema.validate | 133 | 13.42 | 179.23 | 405.65 | 426.2 | 0 |
| journal.submit | 121 | 127.62 | 430.92 | 575.56 | 712.2 | 0 |
| go.verify.witnessed | 112 | 219.72 | 593.82 | 1428.95 | 1677.5 | 0 |
| go.verify.tampered | 112 | 193.58 | 464.69 | 919.81 | 956.4 | 0 |
| go.verify.one_receipt | 112 | 192.62 | 483.85 | 698.18 | 904.6 | 0 |
| cli.directory.build | 109 | 86.45 | 362.09 | 476.01 | 547.1 | 0 |
| cli.witness.init.json | 109 | 84.95 | 540.33 | 752.47 | 887.9 | 0 |
| cli.directory.add | 109 | 88.32 | 252.07 | 309.33 | 1479.1 | 0 |
| cli.verify.node_dossier | 100 | 51.75 | 181.83 | 341.25 | 513.0 | 0 |
| proxy.initialize | 57 | 1428.10 | 2939.47 | 3230.87 | 4006.2 | 0 |
| proxy.tools_list | 57 | 41.73 | 201.42 | 259.66 | 297.8 | 0 |
| proxy.tools_call.fail | 57 | 54.71 | 248.97 | 255.92 | 431.8 | 0 |
| proxy.tools_call.crash | 57 | 78.86 | 549.11 | 644.65 | 659.4 | 0 |
| proxy.tools_call.after_crash | 57 | 336.72 | 1050.94 | 1088.87 | 1222.3 | 0 |
| proxy.audit_status | 57 | 46.38 | 212.42 | 242.86 | 957.8 | 0 |
| proxy.audit_export | 57 | 345.92 | 1072.47 | 1278.28 | 1695.8 | 0 |
| cli.submit.after_rollback | 56 | 55.27 | 165.45 | 227.59 | 236.7 | 0 |
| operator.logs_served | 54 | 1.00 | 1.00 | 1.00 | 1.0 | 0 |
