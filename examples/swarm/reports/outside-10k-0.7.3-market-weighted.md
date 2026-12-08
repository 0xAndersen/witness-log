# Outside swarm: 10,000 agents, 37 personas, 20 witnesses (0.4.0)

- target: `witness-log` (witness-log 0.7.3), witness_log 0.7.3, 2 cpu, Linux x86_64
- 10,000 agents in 732 s (13.7 agents/s), 2 x 24 in flight, 167,221 operations, 11,083 verdicts
- agents finished cleanly: 10,000/10,000; operations failed: 0/167,221
- expectations checked: 62,124; failed: 0
- witness add-checkpoint statuses: {200: 19171}
- verdicts: {'witnessed': 7151, 'unanchored': 3702, 'invalid': 230}
- per-agent wall time: p50 2.29 s, p95 10.45 s, max 24.6 s

## Failed expectations (every one fails the run)

None.

## Expectations checked

| expectation | checked | failed |
|---|---|---|
| Go and Rust agree on a witnessed dossier | 106 | 0 |
| Go and Rust agree with one receipt | 106 | 0 |
| Go and Rust both verify a tampered dossier INVALID (exit 40) | 106 | 0 |
| MCP append_audit_step returns the indices and checkpoint size it wrote | 2,295 | 0 |
| MCP audit_this_session before submit: 6-7 leaves, not witnessed | 442 | 0 |
| MCP audit_this_session.witnessed is true after a WITNESSED submit | 442 | 0 |
| MCP export_dossier's sha256 is the file's | 442 | 0 |
| MCP record_authorization (object scope) returns the leaf index | 442 | 0 |
| MCP record_authorization refuses an unknown kind | 442 | 0 |
| MCP record_handoff returns the leaf index | 442 | 0 |
| MCP record_result returns the leaf index | 442 | 0 |
| MCP redact_audit_entry erases a live entry | 459 | 0 |
| MCP verify_chain_integrity raises no tamper alert on an honest chain | 459 | 0 |
| Node canonicalJson agrees with Python canonical_json | 10 | 0 |
| Node canonicalJson runs | 10 | 0 |
| Node: disclose works before forget and returns nothing after | 579 | 0 |
| Node: the TypeScript and native verifiers agree | 579 | 0 |
| Python resumes a Node-written journal | 110 | 0 |
| `bind --json` prints JSON | 105 | 0 |
| `bind --json` prints no Rust Debug text | 105 | 0 |
| `bind` on a matching pair exits 0 | 105 | 0 |
| `bind` refuses a pair whose handoff state hash was tampered | 105 | 0 |
| `c2sp export` exits 0 | 56 | 0 |
| `c2sp show --raw --sign-with` prints the signed note | 61 | 0 |
| `c2sp verify` accepts an exported note with its cosignatures | 56 | 0 |
| `c2sp verify` accepts the log's own signed note | 61 | 0 |
| `diff` of a dossier and its tampered copy exits 40 | 342 | 0 |
| `diff` of two identical copies exits 0 | 231 | 0 |
| `directory add` appends the witness its vkey names | 63 | 0 |
| `directory add` by vkey exits 0 | 63 | 0 |
| `directory build --include-project` keeps every entry | 63 | 0 |
| `directory build` of valid entries exits 0 | 63 | 0 |
| `explain <verdict> --json` exits 0 | 231 | 0 |
| `journal serve` GET /dossier is 200 | 447 | 0 |
| `journal serve` GET /info is 200 | 447 | 0 |
| `journal serve` POST /append (intent) is 200 | 2,235 | 0 |
| `journal serve` POST /append (result) is 200 | 2,235 | 0 |
| `journal serve` POST /forget is 200 | 447 | 0 |
| `journal serve`: the dossier after /submit verifies WITNESSED | 447 | 0 |
| `log append --intent` exits 0 | 1,356 | 0 |
| `log append --result` exits 0 | 1,356 | 0 |
| `log disclose` exits 0 and prints the salt | 226 | 0 |
| `log forget` exits 0 | 226 | 0 |
| `log info --identity-seed-file` opens a journal Python sealed | 352 | 0 |
| `log info` exits 0 | 226 | 0 |
| `log init` exits 0 | 447 | 0 |
| `log init` exits 0 and prints the identity | 226 | 0 |
| `submit --min 3` of an honest journal exits 0 | 226 | 0 |
| `verify --json` prints a JSON report | 342 | 0 |
| `verify --strict` after `submit` is WITNESSED (exit 0, or 11 below a strict majority) | 226 | 0 |
| `verify --strict` on an unwitnessed dossier exits 10 | 240 | 0 |
| `verify` (no --strict) on an unwitnessed dossier exits 10 | 240 | 0 |
| `verify` of the dossier `submit` wrote, against the same directory, exits 0 (WITNESSED) | 231 | 0 |
| `verify` on a file that is not JSON is a usage error (exit 2) | 240 | 0 |
| `witness init --json` exits 0 | 63 | 0 |
| `witness init --json` prints JSON | 63 | 0 |
| `witness submit` of an honest journal exits 0 | 340 | 0 |
| `witness submit` refuses to publish a history rolled back from a backup | 109 | 0 |
| a 70 KiB add-checkpoint body is refused with 413 | 724 | 0 |
| a checkpoint edited by 1 ms verifies INVALID | 230 | 0 |
| a contradicted --known-head verifies DIVERGED (exit 30) | 342 | 0 |
| a dispute export holds dossier, disclosures, bindings and MANIFEST | 228 | 0 |
| a dossier stays internally consistent after redactions | 238 | 0 |
| a forgotten payload is removed from the .payloads sidecar | 180 | 0 |
| a junk add-checkpoint body is refused with 400 | 724 | 0 |
| a sealed journal does not resume with the wrong seed | 352 | 0 |
| a sealed journal does not resume without its seed | 352 | 0 |
| a sealed journal's header does not contain the seed | 352 | 0 |
| a sealed journal's header names the identity | 352 | 0 |
| a snapshot round trip reproduces the root | 242 | 0 |
| a stranger's untouched dossier is not INVALID or DIVERGED | 342 | 0 |
| a tampered dossier verifies INVALID (exit 40) | 582 | 0 |
| an honest dossier cosigned by the network verifies WITNESSED | 1,264 | 0 |
| an inclusion proof for a logged leaf verifies | 570 | 0 |
| ap2.mandate_hash is sha256(canonical_json(mandate)) | 57 | 0 |
| audit__export's sha256 is the file's | 337 | 0 |
| audit__status after a crash counts the restart and every call | 337 | 0 |
| bind_profile_ap2 does not call a different mandate equal | 57 | 0 |
| bind_profile_ap2 on an honest pair: mandate hashes equal, scope not widened | 57 | 0 |
| bind_profile_ap2 reports a verified settlement anchor tied to the mandate | 57 | 0 |
| both sides of a handoff commit to SHA-256 of the same state | 166 | 0 |
| canonical_json agrees with the strict profile encoder (profiles._jcs) | 58 | 0 |
| disclose() after forget says the leaf was forgotten | 180 | 0 |
| disclose() returns the stored payload | 1,440 | 0 |
| every dispute MANIFEST digest matches its file | 228 | 0 |
| every synced leaf survives a crash | 452 | 0 |
| every witness refuses a same-size fork with 422 | 362 | 0 |
| exit 11 comes with split_view_unsafe in the report | 299 | 0 |
| forget() after a restart erases a pre-restart leaf | 238 | 0 |
| forget() erases a live payload leaf | 714 | 0 |
| forgotten salts are removed from the .salts sidecar | 238 | 0 |
| hookd export writes the dossier | 769 | 0 |
| hookd status after 13 events: ok, 13 leaves | 769 | 0 |
| log.asubmit after growth reaches WITNESSED | 257 | 0 |
| log.submit of an honest journal reaches WITNESSED | 257 | 0 |
| no witness cosigns a fork of a head it cosigned | 362 | 0 |
| one key binding per session, across a crash | 452 | 0 |
| one key binding per session, over five sessions | 251 | 0 |
| payload_hash(payload, salt, index) equals the leaf's payload_hash | 1,440 | 0 |
| resume after a clean close drops nothing | 238 | 0 |
| the Go verifier's exit code equals the Rust CLI's | 56 | 0 |
| the Recorder records ten calls without an error | 607 | 0 |
| the Recorder writes intent, result pairs | 607 | 0 |
| the Rust CLI verifies a Node-written dossier UNANCHORED (exit 20) | 579 | 0 |
| the Witnesser produces a dossier after flush() | 157 | 0 |
| the Witnesser writes its state file | 157 | 0 |
| the Witnesser's dossier verifies WITNESSED | 157 | 0 |
| the crashing child syncs 20 leaves, then dies with os._exit(137) | 452 | 0 |
| the dossier `submit` writes is mode 0644 | 226 | 0 |
| the dossier asubmit returns verifies WITNESSED | 257 | 0 |
| the hook --strict without a daemon exits non-zero | 769 | 0 |
| the hook dossier verifies UNANCHORED without a directory | 769 | 0 |
| the hook exits 0 on PostToolUse | 4,614 | 0 |
| the hook exits 0 on PreToolUse | 4,614 | 0 |
| the hook without a daemon is not fatal without --strict | 769 | 0 |
| the identity is unchanged across a sealed resume | 352 | 0 |
| the payload store is readable after resume | 180 | 0 |
| the proxy answers a call the server crashed on as an error | 337 | 0 |
| the proxy keeps isError on a failed call | 337 | 0 |
| the proxy lists the server's tools plus audit__status and audit__export | 337 | 0 |
| the proxy passes a tool result through unchanged | 1,348 | 0 |
| the proxy recovers after the server crashes | 337 | 0 |
| the proxy with --submit-every 3 exports a WITNESSED dossier | 337 | 0 |
| the salt of a leaf written before a restart survives resume | 238 | 0 |
| the sample dossier verifies WITNESSED against its trusted directory | 230 | 0 |
| verify_authorization_binding accepts a matching pair | 105 | 0 |
| verify_disclosure accepts the disclosed payload and salt | 1,440 | 0 |
| verify_disclosure refuses a payload that is not the committed one | 1,440 | 0 |
| verify_handoff_binding accepts a matching pair | 105 | 0 |
| verify_handoff_binding refuses a handoff paired with an authorization | 105 | 0 |
| vi.bind on an honest pair: mandate hashes equal | 57 | 0 |
| without a directory the sample is UNANCHORED, never witnessed | 230 | 0 |
| x402.bind on an honest pair: mandate hashes equal | 57 | 0 |

## Failed operations, crashes and notes (clustered by signature, most frequent first)

None.

## Per persona

| persona | agents | crashed | expectations checked | failed | notes |
|---|---|---|---|---|---|
| adversary | 362 | 0 | 2,172 | 0 | 0 |
| auditor | 342 | 0 | 2,009 | 0 | 0 |
| big_payload | 107 | 0 | 0 | 0 | 0 |
| c2sp_export | 56 | 0 | 168 | 0 | 0 |
| c2sp_user | 61 | 0 | 122 | 0 | 0 |
| cli_nocode | 226 | 0 | 4,294 | 0 | 0 |
| cli_only | 231 | 0 | 924 | 0 | 0 |
| coder | 1,264 | 0 | 1,264 | 0 | 0 |
| commerce | 57 | 0 | 798 | 0 | 0 |
| crash_restart | 452 | 0 | 1,356 | 0 | 0 |
| directory_builder | 63 | 0 | 378 | 0 | 0 |
| discloser | 180 | 0 | 6,300 | 0 | 0 |
| evidence_window | 54 | 0 | 0 | 0 | 0 |
| go_verifier | 106 | 0 | 318 | 0 | 0 |
| handoff_pair | 105 | 0 | 735 | 0 | 0 |
| hook_user | 769 | 0 | 13,073 | 0 | 0 |
| jcs_user | 58 | 0 | 78 | 0 | 0 |
| journal_serve | 447 | 0 | 6,705 | 0 | 0 |
| mcp_0_4 | 442 | 0 | 3,094 | 0 | 0 |
| mcp_proxy_user | 337 | 0 | 3,707 | 0 | 0 |
| mcp_user | 459 | 0 | 3,213 | 0 | 0 |
| multisession | 251 | 0 | 251 | 0 | 0 |
| node_user | 579 | 0 | 1,847 | 0 | 0 |
| operator | 50 | 0 | 0 | 0 | 0 |
| pipeline | 166 | 0 | 166 | 0 | 0 |
| recorder | 607 | 0 | 1,214 | 0 | 0 |
| researcher | 227 | 0 | 0 | 0 | 0 |
| rollback_victim | 109 | 0 | 218 | 0 | 0 |
| schema | 60 | 0 | 0 | 0 | 0 |
| sealed | 352 | 0 | 2,112 | 0 | 0 |
| snapshot | 242 | 0 | 242 | 0 | 0 |
| strict_verifier | 240 | 0 | 960 | 0 | 0 |
| submitter | 257 | 0 | 771 | 0 | 0 |
| support | 238 | 0 | 1,904 | 0 | 0 |
| trader | 57 | 0 | 570 | 0 | 0 |
| verifier_only | 230 | 0 | 690 | 0 | 0 |
| witnesser | 157 | 0 | 471 | 0 | 0 |

## Latency per operation (ms; successful calls)

| op | n | p50 | p95 | p99 | max | failed |
|---|---|---|---|---|---|---|
| append_intent | 24,301 | 0.01 | 0.03 | 0.05 | 566.8 | 0 |
| witness.add-checkpoint | 19,171 | 119.53 | 508.47 | 1227.43 | 3718.1 | 0 |
| step.edit_file | 18,960 | 0.02 | 0.08 | 0.14 | 2285.3 | 0 |
| append_result | 17,100 | 0.00 | 0.01 | 0.03 | 114.2 | 0 |
| append_memory.40k | 9,080 | 0.04 | 0.06 | 0.74 | 1414.3 | 0 |
| verify_dossier_json | 7,411 | 0.59 | 105.35 | 291.98 | 2454.8 | 0 |
| open | 6,278 | 68.33 | 377.29 | 888.55 | 3579.8 | 0 |
| recorder.intent | 6,070 | 0.01 | 0.07 | 0.11 | 244.7 | 0 |
| hook.pre | 4,614 | 192.02 | 772.57 | 1946.49 | 5002.1 | 0 |
| hook.post | 4,614 | 183.15 | 760.64 | 1742.70 | 3809.0 | 0 |
| sync | 4,551 | 34.28 | 289.77 | 683.75 | 4992.0 | 0 |
| recorder.result | 4,249 | 0.01 | 0.03 | 0.05 | 0.4 | 0 |
| dossier_from_responses | 2,042 | 0.67 | 68.77 | 180.41 | 1771.8 | 0 |
| recorder.result.error | 1,821 | 0.01 | 0.02 | 0.05 | 414.7 | 0 |
| witnesser.request | 1,570 | 0.00 | 0.00 | 0.00 | 0.0 | 0 |
| scheduler.noop | 1,570 | 0.00 | 0.00 | 0.00 | 0.0 | 0 |
| to_dossier_json | 1,502 | 0.15 | 25.23 | 125.51 | 1729.0 | 0 |
| disclose | 1,440 | 0.02 | 0.06 | 0.09 | 326.0 | 0 |
| verify_disclosure | 1,440 | 0.00 | 0.01 | 0.01 | 2.1 | 0 |
| cli.log.append.intent | 1,356 | 151.00 | 561.10 | 1076.92 | 2572.4 | 0 |
| cli.log.append.result | 1,356 | 155.83 | 572.05 | 1292.52 | 2427.0 | 0 |
| proxy.tools_call | 1,348 | 102.35 | 473.88 | 835.76 | 2821.2 | 0 |
| append_memory | 1,190 | 0.01 | 0.04 | 0.08 | 176.7 | 0 |
| checkpoint | 1,150 | 0.04 | 0.07 | 0.15 | 166.8 | 0 |
| forget | 1,000 | 26.52 | 231.30 | 456.32 | 2582.7 | 0 |
| mcp.session | 901 | 3662.54 | 6675.82 | 8418.13 | 10054.4 | 0 |
| hook.generic | 769 | 176.16 | 688.79 | 1662.32 | 3949.8 | 0 |
| hook.status | 769 | 49.18 | 352.24 | 720.17 | 2837.4 | 0 |
| hook.export | 769 | 2795.96 | 5815.25 | 7708.37 | 9622.0 | 0 |
| hook.submit | 769 | 2577.30 | 5863.14 | 7237.19 | 8611.6 | 0 |
| cli.log.init | 673 | 174.54 | 553.13 | 1183.71 | 2381.2 | 0 |
| cli.verify.node_dossier | 579 | 90.47 | 428.64 | 1059.17 | 3032.7 | 0 |
| cli.diff | 573 | 43.43 | 262.47 | 1018.43 | 2953.9 | 0 |
| inclusion_proof | 570 | 0.08 | 1.57 | 61.86 | 318.4 | 0 |
| verify_inclusion | 570 | 0.01 | 0.02 | 0.04 | 4.1 | 0 |
| cli.submit | 566 | 324.08 | 972.00 | 1564.06 | 2710.1 | 0 |
| resume.after_crash | 452 | 38.67 | 251.89 | 764.37 | 1801.6 | 0 |
| journal.submit | 447 | 237.23 | 754.09 | 1773.67 | 2788.3 | 0 |
| resume | 418 | 19.60 | 253.35 | 542.52 | 1301.3 | 0 |
| cli.log.info.seed_file | 352 | 109.65 | 464.37 | 1142.97 | 2542.2 | 0 |
| cli.verify.other | 342 | 28.00 | 110.22 | 261.86 | 329.4 | 0 |
| cli.verify.tampered | 342 | 33.07 | 112.93 | 189.75 | 379.8 | 0 |
| cli.verify.known_head | 342 | 28.59 | 93.62 | 158.82 | 185.0 | 0 |
| proxy.initialize | 337 | 3262.46 | 5610.85 | 6324.12 | 6907.3 | 0 |
| proxy.tools_list | 337 | 91.26 | 500.91 | 1232.71 | 2412.9 | 0 |
| proxy.tools_call.fail | 337 | 89.83 | 528.22 | 1483.11 | 2965.2 | 0 |
| proxy.tools_call.crash | 337 | 154.63 | 608.02 | 879.60 | 2117.5 | 0 |
| proxy.tools_call.after_crash | 337 | 620.06 | 1583.44 | 2170.30 | 3008.4 | 0 |
| proxy.audit_status | 337 | 70.14 | 405.37 | 1199.27 | 2424.3 | 0 |
| proxy.audit_export | 337 | 585.53 | 1763.47 | 2123.41 | 2911.1 | 0 |
| open.b | 328 | 35.15 | 261.75 | 414.30 | 454.3 | 0 |
| append_result.2MiB | 321 | 3.17 | 294.46 | 472.82 | 705.3 | 0 |
| append_handoff_sent | 271 | 0.03 | 0.07 | 0.53 | 124.3 | 0 |
| append_handoff_received | 271 | 0.02 | 0.03 | 0.05 | 3.5 | 0 |
| submit | 257 | 2066.36 | 4452.39 | 5518.40 | 7120.9 | 0 |
| asubmit | 257 | 2659.78 | 6006.04 | 7365.70 | 8499.9 | 0 |
| generate | 242 | 0.06 | 0.09 | 0.12 | 0.2 | 0 |
| save_snapshot | 242 | 61.24 | 249.14 | 361.13 | 778.3 | 0 |
| load_snapshot | 242 | 0.21 | 0.34 | 1.10 | 65.6 | 0 |
| verify_continuity | 242 | 0.10 | 0.15 | 0.27 | 2.2 | 0 |
| cli.verify.strict.unwitnessed | 240 | 114.01 | 417.70 | 1032.04 | 2414.0 | 0 |
| cli.verify.strict.plain | 240 | 100.31 | 533.42 | 1217.83 | 1601.5 | 0 |
| cli.verify.invalid | 240 | 93.59 | 414.88 | 1292.14 | 2007.1 | 0 |
| cli.verify.garbage | 240 | 87.47 | 433.55 | 2017.79 | 2908.6 | 0 |
| can_forget | 238 | 0.00 | 0.00 | 0.01 | 0.0 | 0 |
| forget.after_restart | 238 | 18.99 | 264.60 | 811.59 | 2030.5 | 0 |
| cli.verify | 231 | 118.58 | 445.63 | 1013.82 | 1790.7 | 0 |
| cli.explain | 231 | 88.80 | 460.02 | 1572.66 | 2034.9 | 0 |
| cli.log.forget | 226 | 179.30 | 746.47 | 1776.40 | 2324.2 | 0 |
| cli.log.disclose | 226 | 87.72 | 354.04 | 1253.77 | 1922.4 | 0 |
| cli.log.info | 226 | 90.36 | 492.18 | 1278.32 | 1984.5 | 0 |
| cli.verify.strict | 226 | 195.88 | 595.18 | 1574.73 | 2359.4 | 0 |
| open.store_payloads | 180 | 77.15 | 426.13 | 1058.90 | 1260.0 | 0 |
| disclose.after_resume | 180 | 0.05 | 0.09 | 0.14 | 0.2 | 0 |
| witnesser.flush | 157 | 1971.87 | 4726.40 | 5737.30 | 6518.4 | 0 |
| cli.c2sp.verify | 117 | 99.81 | 552.54 | 837.40 | 3890.4 | 0 |
| cli.submit.after_rollback | 109 | 90.22 | 371.83 | 571.25 | 740.5 | 0 |
| sync.after_burst | 107 | 85.34 | 427.21 | 1503.83 | 1960.8 | 0 |
| go.verify.witnessed | 106 | 313.21 | 1758.30 | 1887.28 | 2994.3 | 0 |
| go.verify.tampered | 106 | 321.77 | 1176.16 | 1548.05 | 1836.8 | 0 |
| go.verify.one_receipt | 106 | 386.72 | 1016.63 | 1792.29 | 1915.3 | 0 |
| append_authorization_event | 105 | 0.01 | 0.02 | 0.04 | 0.0 | 0 |
| append_authorization_event.b | 105 | 0.01 | 0.01 | 0.01 | 0.0 | 0 |
| verify_handoff_binding | 105 | 0.01 | 0.02 | 0.04 | 0.0 | 0 |
| verify_authorization_binding | 105 | 0.01 | 0.01 | 0.03 | 0.0 | 0 |
| cli.bind | 105 | 87.25 | 365.50 | 1234.15 | 3573.6 | 0 |
| cli.bind.tampered | 105 | 105.46 | 530.89 | 911.32 | 1478.1 | 0 |
| cli.directory.build | 63 | 166.29 | 455.27 | 483.38 | 488.5 | 0 |
| cli.witness.init.json | 63 | 143.92 | 446.21 | 839.45 | 1054.5 | 0 |
| cli.directory.add | 63 | 139.99 | 456.25 | 652.67 | 895.6 | 0 |
| sign_c2sp_checkpoint | 61 | 0.05 | 0.09 | 0.11 | 0.2 | 0 |
| cli.c2sp.show | 61 | 106.79 | 312.27 | 509.58 | 539.9 | 0 |
| jsonschema.validate | 60 | 6.79 | 179.11 | 201.32 | 221.8 | 0 |
| ap2.mandate_hash | 57 | 0.05 | 0.08 | 0.08 | 0.1 | 0 |
| ap2.record_grant | 57 | 0.05 | 0.09 | 0.13 | 1.8 | 0 |
| ap2.record_grant.b | 57 | 0.03 | 0.05 | 0.07 | 0.1 | 0 |
| ap2.record_receipt | 57 | 30.84 | 317.19 | 435.73 | 2165.3 | 0 |
| ap2.bind_profile_ap2 | 57 | 0.24 | 0.30 | 0.37 | 0.5 | 0 |
| ap2.dispute_export | 57 | 156.24 | 877.46 | 1639.24 | 2117.2 | 0 |
| x402.record_grant | 57 | 0.08 | 0.11 | 0.12 | 0.2 | 0 |
| x402.record_grant.b | 57 | 0.03 | 0.06 | 0.07 | 0.2 | 0 |
| vi.record_grant | 57 | 0.02 | 0.04 | 0.05 | 0.1 | 0 |
| vi.record_grant.b | 57 | 0.02 | 0.02 | 0.04 | 0.0 | 0 |
| x402.bind | 57 | 0.28 | 0.46 | 0.57 | 3.5 | 0 |
| vi.bind | 57 | 0.15 | 0.28 | 0.38 | 78.2 | 0 |
| cli.c2sp.export | 56 | 178.91 | 452.98 | 771.30 | 897.5 | 0 |
| go.verify | 56 | 209.20 | 617.77 | 882.57 | 903.4 | 0 |
| operator.logs_served | 50 | 1.00 | 1.00 | 1.00 | 1.0 | 0 |
