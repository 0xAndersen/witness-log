# Running a witness

A witness is a small always-on service (~4 MB binary, a few MB of RAM, a
state directory of a few KB plus one small record per log, which must
persist) that cosigns other people's logs over
`c2sp.org/tlog-witness`. Its one job is never to cosign two histories of
the same log. Every witness adds capacity; a witness run by a **new
organisation** adds independence, which is what the network needs most.

New operator? Start with [Operator onboarding](Operator-Onboarding): one
click on Render or Fly.io, three two-minute paths on your own machine,
cost, where to host, how to register.

Render: from your fork, pinned to a release ([Operator onboarding](Operator-Onboarding#render))
· Fly.io: [`deploy/fly/README.md`](https://github.com/0xAndersen/witness-log/blob/main/deploy/fly/README.md)

```sh
docker run -d --name witness-log --restart unless-stopped -p 127.0.0.1:7380:7380 \
  -v witness-log:/state -e WITNESS_ORG="Your Org" -e WITNESS_URL=https://witness.example.org \
  -e WITNESS_BEHIND_PROXY=1 ghcr.io/0xandersen/witness-log:0.7.3
```

The witness listens on this machine only; the registry needs an
`https://` URL, so put a TLS proxy in front for `WITNESS_URL` (Caddy:
[`AGENT_OPERATOR.md` §4](https://github.com/0xAndersen/witness-log/blob/main/deploy/witness/AGENT_OPERATOR.md#4-put-tls-in-front)).
A version tag, not `:latest`; check the image's build provenance first
(`gh attestation verify oci://ghcr.io/0xandersen/witness-log:0.7.3 --repo
0xAndersen/witness-log`, full flags in [Operator onboarding](Operator-Onboarding#2-docker-one-line))
and pin its `@sha256:` digest if you want exactly what you checked.

Full runbook: [`deploy/witness/OPERATORS.md`](https://github.com/0xAndersen/witness-log/blob/main/deploy/witness/OPERATORS.md).
Agent-executable version: [`deploy/witness/AGENT_OPERATOR.md`](https://github.com/0xAndersen/witness-log/blob/main/deploy/witness/AGENT_OPERATOR.md).

## One witness, four commands

```sh
witness-log witness init ./w1 --name witness.example/w1 --org "Example Org" \
    --url https://witness.example --compute hetzner      # prints the directory entry + vkey: publish both
witness-log witness serve ./w1 --listen 127.0.0.1:7380 --open-enrollment
# put Caddy/nginx in front for TLS, and name it: --trusted-proxy 127.0.0.1/32 (see below)
witness-log witness info https://witness.example         # GET /: vkey, directory_entry, counters
witness-log witness verify-evidence ./w1/evidence/<f>.json   # check a recorded equivocation
```

`--org` is the independence label verifiers score by. Use the organisation
that controls the key. `--open-enrollment` accepts any log whose origin is
`witness-log/<its identity key>`; the origin *is* the key, so no key
exchange is needed.

## What it guarantees

- Persists the new head (fsync, atomic rename) **before** the cosignature leaves the process.
- Refuses forks with 422 and records provable equivocation (two log-signed roots for one size) under `evidence/`, one file per log.
- Lock file, held with an OS lock, against two processes on one state directory (also two containers, both PID 1); refuses to start on a missing `logs/` or a swapped key.
- Bounded, fixed: 8 KiB head, 64 KiB body, ≤63 proof lines, 1 KiB checkpoint, 10 s per request.
- Bounded, by flags (defaults): `--max-conns 256`; per client `--max-conns-per-ip 16` (IPv6: per /64), `--enroll-rate 600` new logs and `--evidence-rate 60` kept proofs a minute (IPv6: per /48); `--max-logs 100000`; `evidence/` at most `--max-evidence-mib 64` and `--max-evidence-files 10000`.
- Disk reserve: below `--min-free-mib 64` or `--min-free-inodes 4096` free on the state disk, new logs get 503 and new evidence is not kept, while logs already enrolled keep advancing. `GET /health` is `503 degraded: <reason>` then, and after a failed state write until one succeeds; `GET /` stays 200 while the process serves (use it for a liveness check that should not restart a full witness).
- Clean SIGTERM; automatic stale-lock recovery after SIGKILL.

## Behind a reverse proxy

Every client then arrives from the proxy's address. Name the range the
proxy connects from, and per-client limits apply to each client again:

```sh
witness-log witness serve ./w1 --listen 127.0.0.1:7380 --open-enrollment \
    --trusted-proxy 127.0.0.1/32                      # Caddy/nginx on the same host
#   --trusted-proxy 172.16.0.0/12                     # a proxy container on a Docker network
#   --trusted-proxy <range> --client-ip-header fly-client-ip   # Fly.io
```

`--trusted-proxy <CIDR>` may be repeated. Only for a connection from a
peer inside one of those ranges is the client taken from a header: by
default the rightmost `X-Forwarded-For` address that is not itself inside
a trusted range (each proxy appends the address it was reached from, so
anything left of that was written by the client); with
`--client-ip-header fly-client-ip`, the single `Fly-Client-IP` header
Fly.io's proxy sets. A header that is missing or does not parse leaves
the proxy's own address, so junk cannot choose a client address. Headers
from any other peer are ignored. Trust only ranges that nothing but your
proxy can connect from, and pick the header your proxy overwrites.
Without `--trusted-proxy`, all clients share the proxy's address, and the
only way to let them in is to raise `--max-conns-per-ip` and
`--enroll-rate`, which lets one client take every slot.

On a small disk, set `--max-logs` below what its inodes hold: a 1 GB
ext4 volume has 65,536 inodes, one per log record and one per evidence
file, so `--max-logs 50000` leaves room for `evidence/` and the reserve.

## Deployment kit (`deploy/witness/`)

| file | use |
|---|---|
| `Dockerfile.release` + `docker-entrypoint.sh` | the published image `ghcr.io/0xandersen/witness-log` (amd64, arm64); initialises `/state` from `WITNESS_ORG` on first start |
| `cloud-init.yaml` | paste into a new VM: binary, systemd, Caddy, firewall |
| `Dockerfile` | from-source image with the same entrypoint; volume at `/state` is the whole witness |
| `render.yaml` (repository root), `deploy/fly/fly.toml` | one-click Render Blueprint and Fly.io config; both build `Dockerfile` and keep `/state` on a persistent disk |
| `docker-compose.yml` | witness + Caddy TLS |
| `witness-log-witness.service` | hardened systemd unit (one witness) |
| `witness-log-witness@.service` | template, one instance per name |
| `fleet.py init/serve/status/directory` | N witnesses on one host |

## Fleets

`fleet.py init /srv/fleet --count 25 --org "Example Org" --name-base witness.example/w --url-base https://witness.example`
then `fleet.py serve /srv/fleet --open-enrollment --behind-proxy`. 100
witnesses fit in ~500 MB on a two-core box. They are **one operator**;
the gain is availability and capacity, never independence.

## The backup rule

`witness.key`, `witness.json` and `logs/` are one object. Restore them
together or not at all. A key restored without its memory will cosign the
next size-N root it is shown, contradicting what it cosigned before.
`serve` refuses to start when `witness.json` (which records how far the
key has cosigned) is ahead of `logs/`; it cannot tell a consistent but
stale snapshot of all three from the real thing. If `logs/` is lost, retire
the key and `init` a new witness.

## Free always-on hosting

Oracle Cloud Always Free (ARM/AMD VMs, persistent disk) is the best
zero-cost option; GCP e2-micro works; your own hardware behind Cloudflare
Tunnel works. Free tiers that sleep or wipe their disk (Render, Koyeb,
Railway free, HF Spaces, serverless) are unsuitable for the reason above.
Paid Render (about USD 7.25 a month) and Fly.io (about USD 2.35) with a
disk work, and are the one-click paths.
Current terms, prices and sources: [Operator onboarding](Operator-Onboarding#where-to-host-it).

## Register

As soon as it answers over `https://`, add the entry `init` printed in a
PR from your fork, as `registry/witnesses/<key name>.json` with every
character other than letters, digits, `.`, `_` and `-` turned into `-`
(`witness.example/w1` → `witness.example-w1.json`). A running witness
serves the same entry at `GET /`:
`curl -fsS https://<your witness>/ | jq .directory_entry`. CI validates
the file offline only; the maintainer cross-checks the key and
`operator_org` against your URL (`registry/validate.py --require-live`)
before merging. The seven days of uptime that make a founding operator
(GOVERNANCE.md) count after registration. Steps:
[Operator onboarding](Operator-Onboarding#register). See
[Getting witnessed](Getting-Witnessed).

## Status

Every registered witness is probed every six hours:
[STATUS.md](https://github.com/0xAndersen/witness-log/blob/status/STATUS.md),
[status.json](https://raw.githubusercontent.com/0xAndersen/witness-log/status/status.json).
