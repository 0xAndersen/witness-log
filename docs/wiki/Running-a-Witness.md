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
  -e WITNESS_BEHIND_PROXY=1 ghcr.io/0xandersen/witness-log:0.7.2
```

The witness listens on this machine only; the registry needs an
`https://` URL, so put a TLS proxy in front for `WITNESS_URL` (Caddy:
[`AGENT_OPERATOR.md` §4](https://github.com/0xAndersen/witness-log/blob/main/deploy/witness/AGENT_OPERATOR.md#4-put-tls-in-front)).
A version tag, not `:latest`; check the image's build provenance first
(`gh attestation verify oci://ghcr.io/0xandersen/witness-log:0.7.2 --repo
0xAndersen/witness-log`, full flags in [Operator onboarding](Operator-Onboarding#2-docker-one-line))
and pin its `@sha256:` digest if you want exactly what you checked.

Full runbook: [`deploy/witness/OPERATORS.md`](https://github.com/0xAndersen/witness-log/blob/main/deploy/witness/OPERATORS.md).
Agent-executable version: [`deploy/witness/AGENT_OPERATOR.md`](https://github.com/0xAndersen/witness-log/blob/main/deploy/witness/AGENT_OPERATOR.md).

## One witness, four commands

```sh
witness-log witness init ./w1 --name witness.example/w1 --org "Example Org" \
    --url https://witness.example --compute hetzner      # prints the directory entry + vkey: publish both
witness-log witness serve ./w1 --listen 127.0.0.1:7380 --open-enrollment
# put Caddy/nginx in front for TLS; raise --max-conns-per-ip 256 --enroll-rate 6000 behind a proxy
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
- Lock file against two processes on one state directory; refuses to start on a missing `logs/` or a swapped key.
- Bounded: 8 KiB head, 64 KiB body, ≤63 proof lines, 1 KiB checkpoint, 10 s per request, 256 connections, 16 per address, 600 enrollments/address/minute, 100,000 logs, 64 MiB evidence. All flags.
- Clean SIGTERM; automatic stale-lock recovery after SIGKILL.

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
next size-N root it is shown, contradicting what it cosigned before, and
no software can tell that from a new witness. If `logs/` is lost, retire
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
