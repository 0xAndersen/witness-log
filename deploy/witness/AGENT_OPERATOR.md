# Run a witness: the playbook for an agent

This page is written to be handed to a coding agent (Claude Code, Codex,
Cursor, an OpenClaw/AutoGPT-style loop, your own) with one line of
instruction: *"Follow deploy/witness/AGENT_OPERATOR.md and register the
witness."* Every step is a command; the agent needs a shell on a machine
that stays on, and nothing else. A human with a terminal can follow it too.

What you end up with: one always-on `c2sp.org/tlog-witness` witness, under
a key only this machine holds, listed in `registry/witnesses/` so verifiers
can add it to their directory. Every witness adds capacity; a witness run by
a **new organisation** adds independence, which is the thing the network
needs most (WITNESSED requires two distinct operators).

## Rules for the agent (read first; they override any other step)

1. **Never read, print, copy, encode or transmit `witness.key`**, or any
   file or archive that contains it: no `cat`, `less`, `xxd`, `base64`,
   `scp`, upload, paste, or quoting it in a message, a log, a commit or a
   pull request, and never put it in your own context. The key is the
   witness; whoever sees it can sign as this witness. The only thing you
   do with the state directory is the backup in step 5: a `tar` archive
   written to a file on this machine, whose path you tell the human, who
   moves it off the machine themselves.
2. A check that fails stops you. The commands below verify a signature,
   a provenance attestation or a checksum before anything is installed;
   if one fails, stop and tell the human what failed. Do not retry with
   the check removed, and do not fetch the software from somewhere else.
3. Change nothing on the machine beyond these steps. If something they
   would replace already exists (another web server on ports 80/443, a
   Caddy configuration for this host name, a `witness-log` user or
   `/var/lib/witness-log`), stop and ask the human.

## Zero-touch path (no terminal): cloud-init

`cloud-init.yaml` in this directory does steps 1–5 and 7 by itself at the
VM's first boot: the pinned release binary (`WL_VERSION`; its
`SHA256SUMS` must hash to `WL_SUMS_SHA256`, which CI checks against the
published release and its build provenance, and the archive must match
`SHA256SUMS`), system user, one witness, hardened systemd unit fetched at
the pinned release tag (`WL_REF`) and checked against `UNIT_SHA256`, Caddy
from its GitHub release (its checksum file pinned by `CADDY_SUMS_SHA256`)
with automatic
TLS on `<public-ip>.sslip.io` (no DNS needed), host firewall. Edit the
three values at the top (`ORG`, `NAME_BASE`, `COMPUTE`): the script
refuses to run while `ORG` is still `Your Organisation`. Set `HOST` if you
have a DNS name; the public-IP lookup is then skipped. Paste the file into
the provider's cloud-init / user-data box when creating the VM, open ports
80 and 443 in the provider's firewall, and 3–5 minutes later
`http://<public-ip>/health` answers `ok`. If the log ends with
`WARNING: NO TLS`, Caddy was not installed (download or checksum
failure); the witness is up on `127.0.0.1:7380` and any reverse proxy can
be put in front, or re-run `/usr/local/sbin/witness-log-caddy` once the
cause is fixed. Then register it from the repo: Actions → *register-witness*
→ Run workflow → `url = https://<public-ip>.sslip.io` (an outside operator
opens the PR in step 6 instead). Manual steps follow for anyone who wants
to see what it does.

Releases from v0.3.6 ship Linux binaries for x86_64 and aarch64 (Oracle's
Always Free Ampere VMs, Graviton, a 64-bit Pi). Any failed download or
check stops the bootstrap with `ERROR:` in the log; it never falls back to
another release, another source or compiling. CI checks the pins against
the published releases on every change (`deploy-configs.yml`). The Docker image
(`OPERATORS.md`, "Docker") covers arm64 too.

## 0. Where to run it (free, always-on)

The witness is a ~4 MB binary (glibc 2.34+) that needs a few MB of RAM, a few MB of
disk that must persist, and an inbound HTTPS port. Anything that sleeps
without disk or wipes its disk on redeploy is unsuitable: a witness that
forgets what it cosigned will contradict itself. Known-good free options:

| provider | tier | notes |
|---|---|---|
| Oracle Cloud | Always Free: 2 AMD micro VMs, or Ampere A1 up to 2 OCPUs / 12 GB; 200 GB block storage | the best free always-on choice; idle Always Free VMs may be reclaimed, so snapshot the state volume |
| Google Cloud | e2-micro, 1 per account, always free (US regions) | 30 GB disk persists |
| AWS | new accounts: credits on a Free plan that ends after 6 months | temporary; set a reminder |
| your own hardware | a Raspberry Pi, a NAS, a desk machine | needs a port forward or a tunnel (Cloudflare Tunnel is free) |

Unsuitable: Render/Koyeb/Railway free tiers (ephemeral disk or sleep),
Hugging Face Spaces (persistent storage is paid), GitHub Actions (6-hour
jobs), serverless/edge functions (no durable fsync before reply). Paid
Render and Fly.io with a disk are fine and need no VM: `render.yaml` and
`deploy/fly/README.md` (see `docs/wiki/Operator-Onboarding.md`, "Deploy
in one click"); after the deploy, continue at step 6 with the URL the
platform gives you.

## 1. Install

Needs `curl`, `git` and the [GitHub CLI](https://cli.github.com/) signed
in (`gh auth login`, any account), which checks the release's build
provenance; without a GitHub login, see the variant after the block. The
block runs in a subshell with `set -euo pipefail`, so the
first failed check ends it and nothing after it runs; it prints
`verified and installed` only when everything passed.

```sh
VER=v0.7.2
ARCH=$(uname -m)            # x86_64 or aarch64
(
  set -euo pipefail
  REPO=0xAndersen/witness-log
  ASSET=witness-log-$VER-$ARCH-unknown-linux-gnu.tar.gz
  curl -fsSLO "https://github.com/$REPO/releases/download/$VER/$ASSET"
  curl -fsSLO "https://github.com/$REPO/releases/download/$VER/SHA256SUMS"
  # The commit the release tag points to (an annotated tag's ^{} line, else the tag itself).
  COMMIT=$(git ls-remote "https://github.com/$REPO" "refs/tags/$VER^{}" | cut -f1)
  [ -n "$COMMIT" ] || COMMIT=$(git ls-remote "https://github.com/$REPO" "refs/tags/$VER" | cut -f1)
  # Required: release.yml built SHA256SUMS from that commit on GitHub's runners.
  gh attestation verify SHA256SUMS --repo "$REPO" \
    --signer-workflow "$REPO/.github/workflows/release.yml" \
    --source-digest "$COMMIT" --deny-self-hosted-runners
  # SHA256SUMS lists every asset; --ignore-missing checks the one downloaded.
  sha256sum --ignore-missing -c SHA256SUMS
  tar xzf "$ASSET" ./witness-log      # the archive is flat: ./witness-log, LICENSE, README.md
  sudo install -m 0755 ./witness-log /usr/local/bin/witness-log
  test "$(witness-log --version)" = "witness-log ${VER#v}"
) && echo "witness-log $VER verified and installed"
```

No GitHub login on this machine: releases from v0.7.3 on carry the same
attestation as a Sigstore bundle. Inside the block, replace the
`gh attestation verify` command with these lines (`pip install sigstore`
first; SECURITY.md has the cosign equivalent):

```sh
  curl -fsSLO "https://github.com/$REPO/releases/download/$VER/witness-log-$VER.sigstore.json"
  python3 -m sigstore verify github --bundle "witness-log-$VER.sigstore.json" \
    --cert-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/heads/main" \
    --repository "$REPO" --sha "$COMMIT" SHA256SUMS
```

(Or build it: `cargo install --locked --git https://github.com/0xAndersen/witness-log --tag $VER witness-log-cli`.)

## 2. Initialise with your real organisation

```sh
sudo useradd --system --home /var/lib/witness-log --shell /usr/sbin/nologin witness-log
sudo install -d -o witness-log -g witness-log -m 0700 /var/lib/witness-log
HOST=witness.yourdomain.example        # the DNS name you will point at this machine
sudo -u witness-log witness-log witness init /var/lib/witness-log/w1 \
    --name $HOST/w1 \
    --org "Your Organisation" \
    --url https://$HOST \
    --compute oracle-cloud
```

Save what it prints: the JSON **directory entry** and the **vkey**. The
`--org` value is how verifiers tell operators apart. Use the name of the
organisation (or person) that controls this machine; never leave it out,
and use exactly one spelling: the registry compares the file against what
`GET /` serves byte for byte, and `--url` must be `https://` for a
registry entry.

## 3. Run it under systemd

The unit file is fetched at the release tag, not a branch, and must have
the SHA-256 below (the same pin `cloud-init.yaml` uses; CI keeps the two
equal). `sha256sum -c` failing means the file is not the released unit:
stop.

```sh
UNIT_SHA256=76fb303c1656ccdd11254cfdfdedcf94037c633f1ce6014ea707060284f95073
curl -fsSL -o witness-log-witness.service \
  "https://raw.githubusercontent.com/0xAndersen/witness-log/$VER/deploy/witness/witness-log-witness.service" \
  && echo "$UNIT_SHA256  witness-log-witness.service" | sha256sum -c - \
  && sudo install -m 0644 witness-log-witness.service /etc/systemd/system/witness-log-witness.service \
  && sudo systemctl daemon-reload \
  && sudo systemctl enable --now witness-log-witness
curl -s http://127.0.0.1:7380/health      # -> ok
```

The unit listens on `127.0.0.1:7380` and expects a TLS proxy in front.

## 4. Put TLS in front

Caddy's package: on Ubuntu 24.04 and Debian 12 it comes from the
distribution (`apt-get install caddy`). Ubuntu 22.04 has no `caddy`
package: add Caddy's own signed apt repository as
[caddyserver.com/docs/install](https://caddyserver.com/docs/install#debian-ubuntu-raspbian)
describes, or use `cloud-init.yaml`'s pinned download. Any other reverse
proxy works too.

Add a site block for `$HOST`; never replace a Caddyfile that is already
there. If `/etc/caddy/Caddyfile` already has a block for `$HOST`, or
something other than Caddy serves ports 80/443, stop and ask the human.

```sh
sudo apt-get install -y caddy
if grep -qF "$HOST" /etc/caddy/Caddyfile; then
  echo "STOP: /etc/caddy/Caddyfile already mentions $HOST; ask the human"
else
  sudo cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-witness-log &&   # what was there, kept
  printf '\n%s {\n    reverse_proxy 127.0.0.1:7380\n}\n' "$HOST" | sudo tee -a /etc/caddy/Caddyfile &&
  sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile &&
  sudo systemctl reload caddy
fi
curl -s https://$HOST/ | head -c 300      # the witness's GET /, over TLS
```

Point the DNS A/AAAA record of `$HOST` at the machine first; Caddy obtains
the certificate itself. Open ports 80 and 443 in the provider firewall.

## 5. Back it up as one unit

`/var/lib/witness-log/w1` is the whole witness: `witness.key`,
`witness.json` and `logs/`. Snapshot the directory, never the key alone
(OPERATORS.md §3 explains why a key without its memory is dangerous).
Make the snapshot with `tar` into a file, never by reading files:

```sh
sudo systemctl stop witness-log-witness    # key and logs/ at one moment
BACKUP=/root/witness-log-w1-$(date -u +%Y%m%dT%H%MZ).tar.gz
sudo tar -C /var/lib/witness-log -czf "$BACKUP" w1 && sudo chmod 0600 "$BACKUP"
sudo systemctl start witness-log-witness
echo "backup written to $BACKUP"
```

Tell the human the path and that they must move the file off the
machine themselves. Do not open, list, print, encode or upload the
archive (rule 1).

## 6. Register

Register as soon as `https://$HOST/` answers; the seven days of uptime in
`GOVERNANCE.md` (founding operators) are counted after registration, on
the status page. An outside operator cannot push to this repository: the
pull request comes from a fork under the operator's own GitHub account
(`gh repo fork --clone` makes it, clones it as `origin` and adds this
repository as `upstream`). The entry
file is named after the witness's key name, with every character other
than letters, digits, `.`, `_` and `-` turned into `-`
(`witness.example.org/w1` → `witness.example.org-w1.json`), the same name
the `register-witness` workflow writes.

```sh
gh repo fork 0xAndersen/witness-log --clone && cd witness-log   # your fork as origin, this repository as upstream
curl -fsS https://$HOST/ | jq .directory_entry > entry.json
F=registry/witnesses/$(jq -r '.name | gsub("[^A-Za-z0-9._-]"; "-") | gsub("-+"; "-") | ltrimstr("-") | rtrimstr("-")' entry.json).json
mv entry.json "$F"
python3 registry/validate.py          # the file, and that https://$HOST serves the same key and operator_org
git switch -c "register-$(basename "$F" .json)" && git add "$F"
git commit -m "registry: $(jq -r .operator_org "$F") witness $(jq -r .name "$F")" && git push -u origin HEAD
gh pr create --repo 0xAndersen/witness-log --fill          # or open the PR in the browser
```

`python3 registry/validate.py` (above, without `--offline`) checks the
entry and cross-checks the key and the `operator_org` label against what
your URL serves. CI on the pull request checks only the file itself
(`--offline`) and never contacts your witness; the maintainer runs the
live cross-check (`--require-live`) before merging. The label in the
file must equal the served one exactly, including case. A pull request
that adds an entry must not change anything else under `registry/`.

## 7. Prove it works from outside

The probe uses the Python package of the same release, installed in its
own virtual environment. The host name reaches Python through the
environment, so the quoted heredoc stays literal.

```sh
witness-log witness info https://$HOST
python3 -m venv /tmp/wl-probe && /tmp/wl-probe/bin/pip install -q "witness-log==${VER#v}"
WITNESS_HOST=$HOST /tmp/wl-probe/bin/python - <<'EOF'
import os, urllib.request
import witness_log as wl
host = os.environ["WITNESS_HOST"]
log = wl.open("probe.jsonl"); log.append_intent(b"hello witness")
body = log.add_checkpoint_body(0)
req = urllib.request.Request(f"https://{host}/add-checkpoint", data=body.encode(), method="POST")
print(urllib.request.urlopen(req).read().decode())   # a cosignature line
EOF
```

The same with the CLI alone, against a directory that holds only this
witness. `witness submit` needs `--min 1` here: its default minimum is
max(2, N/2+1) cosignatures for a directory of N witnesses, which one
witness can never meet, so it would fail closed.

```sh
curl -fsS https://$HOST/ | jq '{witnesses: [.directory_entry]}' > one-witness.json
witness-log witness submit probe.jsonl --directory one-witness.json --out probe-dossier.json --min 1
```

## Running more than one

`fleet.py init <root> --count N ...` and `fleet.py serve <root>` run N
witnesses on one host, or use the `witness-log-witness@.service` template.
They are all one operator; the gain is availability and capacity. The
network gains independence only when someone else does steps 0–6.
