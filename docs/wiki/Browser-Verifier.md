# Browser verifier

`web/` is a static page that verifies a dossier without installing anything:
drop `dossier.json` and the `trusted.json` you trust, read the verdict. It
runs one engine: the Rust verifier compiled to WebAssembly, or the Go
verifier compiled the same way when only that one is built (`?engine=go`
picks it). It does not run both and compare them. After the page loads, no
network request is made; your dossier never leaves the browser tab.

It is deployed to GitHub Pages from `main` by `.github/workflows/pages.yml`
(the URL appears on the repository page once the first deploy has run), or
run it locally:

```sh
sh web/build-go.sh                   # Go toolchain only
python3 -m http.server -d web 8000   # open http://localhost:8000
```

Optional inputs, the same as `witness-log verify`'s: the expected identity
key (`--identity`), the quorum fraction or a minimum receipt count, known
heads (`--known-head`), and **who operates this log** (`--subject-org`). Fill
in the last one with the operator's name as it appears in the directory: its
own witnesses then still count as receipts but never as independent
operators, so an organisation cannot vouch for its own agent. Left empty, it
changes nothing.

The page does not take revocations or witness equivocation evidence that
you hold separately (`--revocations`, `--evidence`). If you have any, run
`witness-log verify` with them: either can turn the page's verdict into
INVALID or DIVERGED.

What the page shows:

- the verdict and the exit code `witness-log verify` would return, with
  what that verdict does and does not prove
- the checkpoint (tree size, root, signer) and every receipt with its status
  and operator, so you can see whether the two-operator rule was met
- the leaf table (type, timestamp, payload hash, redactions, handoffs,
  authorization events, anchors)
- the full JSON report: the `report` object of `witness-log verify --json`
  (the CLI wraps it with the verdict, exit code and inputs; a number too
  large for JavaScript is shown as a string)
- a disclosure check: paste a payload and salt for one leaf, see whether
  they reproduce its `payload_hash` (SPEC §8). Under an INVALID verdict a
  match shows only what the file says, not what the log committed to
- bind: drop a second dossier to check a handoff or authorization binding

The same inputs give the same verdict in the CLI, the Python package, the
Node package, the Go module and this page; the corpus in `corpus/` is what
keeps them in agreement.
