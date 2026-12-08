# Browser verifier

A single static page that verifies a witness-log dossier offline. Drop a
`dossier.json` and, optionally, the `trusted.json` directory you trust; the
page prints the verdict, the exit code the CLI would return, the checkpoint,
every receipt with its status, the leaf table, and the full JSON report.
It also checks a disclosure (payload + salt against a leaf) and binds two
dossiers. Nothing is sent anywhere after the page loads.

Two engines implement the same calls:

- `pkg/` — the Rust verifier compiled with `wasm-bindgen` (`build.sh`, primary)
- `pkg-go/` — the Go verifier compiled with `GOOS=js GOARCH=wasm` (`build-go.sh`)

The page loads one of them, whichever is present, Rust first
(`?engine=go` picks Go); it does not run both and compare them. Both are
built from the same spec and tested against the same corpus, so a reader
who distrusts one toolchain can rebuild the other.

```sh
sh web/build.sh          # needs wasm32 target + wasm-bindgen-cli 0.2.129
sh web/build-go.sh       # needs Go only
python3 -m http.server -d web 8000
python3 web/test/test_page.py   # Playwright: every verdict, bind, hostile files
node --test web/test/*.test.mjs # the rendering, without a browser or an engine
```

## Content-Security-Policy

The policy is a `<meta>` tag in `index.html`, because GitHub Pages cannot
send response headers. It allows scripts, styles and the wasm module from
the page's own origin only, and it enforces Trusted Types: every HTML
string goes through the one policy in `verify.js`, which writes text from
a file escaped and in its own bidi isolate. A meta tag cannot set
`frame-ancestors` (browsers ignore it there), so the published page can be
framed by another site. If you host it yourself, send
`Content-Security-Policy: frame-ancestors 'none'` as a header.

`.github/workflows/pages.yml` builds both engines and deploys this folder to
GitHub Pages on every push to `main` that touches the verifier.
