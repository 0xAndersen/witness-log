# create-witness-log

```sh
npm create witness-log my-agent                          # plain template
npm create witness-log my-agent -- --template ai-sdk     # Vercel AI SDK template
cd my-agent && npm install && npm start && npm test
```

Generates a minimal Node.js project that appends to a
[witness-log](https://github.com/0xAndersen/witness-log), exports a
dossier and verifies it offline with both the pure-TypeScript verifier and
the Rust reference verifier. No Rust toolchain, no Python, no API key.

Templates:

- `plain`: an agent loop using `@witness-log/node` directly (`log.step`
  around two pretend tools, one of which fails), `src/verify.mjs` as a
  small verifier CLI with `witness-log verify`'s flags and exit codes (the
  verdict; 2 for an unknown flag or a missing value), and a `node:test`
  suite that also checks tampering is caught and erasure keeps proofs.
- `ai-sdk`: the same with the Vercel AI SDK, `witnessTools()` around a
  tool, run against `MockLanguageModelV2` so it works without a provider
  key; swap in a real model when ready.

Options: `--template <plain|ai-sdk>`, `--install` (run `npm install`:
npm's own `npm-cli.js` under the running Node, so no shell and no
`npm.cmd` on Windows), `--local <dir>` (use the packages from a checkout
of `clients/`, for development). The generated `.gitignore` keeps the
journal and its sidecars, seeds, keys and `.env` files out of version
control. The generated README explains how to get the record cosigned by
witnesses.

## Tests

`npm test` generates both templates into a temp directory with `--local`
and `--install`, runs their test suites, `npm start` and `npm run verify`,
and checks the dossier verifies and the journal resumes; it runs
`src/verify.mjs` with each flag (and typos of them) against a dossier two
operators cosigned and checks every exit code. It needs `clients/node`
built first (`npm run build` there).

## License

Apache-2.0.
