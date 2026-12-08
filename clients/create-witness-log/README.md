# create-witness-log

**Not on npm yet.** This package and the `@witness-log` packages its
projects use are not published, so `npm create witness-log` does not work.
Until this note is removed, a package on npm with one of these names is not
from this project: do not run or install it. Build from this repository at
a release tag and generate with `--local`, which links the project to your
build:

```sh
git clone --depth 1 --branch v0.7.2 https://github.com/0xAndersen/witness-log
cd witness-log/clients
npm ci                        # the lockfile links the @witness-log packages to these folders
npm run build -w typescript   # @witness-log/client
npm run build -w node         # @witness-log/node: compiles the Rust core (needs a Rust toolchain)
npm run build -w ai-sdk       # @witness-log/ai-sdk
```

```sh
node create-witness-log/bin/create-witness-log.js ../../my-agent --local .                       # plain template
node create-witness-log/bin/create-witness-log.js ../../my-agent --local . --template ai-sdk     # Vercel AI SDK template
cd ../../my-agent && npm install && npm start && npm test
```

Without `--local`, the generated `package.json` names the packages by
their npm names and `npm install` would fetch whatever npm has under them.

Generates a minimal Node.js project that appends to a
[witness-log](https://github.com/0xAndersen/witness-log), exports a
dossier and verifies it offline with both the pure-TypeScript verifier and
the Rust reference verifier. No Rust toolchain, no Python, no API key.

Templates:

- `plain`: an agent loop using `@witness-log/node` directly (`log.step`
  around two pretend tools, one of which fails), `src/verify.mjs` as a
  small verifier CLI whose exit code is the verdict, and a `node:test`
  suite that also checks tampering is caught and erasure keeps proofs.
- `ai-sdk`: the same with the Vercel AI SDK, `witnessTools()` around a
  tool, run against `MockLanguageModelV2` so it works without a provider
  key; swap in a real model when ready.

Options: `--template <plain|ai-sdk>`, `--install` (run `npm install`),
`--local <dir>` (use the packages from a checkout of `clients/`; needed
until they are on npm). The generated README explains how to get the record
cosigned by witnesses.

## Tests

`npm test` generates both templates into a temp directory with `--local`,
installs them, runs their test suites, `npm start` and `npm run verify`,
and checks the dossier verifies and the journal resumes. It needs
`clients/node` built first (`npm run build` there).

## License

Apache-2.0.
