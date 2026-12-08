# Witness operator charter

What you take on by running a witness for witness-log logs, what you do
not, and what the project owes you in return. It is one page so you can
hand it to whoever approves the machine.

## What your cosignature says

A cosignature from your witness says one thing:

> At this time, this witness saw a checkpoint (origin, tree size, root
> hash) signed by the log's own key, and it is consistent with every
> earlier checkpoint of that log this witness has cosigned.

It does not say:

- that anything in the log is true, lawful or safe;
- that you endorse the agent, its operator, or anything the agent did;
- who runs the log. With `--open-enrollment`, anyone can enroll a log
  with a key they generated. Without it, your witness cosigns only the
  logs you add with `witness add-log`.

A verifier counts your cosignature towards a verdict only if it chose to
trust your witness in its own directory. Your name on a verification means
"this witness did not see a second history", nothing more.

## What your witness holds

For each log it cosigns: the log's origin line, its public key, and the
latest checkpoint it cosigned. When a log signs two different roots for
one size, the witness also keeps both signed checkpoints as evidence. It
never receives log entries or payloads. The origin line is chosen by the
log's operator and is public; it can contain a name, so treat it as public
data the log published, not as something you collected.

## What you commit to

- **One key, one live state.** Never run two copies of one state
  directory, and never start from an old backup of it. Either one makes
  your key cosign two histories for the same log, which looks exactly like
  a dishonest witness and gets the key removed from directories. If the
  state is lost, retire the key and start a new one.
- **Run a release you verified.** Check the release's checksum and its
  build provenance as [SECURITY.md](https://github.com/0xAndersen/witness-log/blob/main/SECURITY.md)
  describes before you run it.
- **Say so when the key may be exposed.** Open a private report (below)
  and retire the entry. A key that may have leaked cannot be trusted again.

You do not commit to uptime. There is no SLA. To be listed as a founding
operator in [GOVERNANCE.md](https://github.com/0xAndersen/witness-log/blob/main/GOVERNANCE.md#founding-operators),
the witness must be up on the status page for 7 days after registration;
after that, outages are normal life. Verifiers should build directories
with more witnesses than their threshold needs, so one operator being down
does not block WITNESSED.

## What the project commits to

- **Security issues reach you first.** Vulnerabilities in the witness
  server are fixed in private advisories (repository → Security → Report a
  vulnerability) and released before details are public. Watch the
  repository's releases to hear about them.
- **Your listing is yours.** You are listed only with your consent, you can
  retire at any time, and a retired organisation stays listed as retired.
  An entry is removed only for mislabelling or for equivocation, with a
  one-line public note.
- **No surprise load.** The defaults cap logs, connections and enrollment
  rate per client; you can lower every one of them, or turn enrollment off
  and cosign only logs you add yourself.

## What is in it for you

- A witness-log witness is a standard C2SP tlog-witness. It can cosign
  your own project's C2SP checkpoint logs as well (`witness add-log`), so
  one deployment serves both.
- Witnessing is reciprocal by design: operators who run a witness are the
  natural first witnesses for each other's logs. Say in your registry entry
  or your outreach reply if you want the project's help finding witnesses
  for your own log.
- Your organisation is named on the status page and, once eligible, as a
  founding operator.

See [Running a witness](Running-a-Witness) for setup and
[Operator onboarding](Operator-Onboarding) for the registration steps.
