# Agent Audit Packet

Most teams say their AI systems are auditable. Very few can hand you a folder
that proves it.

This is that folder: the evidence bundle a governed agent system should be able
to produce for **one single correlated decision**. Everything inside hangs off
one correlation ID, the way it would in production. It is a worked example,
not a product. The point is the diff between this and what your system can
produce today.

```text
packet/corr-500bdcb7dacac332/
├── decision_traces.jsonl        what the gateway decided, and under which policy
├── evidence.jsonl               what the worker then did, bound to that decision
├── policy/
│   ├── decision.rego            the policy the decision was evaluated against
│   └── metadata.json            bundle version and hash
├── schemas/
│   ├── decision_trace.avsc      versioned contract for the trace
│   ├── evidence.avsc            versioned contract for evidence
│   └── SHA256SUMS               integrity hashes for both
├── observability/
│   └── pointers.json            correlation, trace, and span ids into the tracing backend
└── supplychain/
    ├── README.md                the export step's own note; it claims more than the folder holds
    ├── cosign.pub               a cosign public key; the packet carries no signature
    └── sbom_out/                SPDX bills of materials for both services
```

## Read it in this order

1. **`decision_traces.jsonl`** is the spine. One line per governed decision. The
   sample records an agent (`mcp-client`, role `developer`) requesting `deploy`
   of `backend` to `dev` with `tests_passed = "true"`. The policy engine
   returned `allow` with the rationale `ALLOW_DEPLOY_DEV`, and the trace names
   the exact policy bundle by hash.
2. **`policy/decision.rego`** is the rule that produced that answer. Default
   deny. Dev deploys need passing tests; prod deploys need an explicit human
   approval. `metadata.json` carries the bundle hash the trace cites, and the
   verifier hashes the policy file against it, so the policy shipped here is
   the policy the trace names. The hash covers that one file.
3. **`evidence.jsonl`** closes the loop. The worker records that the allowed
   action executed, with the same correlation and trace ids, the same action,
   and the decision it was acting under. A decision with no evidence is an
   action that may never have happened; evidence with no decision is an action
   nobody authorized.
4. **`schemas/`** are the contracts for the two record types. Hash-summed
   and deliberately minimal; each record carries the `schema_version` it was
   written under. Steal them.
5. **`observability/pointers.json`** is how an operator drops from the packet
   into the tracing backend for the same run. The sample points at a local
   Jaeger; yours would point at wherever your traces live.
6. **`supplychain/`** answers the last question an auditor asks: how do you
   know the binaries that produced this evidence were the binaries you think?
   The packet carries a public key and an SBOM for each service. It carries no
   signature or attestation, and `verify.sh` checks nothing here, so this
   folder shows where the answer would go and does not give it.
   The folder's own `README.md` is as the export step wrote it and claims
   more than that; it is left as exported.

## Verify it

```bash
./verify.sh
```

The script checks that every schema file is listed in `SHA256SUMS` and matches
its recorded hash, that both record files parse and every record matches its
shipped schema, that every trace cites the policy bundle shipped in the packet
and the shipped policy file hashes to it, that every decision is `allow` or
`deny`, that every evidence record closes the loop on an allowed decision with
matching correlation id, trace id and action and a result the schema knows,
that no allowed decision is missing its own
evidence (a record whose result is `skipped` is not evidence that the action
ran, and one whose result is `error` is named on the line), and that the
observability pointer names the trace's correlation, trace and span ids. When
one correlation id carries several decisions, an evidence record is matched to
its own by trace id and action, then by the resource, environment and span id
it names. A packet that ships no policy file gets `not evidenced` on the policy
line, not `ok`, and so does a pointer that leaves out an id. The script checks
no signature: a packet is as trustworthy as where you got it. It needs `bash` and `python3`. CI runs the same script on every push.

Point it at your own packet once you have one:

```bash
./verify.sh path/to/corr-<id>
```

Each check prints one line: `ok`, `FAIL` with its reason, or `not evidenced by
this export` with what is absent. Exit 0 when every check is ok, 1 when a check
failed, 2 when none failed but the packet cannot evidence one.

## Map a session into a packet

If what you have is a cloud coding-agent session rather than a governed
gateway, `map-session.sh` builds the packet from what you kept of it: the
agent's final report, and the result of the audit you ran on its work.

```bash
./map-session.sh path/to/session-files path/to/out
./verify.sh path/to/out/corr-<id>
```

It reads `audit.json` and `RUN_REPORT.md` (or `run_report.md`), and
`prepared.json` and the run log when present, in the form the kestrel engine saves a Claude
cloud session. It prints what it mapped and what such an export cannot
evidence: a session audited after it pushed has no policy decision from before
the action, no time per push and no image digest. `fixtures/` holds two real
sessions; `./selftest.sh` maps both, verifies packets and checks that broken
ones are named failures.

## How the packet is produced

```mermaid
flowchart TD
    Agent["AI agent<br/>via MCP"] --> Gateway["Gateway<br/>OPA policy engine"]
    Gateway --> Trace["Decision trace event"]
    Trace --> Broker(["Stream"])
    Broker --> Worker["Worker action"]
    Worker --> Evidence["Evidence append"]
    Evidence --> OTel["Observability<br/>OpenTelemetry"]
    OTel --> Packet["Audit packet<br/>one correlation id"]
```

An agent requests an action through the Model Context Protocol, passing its
execution attributes. The gateway evaluates the request against the policy
bundle and emits a decision trace naming the bundle by hash. The decision
travels over a stream to the worker, which performs the action and appends an
evidence record bound to the same correlation id. Traces and evidence carry
W3C trace context, so the run is visible end to end in the tracing backend.
An export step gathers the trace, the evidence, the policy bundle, the schemas,
the observability pointers, and the supply-chain files for one
correlation id into the packet you are looking at.

The architecture this comes from is described at
[artemisowl.io/artifacts/decisionops-control-plane](https://artemisowl.io/artifacts/decisionops-control-plane/).
The argument for why trust is policy plus evidence at every boundary is
[artemisowl.io/research/trust-as-policy-and-evidence-across-boundaries](https://artemisowl.io/research/trust-as-policy-and-evidence-across-boundaries/).

## Use it

Diff it against your own system. For each file, ask one question: could we
produce this today, for any decision, on demand? Every no is a line in your
governance backlog.

Ungated and free to reuse internally. Apache-2.0.
