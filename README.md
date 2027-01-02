# sevstack

Evidence-, risk-, and accountability-driven SRE plugin with a minimal Go control plane.

## Install

Give this to your agent:

```text
Install sevstack and set up this project. Follow the instructions at
https://raw.githubusercontent.com/komisan19/sevstack/main/INSTALL.md
```

Or follow [INSTALL.md](./INSTALL.md) to set up manually.

## Commands & Natural-Language Activation

Every direct entry skill activates both from `/sevstack:*` commands and naturally from chat prompts (e.g., `"監視しておいて"`, `"デプロイしていい？"`, `"エラーが増えてる"`):

- `/sevstack:ic-mode` — single entry point (prompt-driven monitoring & routing to incident, change-risk, sli, or otel)
- `/sevstack:sli` — design CUJ -> SLI -> SLO -> `slo.json` grounded in `./docs` specs
- `/sevstack:otel` — CUJ/SLI-driven OpenTelemetry design, Collector/alerting, and spec-vs-runtime drift checks
- `/sevstack:incident` — incident triage & mitigation (reversibility × blast radius)
- `/sevstack:change-risk` — pre-change risk review (live error budget & burn rate gated)
- `/sevstack:setup` — initialize workspace configuration and verify `sevstack-gate` / `hooks.json`

## Prompt-Driven Real-Time Monitoring (`sevstack-gate`)

Continuous monitoring runs deterministically in Go (**0 LLM tokens while healthy**) using the `telemetry` queries in `slo.json`, and can be started directly from chat prompts without manual terminal commands:

- **Reactive background watch**: Ask the agent to watch or monitor your service (steady-state, canary, or post-mitigation). The agent starts `./scripts/sevstack-gate.sh watch -slo slo.json -ledger ledger.jsonl -exit-on-breach` (falling back to `sevstack-gate` on `PATH`) as a background task. On SLO breach or blind telemetry, it records transition evidence, prints the `LiveStatus` JSON, and exits with code `2`, automatically waking the agent to route read-only first to `/sevstack:incident`, `/sevstack:change-risk`, or `/sevstack:otel`.
- **Read-only live WebUI**: Ask the agent to open the monitoring dashboard to launch `ui -slo slo.json -ledger ledger.jsonl` as a background daemon (`http://127.0.0.1:8080` by default).

```bash
# Continuous reactive poller (exits with code 2 when an agent skill is needed)
./scripts/sevstack-gate.sh watch -slo slo.json -ledger ledger.jsonl -exit-on-breach

# Real-time SLO monitor + read-only audit timeline WebUI
./scripts/sevstack-gate.sh ui -slo slo.json -ledger ledger.jsonl
```

## Automatic Lifecycle Hooks (`hooks.json`) & Security Boundary

`hooks.json` runs `./scripts/sevstack-gate.sh lifecycle-hook` automatically (auto-building `sevstack-gate` on first use):

- **`PreInvocation` (`sevstack-prompt-telemetry`)**: Polls live telemetry from `slo.json` at turn start (`invocationNum == 0`; also supports Claude Code `UserPromptSubmit`), debounces repeated unhealthy states on unrelated prompts, logs live evidence to `ledger.jsonl` if present, and injects `[sevstack live telemetry alert]` / `[sevstack live telemetry recovered]` context as a primary **Fact**.
- **`PreToolUse` (`sevstack-infra-write-gate`, matcher `run_command|Bash`)**: Parses shell commands (compound lists, pipelines, subshells/substitutions, wrappers such as `sh -c`/`bash -lc`/`sudo`/`env`/`xargs`, flag-separated infra subcommands like `kubectl -n prod apply` or `terraform -chdir=infra apply`, and opaque/evasive patterns like `curl ... | bash` or `python3 -c`) against live SLO status and requests explicit human confirmation (`force_ask` / `ask`) whenever a human gate is required, telemetry is `blind`, or a rollback command is detected.

> **Security boundary**: `PreToolUse` hooks are a **best-effort, defense-in-depth guardrail**, not an airtight OS/network sandbox. Arbitrary compiled binaries, workspace scripts, or non-shell tools outside the `run_command|Bash` matcher are not blocked by command inspection alone; combine hooks with least-privilege RBAC/credentials and environment isolation for hard enforcement.
>
> **Fail-open vs. fail-closed (`SEVSTACK_FAIL_CLOSED`)**: By default, `lifecycle-hook` fails open with `{}` when `slo.json` is absent so workspaces without SLO config are unaffected. Set `SEVSTACK_FAIL_CLOSED=1` (or `true`) to fail closed (`force_ask` / `ask`) on infra-mutating, rollback, or opaque shell commands whenever `slo.json` is missing or unreadable.

## Deterministic Operational Graph (`sevstack-gate graph`)

`sevstack` treats `ledger.jsonl` as the **sole source of truth** and derives a pure, deterministic operational graph (`graph_version: 1`) on demand—preserving the single-agent architecture with **no graph database** and **no code-graph reimplementation** (external code-graph or analysis tools are consumed as primary evidence rather than rebuilt inside `sevstack`).

### CLI Usage & Exit Codes

```bash
# Summary-first view (health status + all findings at the top)
./scripts/sevstack-gate.sh graph -ledger ledger.jsonl -summary

# Full deterministic JSON or NDJSON projection (optional -pack, -slo, -approvers)
./scripts/sevstack-gate.sh graph -ledger ledger.jsonl -pack context-pack.json -slo slo.json -format json
./scripts/sevstack-gate.sh graph -ledger ledger.jsonl -format ndjson

# Bounded subgraph query around a namespaced node (defaults: -depth 2 -max-nodes 50 -max-edges 100)
./scripts/sevstack-gate.sh graph -ledger ledger.jsonl -query claim:c1 -depth 2 -max-nodes 50 -max-edges 100
```

- **Flags**: `-ledger` (default `ledger.jsonl`), `-pack`, `-slo`, `-approvers`, `-format` (`json` | `ndjson`, default `json`), `-summary`, `-query <node_id>`, `-depth` (default `2`), `-max-nodes` (default `50`), `-max-edges` (default `100`).
- **Exit codes**: `0` on success; `1` on error (invalid format, missing/unreadable input, or unknown `-query` node ID).

### Schema (`graph_version: 1`), Node Kinds & Fixed Edge Directions

All nodes, edges, conflicts, and cycles are deterministically sorted so identical inputs produce byte-identical JSON and NDJSON (`record_type`: `meta`, `node`, `edge`, `conflict`, `cycle`).

- **Namespaced Node IDs (`<kind>:<id>`)**:
  - `claim:<id>` (`claim_type`, `statement`, `superseded`, `missing`, `conflicted`, optional `supersedes_id`)
  - `evidence:<id>` (`source`, `method`, `fresh`, `ttl_seconds`, `missing`, `conflicted`)
  - `gate:<id>` (`status`, `action`, `approver`, `actor_kind`, `signed`, `identity_verified`, `self_reported`, `conflicted`, optional `approver_key_id`)
  - `action:<action>` (derived from gate decisions)
  - `actor:<id>` (`kind`: `human`/`agent`/`system`/`unknown`, `self_reported`, `identity_verified`)
  - `service:<name>`, `slo:<service>` (emitted only when `ContextPack` or `SLO` provides service/SLO metadata)
- **Fixed Edge Directions**:
  - `supports`: `evidence:<id>` -> `claim:<id>`
  - `decided_by`: `gate:<id>` -> `actor:<id>`
  - `approves`: `gate:<id>` -> `action:<action>` (when gate `status == "approved"`)
  - `rejects`: `gate:<id>` -> `action:<action>` (when gate `status == "rejected"`)
  - `supersedes`: `claim:<new>` -> `claim:<old>` (when `supersedes_id` is set)
  - `about`: `claim:<id>` -> `service:<name>`
  - `affects`: `action:<action>` -> `service:<name>`
  - `collected_from`: `evidence:<id>` -> `service:<name>`
- **Backward-Compatible Optional Ledger Fields**:
  - `LedgerEntry` supports optional `actor_id` and `actor_kind` (`human` | `agent` | `system`); `GateDecision` supports optional `actor_id` (and requires human-only `actor_kind`); `Claim` supports optional `supersedes_id` (self-supersede rejected).
  - Pure legacy unchained `ledger.jsonl` files (without `hash`/`prev_hash` or optional fields) remain readable by `LoadCaseState`, `sevstack-gate graph`, and `verify-close`, while `verify-ledger`, `hook`, and hash-chained ledgers strictly verify every SHA-256 chain link.

## Cryptographic Human-Only Gates, Tamper-Evident Ledger & `verify-close`

`sevstack-gate` backs incident and change-risk approvals with cryptographic human identity separation, tamper-evident audit logging, and graph-based close verification (Go standard library only):

- **Human-only Ed25519 gate approvals (`approvers.json`)**: Generate human approver keys with `sevstack-gate keygen`, sign gate approvals with `sevstack-gate gate -sign-key ...`, and verify them against a trusted `approvers.json` registry (`role: "human"`). Gate decisions with `actor_kind != "human"` are rejected, and `SEVSTACK_AGENT` blocks agent processes from generating keys or recording/appending gate entries.
- **SHA-256 hash-chained `ledger.jsonl`**: Every appended entry carries monotonic `seq`, `prev_hash`, and `hash`, plus ledger-tip binding on signed gates. `verify-ledger` and `LoadCaseState` detect payload modification, line deletion, reordering, and duplicate Evidence/Claim/Gate IDs.
- **8 Graph-Based `verify-close` Invariants**:
  1. **Non-vacuous close**: `0` claims -> violation.
  2. **Fact evidence**: every `fact` claim must have a `supports` edge from existing evidence.
  3. **Fresh recovery evidence**: every active `recovery` claim must have a `supports` edge from fresh (within TTL) evidence.
  4. **Falsifiable hypotheses**: every `hypothesis` claim must include a `falsification_condition`.
  5. **Human gate alignment**: when a human gate is required, an approved human gate must exist and no action's latest gate may be rejected/pending (with Ed25519 signature verification when `-approvers` / `-require-signed-gates` is provided).
  6. **No dangling references**: `missing: true` evidence or superseded-claim references -> violation.
  7. **No duplicate ID conflicts**: duplicate `evidence`, `claim`, or `gate` IDs are preserved as conflicts (never overwritten last-write-wins) -> violation.
  8. **Acyclic, clean supersession**: any `supersedes` cycle or superseded-claim dependency (such as forking onto or citing an already-superseded claim) -> violation.

```bash
# 1. Generate a human approver Ed25519 keypair and register the public key
./scripts/sevstack-gate.sh keygen -id alice-sre -name "Alice" -private-out ~/.sevstack/alice.key.json -approvers-out approvers.json

# 2. Record a cryptographically signed human gate approval bound to the current ledger tip
./scripts/sevstack-gate.sh gate -ledger ledger.jsonl -id gate-01 -action rollout-prod \
  -blast-radius medium -reversibility reversible -error-budget 45 \
  -rationale "Canary error rate is 0.02% over 15m and rollback manifest is verified." \
  -approver alice -sign-key ~/.sevstack/alice.key.json

# 3. Verify ledger hash-chain integrity, signed human gates, close invariants, and pre-tool hook authorization
./scripts/sevstack-gate.sh verify-ledger -ledger ledger.jsonl -approvers approvers.json -require-signed-gates
./scripts/sevstack-gate.sh verify-close -ledger ledger.jsonl -approvers approvers.json -require-signed-gates
./scripts/sevstack-gate.sh hook -tool Bash -command "kubectl -n prod apply -f deploy.yaml" \
  -read-only=true -gate-id gate-01 -ledger ledger.jsonl -approvers approvers.json -require-signed-gate
```

## Formal Verification (Quint + SDD Conformance Testing)

`sevstack` pairs an executable **Quint** (TLA+ family) formal specification with **Spec-Driven Development (SDD)** conformance testing directly against the Go control plane—providing SRE-friendly state-machine verification without theorem-prover proof overhead. See [docs/formal-verification.md](./docs/formal-verification.md) for the design rationale and invariants.

- **Formal spec & golden trace**: [spec/sevstack.qnt](./spec/sevstack.qnt) (Quint `v0.35.1`) and [spec/traces/sevstack_golden.itf.json](./spec/traces/sevstack_golden.itf.json)
- **Go SDD conformance & model-based tests**: [internal/gate/spec_conformance_test.go](./internal/gate/spec_conformance_test.go) (stdlib-only; always runs inside `go test -race ./...`)
- **Verification runner**: `./scripts/verify-spec.sh` (pass `--require-quint` in CI)

```bash
# Run all Go + Quint conformance checks
./scripts/verify-spec.sh

# Or invoke Quint (@informalsystems/quint@0.35.1) and Go ITF trace replay directly
quint typecheck spec/sevstack.qnt
quint test spec/sevstack.qnt
quint run --max-samples=200 --invariant=safetyInv spec/sevstack.qnt
SEVSTACK_ITF_TRACE=spec/traces/sevstack_golden.itf.json go test -race -v -run TestSpec ./internal/gate
```

## Continuous Integration

GitHub Actions ([.github/workflows/ci.yml](./.github/workflows/ci.yml)) runs two verification jobs on every push to `main` and every pull request:

- **`go-verify`**: `gofmt` formatting check, `go vet ./...`, `go test -race -count=1 -v ./...` (including the `eval` suite and Go SDD model-based/conformance tests), and `go build ./...`.
- **`formal-spec`**: Pins `@informalsystems/quint@0.35.1`, runs `quint typecheck`, `quint test`, `quint run --max-samples=200 --invariant=safetyInv`, generates a fresh ITF execution trace, and replays it against the real Go implementation via `TestSpec`.

## Known Limitations

- **Self-reported identity without cryptographic signing**: Unless Ed25519 key signing (`-sign-key`) and a trusted `approvers.json` registry (`-approvers` / `-require-signed-gates`) are configured, `approver`, `actor_id`, and `actor_kind` are self-reported strings (`self_reported: true`, `identity_verified: false` in graph output) rather than cryptographically verified identities.
- **PreToolUse hooks are best-effort defense-in-depth**: Shell command inspection in `PreToolUse` is not an airtight OS/network sandbox—arbitrary binaries, workspace scripts, or non-shell tools outside the `run_command|Bash` matcher are not blocked by command parsing alone. By default, `lifecycle-hook` fails open with `{}` when `slo.json` is absent unless `SEVSTACK_FAIL_CLOSED=1` (or `true`) is set.
- **No graph UI visualization**: Visual graph rendering is intentionally out of scope; `sevstack-gate graph` focuses on deterministic summary-first CLI output and bounded subgraph queries.
