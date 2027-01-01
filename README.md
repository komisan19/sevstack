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

## Automatic Lifecycle Hooks (`hooks.json`)

`hooks.json` runs `./scripts/sevstack-gate.sh lifecycle-hook` automatically (auto-building `sevstack-gate` on first use and failing open with `{}` when `slo.json` is absent):

- **`PreInvocation` (`sevstack-prompt-telemetry`)**: Polls live telemetry from `slo.json` at turn start (`invocationNum == 0`; also supports Claude Code `UserPromptSubmit`), debounces repeated unhealthy states on unrelated prompts, logs live evidence to `ledger.jsonl` if present, and injects `[sevstack live telemetry alert]` / `[sevstack live telemetry recovered]` context as a primary **Fact**.
- **`PreToolUse` (`sevstack-infra-write-gate`, matcher `run_command|Bash`)**: Inspects infra-mutating commands (`kubectl`, `terraform`, `helm`, `systemctl`, `docker`) against live SLO status and enforces explicit human confirmation (`force_ask` / `ask`) whenever a human gate is required, telemetry is `blind`, or a rollback command is executed.
