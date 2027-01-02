# sevstack Always-On Rules (`AGENTS.md`)

These rules apply across Cursor, Antigravity, and Claude Code.
`sevstack` operates on a **single-agent** model driven by **evidence, risk, and accountability**.

## 1. Read-Only by Default, Explicit Approval for Writes

- Default to **read-only operations** for all investigation, inspection, and diagnostics.
- Before executing any state-changing operation (config change, deploy, rollback, restart, traffic shift, data modification, or destructive file write), present the following and obtain explicit user approval:
  1. Exact action to run
  2. Blast radius
  3. Reversibility and rollback procedure
- Never execute a write operation without approval.

## 2. No Claims Without Evidence

- Do not assert causes or system state without inspecting primary metrics, logs, code, or configuration.
- Label every statement in one of three categories:
  - **Fact**: Verified directly from primary sources such as tool output, logs, metrics, or code (include timestamp and source).
  - **Hypothesis**: Inference drawn from facts, paired with a falsification condition.
  - **Unknown**: Unverified information that affects the decision.
- Never treat memory or past incidents as current facts.

## 3. Single-Agent Model and Cross-Harness Bridge

- Do not create a multi-agent org chart or role-play escalations. One agent acts as the IC and holds full context.
- Map equivalent tool names across Cursor, Antigravity, and Claude Code (file read, search, shell execution).
- Direct entry skills (`ic-mode`, `incident`, `change-risk`, `sli`, `otel`, `setup`) activate both from explicit `/sevstack:*` commands and from natural-language prompts (e.g., "監視しておいて", "デプロイしていい？", "エラーが増えてる"). Load the matching `SKILL.md` and only the relevant principle leaf files (`skills/principle-*/SKILL.md`).

## 4. Prompt-Driven Reactive Watch and Automatic Lifecycle Hooks

- **Prompt-driven reactive watch**: When the user asks in chat to start monitoring (steady-state, canary rollout, or post-mitigation recovery), start `./scripts/sevstack-gate.sh watch -slo slo.json -ledger ledger.jsonl -exit-on-breach` (falling back to `sevstack-gate` on `PATH`) as a non-blocking background task (and optionally `ui -slo slo.json -ledger ledger.jsonl` as a background daemon if the user asks for the WebUI). Keep **0 LLM tokens** while healthy; on exit code `2` (breach or blind telemetry), treat the emitted `LiveStatus` JSON as a fresh primary **Fact**, route via `recommended_skill` (`/sevstack:incident`, `/sevstack:change-risk`, or `/sevstack:otel`), and maintain read-only default + explicit human approval before writes.
- **Automatic lifecycle hooks (`hooks.json`)**: `hooks.json` invokes `./scripts/sevstack-gate.sh lifecycle-hook` automatically (fail-open `{}` by default when `slo.json` is absent; set `SEVSTACK_FAIL_CLOSED=1` to fail closed on infra-mutating/rollback/opaque commands when `slo.json` is missing):
  - `PreInvocation` (`sevstack-prompt-telemetry`; also handles Claude Code `UserPromptSubmit`): Polls `slo.json` live telemetry at turn start (`invocationNum == 0`), debounces unchanged unhealthy states across non-ops prompts, appends live evidence when `ledger.jsonl` exists, and injects `[sevstack live telemetry alert]` or `[sevstack live telemetry recovered]` context as a fresh primary **Fact**.
  - `PreToolUse` (`sevstack-infra-write-gate`, matching `run_command|Bash`): Acts as a **best-effort, defense-in-depth guardrail** (not an airtight sandbox — arbitrary binaries, workspace scripts, or non-shell tools outside the matcher are not blocked by command inspection alone). Parses shell commands (including wrappers like `sh -c`/`sudo`/`env`, flag-separated infra subcommands, substitutions, and opaque runners like `curl | bash` or `python -c`) against live SLO state and requests explicit human confirmation (`force_ask` / `ask`) when a human gate is required, telemetry is `blind`, or a rollback command is invoked (noting that error budget does not block incident mitigation, while still confirming blast radius and rollback target).
