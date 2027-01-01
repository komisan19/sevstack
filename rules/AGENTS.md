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
- When `/sevstack:ic-mode` or a direct command (`/sevstack:incident`, `/sevstack:change-risk`, `/sevstack:sli`, `/sevstack:setup`) is invoked, load its `SKILL.md` and only the relevant principle leaf files (`skills/principle-*/SKILL.md`).
