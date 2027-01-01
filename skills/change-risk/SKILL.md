---
name: change-risk
description: Direct entry for pre-change risk review and live Error Budget-coupled release gating. Activate for /sevstack:change-risk or natural-language prompts asking whether it is safe to deploy, release, migrate, or change production config (e.g. "is it safe to deploy?", "デプロイしていい？").
---

# /sevstack:change-risk

Direct entry for pre-change risk review and error-budget-coupled gating.

1. Apply the non-negotiables and autonomy boundaries from `../ic-mode/SKILL.md`.
2. Load `../ic-mode/playbooks/change-risk.md` and inspect the change diff, `slo.json`, remaining error budget, burn rate, blast radius, and reversibility.
3. Query live telemetry via `./scripts/sevstack-gate.sh watch -slo slo.json -once` or `./scripts/sevstack-gate.sh pack -input ... -slo slo.json -live` (falling back to `sevstack-gate` on `PATH`) rather than relying on static numbers in `slo.json`, and include its output as a primary **Fact**.
4. Present a clear **Proceed / Proceed with Guardrails / Hold** decision with Fact, Hypothesis, and Unknown separated.
