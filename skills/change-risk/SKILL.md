---
name: change-risk
description: Direct entry for change-risk assessment and Error Budget-coupled release gating. Use for /sevstack:change-risk.
disable-model-invocation: true
---

# /sevstack:change-risk

Direct entry for pre-change risk review and error-budget-coupled gating.

1. Apply the non-negotiables and autonomy boundaries from `../ic-mode/SKILL.md`.
2. Load `../ic-mode/playbooks/change-risk.md` and inspect the change diff, `slo.json`, remaining error budget, burn rate, blast radius, and reversibility.
3. If `sevstack-gate` is available, run it and include its output as a primary **Fact**.
4. Present a clear **Proceed / Proceed with Guardrails / Hold** decision with Fact, Hypothesis, and Unknown separated.
