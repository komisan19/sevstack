---
name: principle-error-budget-gate
description: SRE principle coupling change velocity and release gates to remaining Error Budget and burn rate.
---

# Principle: Error Budget Gate

Couple change velocity and release gating (`/sevstack:change-risk`) directly to remaining error budget and burn rate.

## Rules
- When the error budget is healthy, keep normal release velocity.
- When burn rate is elevated or remaining budget is low, require guardrails (canary limits, staged rollout, heightened monitoring).
- When the error budget is exhausted or past the freeze threshold, **Hold** feature changes outside reliability improvements, incident recovery, or urgent security fixes.
- **Critical exception**: Do not block incident mitigations (`/sevstack:incident`) based on error budget status. Judge incident actions by reversibility and blast radius.
