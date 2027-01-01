---
name: principle-blast-radius-reversibility
description: SRE principle prioritizing small blast radius and fast reversibility when choosing mitigations or changes.
---

# Principle: Blast Radius & Reversibility

When choosing a mitigation or change strategy, prioritize small blast radius and fast, reliable reversibility.

## Rules
- Even before root cause is certain, prefer **high-reversibility, small-blast-radius** mitigations (feature flag off, rollback of the latest deploy, draining a canary).
- Consider **low-reversibility, large-blast-radius** actions (destructive schema changes, data deletion, full-fleet restarts) only when safer options are exhausted, and state what cannot be undone.
- Whenever proposing a write action, present both its blast radius and concrete rollback steps (with expected time to revert) for explicit user approval.
