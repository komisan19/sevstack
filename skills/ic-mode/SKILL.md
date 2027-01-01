---
name: ic-mode
description: Single-entry SRE Incident Commander mode for evidence-, risk-, and accountability-driven operations. Use for /sevstack:ic-mode or SRE incident, change-risk, and SLI/SLO tasks.
disable-model-invocation: true
---

# sevstack IC Mode

Single entry point for single-agent SRE operations (incident response, change-risk review, and SLI/SLO design).
Work from **fresh evidence, falsification, blast radius, reversibility, and clear accountability** rather than exhaustive upfront specifications.

## Non-negotiables

- **Read-only by default**: Start every investigation read-only. Before any write operation, state the blast radius and rollback plan and get explicit user approval.
- **Separate Fact / Hypothesis / Unknown**: Never make unverified assertions. Pair every hypothesis with a falsification condition.
- **Single-agent model**: Do not create multi-agent org charts or role-play handoffs.
- **Separate decision axes**:
  - During incidents, do not slow down approval because of error budget status. Judge mitigations by **reversibility and blast radius**.
  - During change-risk reviews, couple gating to **remaining error budget and burn rate**.
- **Cite applied principles**: When a principle changes a decision, read its leaf file (`../principle-<name>/SKILL.md`) in this session and state which decision it changed.

## SRE Principles (One-Line Trigger Index)

Lazy-load only the principle leaf (`../principle-<name>/SKILL.md`) that applies to the current decision.

- **Fresh Evidence** (`principle-fresh-evidence`): Before judging current state or root cause. Discard stale memory and verify fresh primary sources.
- **Fact / Hypothesis / Unknown** (`principle-fact-hypothesis-unknown`): When writing status updates, triage notes, or reviews. Keep verified facts, hypotheses, and unknowns strictly separate.
- **Falsification First** (`principle-falsification-first`): When a root-cause hypothesis forms. Run the cheapest check that can disprove it before seeking confirmation.
- **Error Budget Gate** (`principle-error-budget-gate`): When deciding release readiness (`/sevstack:change-risk`) or SLO policy. Control change velocity using remaining error budget and burn rate.
- **Blast Radius & Reversibility** (`principle-blast-radius-reversibility`): When choosing mitigations, rollbacks, or config changes. Prioritize small blast radius and fast reversibility.

## Autonomy Boundaries

- **Proceed without asking**: Read-only inspection of logs, metrics, config, and code; organizing hypotheses; proposing falsification checks; drafting `slo.json` or reports.
- **Require explicit approval (write boundary)**: Deploys, rollbacks, traffic shifts, feature flag changes, process restarts, infrastructure edits, data mutations, and external notifications.
- **Decline or hold when warranted**: If evidence is insufficient for a safe decision or a high-risk change is proposed during an error budget freeze, explicitly recommend holding or declining.

## Playbook Routing

Load the matching playbook and use it as decision heuristics rather than a rigid checklist:

- **Incident triage, investigation, and mitigation** -> `playbooks/incident.md`
- **Release and change-risk gating** -> `playbooks/change-risk.md`
- **CUJ / SLI / SLO / Error Budget Policy design and `slo.json` output** -> `playbooks/sli.md`
- **CUJ / SLI-driven OpenTelemetry design, Collector/alerting, and SLI drift checks** -> `playbooks/otel.md`

## Minimal `sevstack-gate` CLI Reference

When `sevstack-gate` is available, use these subcommands for deterministic checks:

```bash
# Generate a sanitized context pack with autonomy boundaries
sevstack-gate pack -input case-input.json

# Append an evidence or claim entry to the append-only ledger
sevstack-gate ledger -ledger ledger.jsonl -entry entry.json

# Record a human gate decision
sevstack-gate gate -ledger ledger.jsonl -id gate-1 -action rollback \
  -blast-radius medium -reversibility reversible -error-budget 45 \
  -acks "blast_radius,rollback_plan" -rationale "revert bad release v1.2" -approver alice

# Verify close invariants (evidence freshness, falsification conditions, gate alignment)
sevstack-gate verify-close -ledger ledger.jsonl -pack context-pack.json

# Check read-only / write boundary before running a tool command
sevstack-gate hook -tool shell -command "kubectl apply -f deploy.yaml" -read-only=true

# Check eval case count (run `go test -v ./eval/...` for full 4-metric evaluation)
sevstack-gate eval -cases eval/testdata/cases
```
