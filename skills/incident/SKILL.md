---
name: incident
description: Direct entry for SRE incident triage, falsification-first investigation, and mitigation guided by reversibility and blast radius. Activate for /sevstack:incident or natural-language prompts reporting errors, outages, latency spikes, or service degradations (e.g. "errors are spiking", "エラーが増えてる", "障害対応").
---

# /sevstack:incident

Direct entry for incident response.

1. Apply the non-negotiables and autonomy boundaries from `../ic-mode/SKILL.md`.
2. Load `../ic-mode/playbooks/incident.md` and follow its decision heuristics for triage, investigation, and mitigation.
3. Do not slow down approval because of error budget status. Prioritize mitigations by **reversibility and blast radius**.
4. Before any write action (rollback, flag flip, restart), state the exact action, blast radius, and rollback plan, and obtain explicit user approval.
