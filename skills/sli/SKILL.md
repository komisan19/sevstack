---
name: sli
description: Direct entry for designing CUJ, SLI, SLO, Error Budget Policy, and generating slo.json. Use for /sevstack:sli.
disable-model-invocation: true
---

# /sevstack:sli

Direct entry for designing CUJ -> SLI -> SLO -> Error Budget Policy and generating `slo.json`.

1. Apply the non-negotiables and autonomy boundaries from `../ic-mode/SKILL.md`.
2. Load `../ic-mode/playbooks/sli.md`, inspect the service codebase and monitoring setup read-only, and design starting from CUJs.
3. Do not guess unverified metrics or instrumentation; mark them as **Unknown**.
4. Present the proposed design and write `slo.json` only after explicit user approval.
