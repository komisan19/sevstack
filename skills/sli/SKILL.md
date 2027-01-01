---
name: sli
description: Direct entry for designing CUJ, SLI, SLO, Error Budget Policy, and generating slo.json. Use for /sevstack:sli.
disable-model-invocation: true
---

# /sevstack:sli

Direct entry for designing CUJ -> SLI -> SLO -> Error Budget Policy and generating `slo.json`.

1. Apply the non-negotiables and autonomy boundaries from `../ic-mode/SKILL.md`.
2. Load `../ic-mode/playbooks/sli.md`, inspect specifications and docs (`./docs`, `README.md`, design docs, API specs) along with the service codebase and monitoring setup read-only, and design starting from CUJs.
3. When specs or monitoring details are missing or ambiguous, discuss interactively with the user to clarify CUJs, targets, and measurement sources rather than guessing; mark unverified metrics or instrumentation as **Unknown**.
4. Present the proposed design and write `slo.json` only after explicit user approval.
