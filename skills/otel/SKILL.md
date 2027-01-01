---
name: otel
description: Direct entry for CUJ/SLI-driven OpenTelemetry observability design (Metric/Trace/Log schema, Semantic Conventions, Collector pipeline, burn-rate and SLI-missing alerts, and spec-vs-runtime drift checks). Activate for /sevstack:otel or natural-language prompts about OTel instrumentation, missing/blind telemetry, or observability drift.
---

# /sevstack:otel

Direct entry for CUJ/SLI-driven OpenTelemetry design and spec-vs-implementation SLI drift verification.

1. Apply the non-negotiables and autonomy boundaries from `../ic-mode/SKILL.md`.
2. Load `../ic-mode/playbooks/otel.md`, inspect `slo.json`, specs/docs (`./docs`, `README.md`, design docs, API specs), existing OTel instrumentation, Collector configs, and alert rules read-only.
3. When CUJs, SLIs, cardinality limits, or telemetry backends are missing or ambiguous, discuss interactively with the user rather than guessing; keep **Fact / Hypothesis / Unknown** strictly separate and mark unverified instrumentation or runtime settings as **Unknown**.
4. Present the proposed OpenTelemetry design, drift findings, blast radius, and rollback plan; write or edit any instrumentation, Collector config, or alert rules only after explicit user approval.
