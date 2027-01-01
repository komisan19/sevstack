# SLI / SLO Playbook (CUJ -> SLI -> SLO -> Error Budget Policy -> `slo.json`)

Design user-facing reliability indicators and output an `slo.json` file that `sevstack-gate` can read directly.

## Decision Axes

- Derive indicators from **Critical User Journeys (CUJs)**, not internal infrastructure metrics such as CPU usage.
- Do not define unmeasurable SLIs or SLOs that trigger no operational action.
- Related principles: `principle-fresh-evidence`, `principle-error-budget-gate`, `principle-fact-hypothesis-unknown`.

## Workflow

### 0. Inspect Specs, Docs, and Codebase (Read-Only)
- Check `./docs`, `README.md`, design docs, PRDs, API specs (e.g., OpenAPI/proto), routing, and monitoring configuration first to extract documented CUJs, non-functional requirements, and existing metrics.
- Summarize what is verified (**Fact**) vs. missing (**Unknown**).

### 1. Identify Critical User Journeys (CUJs)
- Narrow down to 1-3 user journeys that matter most (e.g., login, checkout completion, search), grounded in the specs or codebase.
- If specs/docs are missing or key details (target service, primary CUJs, acceptable latency/error rates, measurement sources) are unclear, do not guess—discuss interactively with the user to align before drafting `slo.json`.

### 2. Define Service Level Indicators (SLIs)
- Express each SLI as `good events / valid events` (availability, latency, freshness, correctness).
- Specify the measurement source (metric name, logs, load balancer, synthetics) and exclusions (client 4xx, health checks). Mark missing instrumentation as **Unknown**.

### 3. Set Service Level Objectives (SLOs)
- Define the target (e.g., `99.9%`) and evaluation window (e.g., `28d` or `30d`).
- Base the target on historical primary data when available; otherwise mark it as a provisional target. Avoid `100%` targets.

### 4. Define the Error Budget Policy
- Specify concrete actions tied to remaining error budget and burn rate:
  - Threshold requiring staged rollout or guardrails in `/sevstack:change-risk`
  - Threshold freezing feature releases in favor of reliability work
  - Handling of exceptions (urgent security fixes and incident mitigation)

### 5. Output `slo.json`
- Present the proposed design and obtain user approval before writing `slo.json`.
- Place the required fields of `internal/gate/types.go`'s `SLO` struct at the top level so `sevstack-gate` can parse `slo.json` directly (optional metadata such as `window`, `cuj`, `sli`, and `error_budget_policy` may sit alongside them):

```json
{
  "service": "checkout-api",
  "objective": 99.9,
  "error_budget_remaining_pct": 100.0,
  "burn_rate_1h": 0.0,
  "burn_rate_6h": 0.0,
  "window": "28d",
  "cuj": "order confirmation to payment completion",
  "sli": {
    "good_events": "HTTP 2xx/3xx and latency <= 500ms",
    "valid_events": "all non-healthcheck requests excluding 4xx"
  },
  "error_budget_policy": {
    "guardrails_below_pct": 20.0,
    "freeze_at_pct": 0.0
  }
}
```
