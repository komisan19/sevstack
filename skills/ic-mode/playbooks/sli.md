# SLI / SLO Playbook (CUJ -> SLI -> SLO -> Error Budget Policy -> `slo.json`)

Design user-facing reliability indicators and output an `slo.json` file that `sevstack-gate` can read directly.

## Decision Axes

- **Treat `./docs` as the normative Spec Truth**: Derive CUJs and SLIs from `./docs` (PRDs, design docs, API specs), not by reverse-engineering broken code or internal vanity metrics like CPU usage. Surface any mismatch between `./docs` and code as drift.
- **Couple static SLO definitions to live Go polling**: Configure `telemetry` queries in `slo.json` so `sevstack-gate watch` and `sevstack-gate ui -slo slo.json` monitor live burn rate, remaining budget, and `absent()` liveness continuously without LLM polling.
- Do not define unmeasurable SLIs or SLOs that trigger no operational action.
- Related principles: `principle-fresh-evidence`, `principle-error-budget-gate`, `principle-fact-hypothesis-unknown`.

## Workflow

### 0. Inspect Specs (`./docs`) First, Then Codebase (Read-Only)
- Read `./docs`, `README.md`, design docs, PRDs, and API specs (e.g., OpenAPI/proto) first to establish normative CUJs and non-functional requirements (**Spec Truth**), then inspect routing and monitoring configs to see what is currently instrumented.
- Summarize what is verified (**Fact**), where implementation drifts from `./docs` (**Fact / Drift**), and what is missing (**Unknown**).

### 1. Identify Critical User Journeys (CUJs)
- Narrow down to 1-3 user journeys that matter most (e.g., login, checkout completion, search), grounded in `./docs`.
- If `./docs` is missing or key details (target service, primary CUJs, acceptable latency/error rates, measurement sources) are unclear, do not guess from code alone—discuss interactively with the user to align on the spec before drafting `slo.json`.

### 2. Define Service Level Indicators (SLIs)
- Express each SLI as `good events / valid events` (availability, latency, freshness, correctness).
- Specify the measurement source (PromQL / OTel metric name, logs, load balancer, synthetics) and exclusions (client 4xx, health checks). Mark missing instrumentation as **Unknown**.

### 3. Set Service Level Objectives (SLOs)
- Define the target (e.g., `99.9%`) and evaluation window (e.g., `28d` or `30d`).
- Base the target on historical primary data when available; otherwise mark it as a provisional target. Avoid `100%` targets.

### 4. Define the Error Budget Policy
- Specify concrete actions tied to remaining error budget and burn rate:
  - Threshold requiring staged rollout or guardrails in `/sevstack:change-risk`
  - Threshold freezing feature releases in favor of reliability work
  - Handling of exceptions (urgent security fixes and incident mitigation)

### 5. Output `slo.json` with Live `telemetry` Configuration
- Present the proposed design and obtain user approval before writing `slo.json`.
- Place `SLO` fields at the top level and include `spec_ref` (`./docs/...`) plus `telemetry` queries so `sevstack-gate watch` and `sevstack-gate ui -slo slo.json` can poll live metrics directly:

```json
{
  "service": "checkout-api",
  "spec_ref": "docs/checkout-spec.md",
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
  },
  "telemetry": {
    "provider": "prometheus",
    "endpoint": "http://127.0.0.1:9090",
    "poll_interval_seconds": 15,
    "ttl_seconds": 300,
    "queries": {
      "good_ratio_1h": "sum(rate(http_server_request_duration_seconds_bucket{service=\"checkout-api\",le=\"0.5\",http_response_status_code!~\"4..|5..\"}[1h])) / sum(rate(http_server_request_duration_seconds_count{service=\"checkout-api\",http_response_status_code!~\"4..\"}[1h]))",
      "good_ratio_6h": "sum(rate(http_server_request_duration_seconds_bucket{service=\"checkout-api\",le=\"0.5\",http_response_status_code!~\"4..|5..\"}[6h])) / sum(rate(http_server_request_duration_seconds_count{service=\"checkout-api\",http_response_status_code!~\"4..\"}[6h]))",
      "good_ratio_window": "sum(rate(http_server_request_duration_seconds_bucket{service=\"checkout-api\",le=\"0.5\",http_response_status_code!~\"4..|5..\"}[28d])) / sum(rate(http_server_request_duration_seconds_count{service=\"checkout-api\",http_response_status_code!~\"4..\"}[28d]))",
      "valid_events_rate": "sum(rate(http_server_request_duration_seconds_count{service=\"checkout-api\",http_response_status_code!~\"4..\"}[5m]))"
    }
  }
}
```
