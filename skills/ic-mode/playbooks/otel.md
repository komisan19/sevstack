# OpenTelemetry Observability Playbook (CUJ / SLI -> OTel Schema -> Collector -> Alerts -> Drift Check)

Design CUJ/SLI-driven OpenTelemetry instrumentation, Collector pipelines, and alerting from `slo.json` and `./docs`, and verify that implementation does not drift from SLI specifications.

## Decision Axes

- Derive all telemetry from **CUJs and SLIs** (`slo.json` and `./docs`), not ad-hoc instrumentation or infrastructure-only vanity metrics.
- Keep metric cardinality bounded and decouple SLI metric accuracy from trace sampling.
- Treat missing telemetry as a first-class failure mode (`absent()` / SLI-missing alerts).
- Related principles: `principle-fresh-evidence`, `principle-fact-hypothesis-unknown`, `principle-error-budget-gate`, `principle-blast-radius-reversibility`.

## Workflow

### 0. Inspect `slo.json`, Specs, Codebase, and Telemetry Config (Read-Only)
- Read `slo.json`, `./docs`, `README.md`, API specs, existing OTel SDK instrumentation, Collector configs, and alerting rules.
- Summarize verified telemetry (**Fact**) vs. missing or unverified pieces (**Unknown**).
- If `slo.json` is absent or incomplete, clarify CUJs/SLIs interactively with the user (or recommend running `/sevstack:sli` first) rather than guessing.

### 1. Map CUJ / SLI to Metric, Trace, and Log Schema
- **Metrics (SLI & Burn-Rate)**:
  - Map `good_events` and `valid_events` from `slo.json` to concrete OTel counters/histograms (e.g., request count, `http.server.request.duration`, RPC/queue/custom CUJ metrics).
  - Align explicit histogram bucket boundaries with the SLO latency threshold so latency SLIs are accurate without interpolation error.
  - Encode exclusions (e.g., health checks, client 4xx) consistently in instrumentation or query filters.
- **Traces (CUJ Latency & Root Cause)**:
  - Define span boundaries across the CUJ, including context propagation over async/queue boundaries.
  - Set span status `ERROR` only on valid SLI failures; attach exemplars linking SLI metric buckets to `trace_id`.
- **Logs (Correlated Diagnostics)**:
  - Emit structured logs with `trace_id`, `span_id`, `service.name`, and error classification.
  - Avoid high-volume success-path logs where metrics and traces already provide coverage.

### 2. Apply OpenTelemetry Semantic Conventions
- Standardize resource attributes (`service.name`, `service.version`, `deployment.environment.name`) and signal attributes (`http.route`, `http.response.status_code`, `rpc.method`, `db.system`, `error.type`).
- Enforce cardinality hygiene: forbid unbounded values (raw URLs, user IDs, request IDs, full SQL) as metric attributes; keep high-cardinality identifiers on spans and logs.

### 3. Design Collector Pipeline, Sampling, and Cardinality Controls
- **Pipeline**: Structure `receivers` -> `processors` (`memory_limiter`, `batch`, `resource`/`attributes` normalization & PII redaction, `filter` for healthcheck/noise) -> `exporters`.
- **Sampling**:
  - Generate SLI metrics in the SDK (or via Collector `spanmetrics` *before* tail sampling) so trace sampling never distorts SLI denominators.
  - Use tail sampling to retain 100% of error and slow-CUJ traces while downsampling normal traffic.
- **Cardinality & Cost Guardrails**: Define metric attribute allowlists, drop unused high-cardinality labels in the Collector, and bound memory/queue sizes.

### 4. Define Real-Time Burn-Rate, `absent()` Alerts, & `sevstack-gate` Live Queries
- **Multi-window, multi-burn-rate alerts** aligned to `slo.json` (`objective`, `window`, `burn_rate_1h`, `burn_rate_6h`):
  - **Fast burn (page)**: Short + medium windows (e.g., `5m` and `1h`) exceeding high burn-rate threshold (e.g., `14.4x` for a 30d window).
  - **Slow burn (ticket/warn)**: Medium + long windows (e.g., `30m` and `6h`) exceeding moderate burn-rate threshold (e.g., `6x`).
- **SLI-missing (`absent()`) alerts**:
  - Alert when core `valid_events` or SLI metric series disappear (`absent(...)`) or drop unexpectedly to zero, catching broken exporters, Collector outages, or renamed metrics before silent blindness occurs.
- **Wire `slo.json` `telemetry.queries` for `sevstack-gate watch` / `ui`**:
  - Keep `telemetry.queries` (`good_ratio_1h`, `good_ratio_6h`, `good_ratio_window`, `valid_events_rate`) in `slo.json` synchronized with the exported OTel metric names so `sevstack-gate ui -slo slo.json` and `sevstack-gate watch` monitor live SLIs and `absent()` liveness continuously in Go without LLM polling.

### 5. Spec-vs-Implementation SLI Drift Checks (`./docs` as Spec Truth)
- Treat `./docs` as the normative specification; compare `./docs` and `slo.json` against actual code, Collector configs, alert rules, and `sevstack-gate watch -slo slo.json -once` output:
  - Exported metric names, units, and attribute keys match alert queries and `slo.json` `telemetry.queries`.
  - Status-code classifications and latency thresholds match `good_events` / `valid_events` in `./docs`.
  - Exclusions (health checks, client 4xx) are applied identically in `./docs`, instrumentation, and queries.
  - Histogram buckets include the exact SLO latency threshold.
- Report every finding strictly separated into **Fact** (with file/line or query evidence), **Hypothesis** (with falsification check), and **Unknown** (unverified runtime/backend state).

### 6. Approval Gate Before Writes
- Present the proposed OTel schema, Collector config, alert rules, and drift fixes along with **blast radius** and **rollback plan**.
- Write or modify instrumentation, Collector configs, or alert files only after explicit user approval.
