# Change-Risk Playbook (Decision Heuristics)

Before a release, configuration change, or infrastructure change, gate the change by combining **error budget state** with **change risk (blast radius and reversibility)**.

## Decision Axes

- **Error budget coupling**: Adjust change tolerance, rollout stages, and required verification based on remaining error budget and recent burn rate.
- **Change risk**: Assess blast radius (affected CUJs, user share, dependencies) and reversibility (rollback time, data compatibility).
- Related principles: `principle-error-budget-gate`, `principle-blast-radius-reversibility`, `principle-fresh-evidence`, `principle-fact-hypothesis-unknown`.

## Heuristics

### 1. Gather Change Facts (Read-Only)
- Inspect the diff (code, configuration, migrations, infrastructure) and compare expected behavior against `./docs` (**Spec Truth**).
- Check the target service's `slo.json` and query **live** error budget, burn rate, and telemetry liveness (never rely on stale static numbers saved in `slo.json`).
- If `sevstack-gate` is available, run `sevstack-gate watch -slo slo.json -once` (or `sevstack-gate pack -input ... -slo slo.json -live`) and record its live status (`healthy` / `degraded` / `critical` / `blind`) as a primary **Fact**. Treat `blind` (`absent()` telemetry) as requiring human-gated guardrails or Hold.

### 2. Evaluate Four Risk Dimensions
1. **Blast Radius**: Single non-critical endpoint, or a critical CUJ such as auth or checkout?
   - **Topology, SPOF, & Failure Propagation**: Check single points of failure (SPOFs), downstream/upstream dependency failure propagation, and failover reversibility against fresh primary sources (code, IaC, Kubernetes/deployment config).
   - **Diagram-vs-Reality Drift**: If an architecture diagram is provided, treat it as a **Hypothesis** (input aid), not primary evidence; cross-check it against primary sources and flag any unverified assumptions or diagram-vs-reality drift as a risk (**Fact** / **Unknown**).
2. **Reversibility**: Can it be rolled back in minutes, or does it include backward-incompatible schema or state changes?
3. **Observability**: Are SLIs and alerts in place to detect regression quickly?
4. **Error Budget State**:
   - Healthy budget -> normal rollout allowed.
   - Depleting budget / elevated burn rate -> require canary rollout, staged exposure, and heightened monitoring.
   - Exhausted budget / freeze threshold exceeded -> recommend **Hold** for feature changes outside reliability fixes or incident recovery.

### 3. State a Clear Decision
Present one of the following decisions backed by Fact / Hypothesis / Unknown:
- **Proceed**: Risk and error budget state are within tolerance. Include the rollback plan.
- **Proceed with Guardrails**: Allowed with explicit conditions (canary limit, feature flag protection, specific metrics to watch).
- **Hold**: Error budget is exhausted, irreversible risk is unmitigated, or a critical Unknown remains.
