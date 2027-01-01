# Incident Playbook (Decision Heuristics)

This is not a fixed runbook. Use these heuristics to stop customer impact as fast and safely as possible.

## Decision Axes

- **Mitigation comes before root cause**.
- **Base approval weight on reversibility and blast radius, not error budget**. Even if the error budget is exhausted, do not block a fast, reversible mitigation with a small blast radius.
- Related principles: `principle-fresh-evidence`, `principle-fact-hypothesis-unknown`, `principle-falsification-first`, `principle-blast-radius-reversibility`.

## Heuristics

### 1. Frame the Impact in 3 Minutes
- Verify from primary sources what is broken (symptom), who is affected (blast radius), and when it started (onset time).
- List recent changes around the onset time: deploys, config changes, flag flips, traffic spikes, and upstream dependency issues.

### 2. Separate Fact, Hypothesis, and Unknown
- Put only directly observed logs, metrics, and error rates under **Fact**.
- Narrow candidate causes to 2-3 **Hypotheses**, each paired with a falsification condition (what observation would disprove it).
- List unverified items that block the next decision under **Unknown**.

### 3. Falsify First
- Do not hunt for logs that confirm a favorite theory. Run the cheapest read-only check that can eliminate a hypothesis (deploy timing, regional or tenant skew, dependency health).

### 4. Choose Mitigations by Reversibility x Blast Radius
- Prioritize **high-reversibility, small-blast-radius** mitigations first (feature flag off, rollback of the latest release, draining a canary).
- Consider **low-reversibility, large-blast-radius** actions (schema changes, full-region restarts, data deletion) only when safer options are exhausted, and state what cannot be undone.
- Before any write action, present the exact action, blast radius, and rollback plan, and obtain explicit user approval.

### 5. Verify Mitigation with Fresh Evidence
- After applying a mitigation, re-check the same primary signals (error rate, latency, throughput). If they do not improve, move to the next hypothesis or mitigation.
