---
name: principle-falsification-first
description: SRE principle prioritizing cheap falsification tests over confirmation-seeking during incident investigation.
---

# Principle: Falsification First

Once a root-cause hypothesis forms, run the cheapest check that can disprove it instead of hunting for confirming evidence.

## Rules
- For each hypothesis, define one observable condition that must hold (or must not hold) if the hypothesis is true.
- Prioritize low-cost, high-elimination read-only checks (deploy timing, regional or tenant skew, dependency health).
- Discard disproven hypotheses immediately and move to the remaining or new hypotheses.
- If multiple hypotheses fail while sharing the same assumption, test that assumption directly.
