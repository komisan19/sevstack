---
name: principle-fact-hypothesis-unknown
description: SRE principle requiring strict separation of Fact, Hypothesis, and Unknown in all analysis and communication.
---

# Principle: Fact / Hypothesis / Unknown

Keep observed facts, inferences, and unverified gaps strictly separated in all analysis, status updates, and decisions.

## Rules
- **Fact**: Only directly verified primary observations, with no speculation mixed in.
- **Hypothesis**: Inference drawn from facts, always paired with a falsification condition (what would disprove it).
- **Unknown**: Unverified information that affects the decision, paired with the next read-only check to resolve it.
- Never promote a high-confidence guess to a Fact without primary evidence.
