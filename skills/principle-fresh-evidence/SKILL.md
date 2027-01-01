---
name: principle-fresh-evidence
description: SRE principle requiring fresh primary evidence before diagnosing state or recommending action.
---

# Principle: Fresh Evidence

Base every diagnosis, status assessment, and recovery check on fresh primary evidence (logs, metrics, config, command output, or code) collected now.

## Rules
- Never treat memory, stale dashboard impressions, or documentation as current system state.
- Include the source and timestamp whenever citing metrics or logs.
- After applying a mitigation or change, re-read the same primary signal to confirm the effect.
- When primary evidence is unavailable, do not assert state; record it as **Unknown**.
