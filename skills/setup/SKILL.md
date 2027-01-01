---
name: setup
description: Initialize sevstack in the current workspace, verify sevstack-gate availability, and scaffold slo.json if needed. Use for /sevstack:setup.
disable-model-invocation: true
---

# /sevstack:setup

Initialize `sevstack` in the current workspace.

## Steps (Read-Only Inspection -> Write Only After Approval)

1. **Inspect current state (read-only)**:
   - Check whether `slo.json` exists in the workspace root.
   - Check whether `sevstack-gate` is available on `PATH` or in the repository.
   - Verify that `AGENTS.md` (or the harness-specific rule location) enforces read-only default and write approval.
2. **Report gaps**:
   - Summarize missing items clearly as Fact / Unknown.
   - If `slo.json` is missing, offer to design it with `/sevstack:sli` or create a minimal scaffold.
3. **Write only approved files**:
   - Create or update only the files explicitly approved by the user. Never overwrite existing configuration without approval.
