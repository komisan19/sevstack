---
name: setup
description: Initialize sevstack in the current workspace, verify sevstack-gate, hooks.json, and ./scripts/sevstack-gate.sh availability, and scaffold slo.json if needed. Activate for /sevstack:setup or natural-language prompts asking to set up or verify sevstack in a repository.
---

# /sevstack:setup

Initialize `sevstack` in the current workspace.

## Steps (Read-Only Inspection -> Write Only After Approval)

1. **Inspect current state (read-only)**:
   - Check whether `slo.json` exists in the workspace root (and whether `./docs` specifications are present to derive CUJs/SLIs).
   - Check whether `./scripts/sevstack-gate.sh` is present and executable (with Go 1.24+ available for automatic build-on-first-use) or `sevstack-gate` is installed on `PATH`.
   - Check whether `hooks.json` is active and wires `./scripts/sevstack-gate.sh lifecycle-hook` on `PreInvocation` (prompt-start live telemetry injection) and `PreToolUse` (`run_command|Bash` infra-write gating).
   - Verify that `AGENTS.md` (or the harness-specific rule location) enforces read-only default and write approval.
2. **Report gaps**:
   - Summarize missing items clearly as **Fact** / **Unknown**.
   - If `slo.json` is missing, offer to design it with `/sevstack:sli` or create a minimal scaffold.
   - Note that automatic lifecycle hooks fail open (`{}`) when `slo.json` is absent or Go/`sevstack-gate` is unavailable, so they never block unrelated workspaces.
3. **Write only approved files**:
   - Create or update only the files explicitly approved by the user. Never overwrite existing configuration without approval.
