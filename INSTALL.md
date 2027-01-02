# Installing sevstack

Follow these steps to install the `sevstack` plugin and its minimal Go control plane (`sevstack-gate`).

## 1. Install the Plugin

### Via Marketplace (Claude Code / Antigravity)

```bash
/plugin marketplace add komisan19/sevstack
/plugin install sevstack@sevstack
```

### Or from a Local Clone

```bash
git clone https://github.com/komisan19/sevstack.git
```

Link or load the cloned directory in your agent's plugin directory (for example, `~/.gemini/config/plugins/sevstack` or `~/.claude/plugins/sevstack`).

## 2. Go Control Plane (`sevstack-gate`)

Requires Go 1.24+ (zero external dependencies, standard library only). `sevstack` automatically builds `sevstack-gate` on first prompt/hook execution via `./scripts/sevstack-gate.sh`, or you can install it globally:

```bash
go build -o ~/.local/bin/sevstack-gate ./cmd/sevstack-gate
```

Verify the installation:

```bash
go test -race ./...
# Optional: also run Quint formal spec checks if @informalsystems/quint is installed
./scripts/verify-spec.sh
```

## 3. Initialize Your Project

In your target service repository, run:

```text
/sevstack:setup
```

If your service does not have SLIs/SLOs yet, run `/sevstack:sli` to generate `slo.json`.

### Optional Hardening

- **Fail-closed PreToolUse hook**: Set `SEVSTACK_FAIL_CLOSED=1` (or `true`) in your environment to require human confirmation (`force_ask` / `ask`) for infra-mutating, rollback, or opaque shell commands even when `slo.json` is absent.
- **Cryptographic human-only gate approvals**: Generate an Ed25519 keypair and `approvers.json` with `./scripts/sevstack-gate.sh keygen -id <your-id> -name "<Your Name>" -private-out ~/.sevstack/approver.key.json -approvers-out approvers.json`. Keep the private key outside agent-writable workspaces.
