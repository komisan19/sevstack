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
go test ./...
```

## 3. Initialize Your Project

In your target service repository, run:

```text
/sevstack:setup
```

If your service does not have SLIs/SLOs yet, run `/sevstack:sli` to generate `slo.json`.
