# sevstack

Evidence-, risk-, and accountability-driven SRE plugin with a minimal Go control plane.

## Install

Give this to your agent:

```text
Install sevstack and set up this project. Follow the instructions at
https://raw.githubusercontent.com/komisan19/sevstack/main/INSTALL.md
```

Or follow [INSTALL.md](./INSTALL.md) to set up manually.

## Commands

- `/sevstack:ic-mode` — single entry point (routes to incident, change-risk, or sli)
- `/sevstack:sli` — design CUJ -> SLI -> SLO -> `slo.json`
- `/sevstack:incident` — incident triage & mitigation (reversibility × blast radius)
- `/sevstack:change-risk` — pre-change risk review (error budget & burn rate gated)
- `/sevstack:setup` — initialize workspace configuration
