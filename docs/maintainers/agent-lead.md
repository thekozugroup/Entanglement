# Agent Lead

## Responsibilities

You own the AI sysadmin layer (Phase 2) and the crates `entangle-agent-host` and `entangle-sandbox`: the agent host plugin, the MCP gateway, the configuration adapter that wraps Claude Code / Codex / OpenCode, and the wrapper-bypass UX detection (`entangle wrapper status`).

You also own the spec sections that define agent integration — §8 in its entirety. Tier-5 plugins need security-lead co-sign because they sit at the highest trust level.

## Onboarding

1. Spec §8 (agent host plugin), §3.5 (per-OS sandbox), §4.4.1 case 3 (runtime/tier mismatch rules).
2. Read the [Model Context Protocol spec](https://modelcontextprotocol.io/specification).
3. Walk the agent flow: install an MCP-compatible agent locally, run `entangle agent list` and `entangle agent run <name>`, and check that your own agent config is unchanged afterwards.
4. Pair with security-lead on the threat-model entries for §11 #6, #10, #14 before touching agent code.

## Decisions you can make solo

- Adding new agent adapters that follow the configuration-adapter pattern.
- Internal refactors to the MCP gateway routing logic.
- Test additions.

## Decisions that need quorum (≥2 agent-leads + 1 security-lead)

- Changing the configuration-adapter contract (snapshot/rewrite/restore semantics).
- Adding tier-5 capabilities to the agent host plugin.
- Bundling a language runtime (Node, Python) with the daemon — explicit non-goal in the spec; reversal needs project-wide RFC.
- Direct-invocation behavior (when the user runs the agent outside the wrapper).

## Escalation

Tier escalation, sandbox-escape concerns, supply-chain decisions about agent adapters → security-lead. UX decisions → mesh-lead and core-runtime-lead.

## Depends on

The roles whose code yours uses. Tell them before you change that boundary.

- The core runtime lead: `entangle-types`.

## On-call and time

The architecture (§12.1) requires these. Nobody has set them; a person has to
fill them in.

- On-call rotation: (to be filled in by a maintainer)
- Expected hours per week: (to be filled in by a maintainer)

The project has one maintainer, so the two-person decisions above cannot be met
today. `cargo xtask bus-factor` reports this.
