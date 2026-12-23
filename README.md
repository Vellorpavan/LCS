# Call Me — Universal Multi-Agent Capability Orchestrator

[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](#system-requirements)
[![Supported OS](https://img.shields.io/badge/OS-macOS%20%7C%20Ubuntu%20Linux%20%7C%20Windows-blueviolet.svg)](#supported-hosts)
[![Release](https://img.shields.io/badge/release-v3.2.0rc10%20(experimental)-orange.svg)](#current-release-status)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Call Me** is a universal multi-agent capability orchestrator powered by the **Living Capability System (LCS)** cryptographic zero-trust substrate.

> **Philosophy:** *One objective. Every relevant capability. Intelligent composition. Synchronized execution. Verified results.*

---

## What Call Me Does

Instead of manually selecting skills, wiring subagents, or guessing which tools apply, you provide a single natural-language objective:

```text
/call-me <natural-language objective>
```

Call Me decomposes the objective, discovers every genuinely relevant capability from its descriptions and full instructions, composes a dependency-aware specialist team, governs execution with cryptographic tokens, synchronizes findings across specialists, and verifies deliverables against persisted SHA-256 receipts.

---

## Core Capabilities

- **Description-First Intelligence**: Discovers capabilities by what they actually do (`description`, `CapabilityProfile`, and full `SKILL.md` instructions) rather than requiring exact skill-name matches. Names identify; descriptions discover; complete instructions qualify.
- **Automatic Skill Discovery (Local-First + Find Skills)**: Searches installed local skills, specialist agents, MCP tools, and starter capabilities via SQLite FTS5 + semantic reranking. When required expertise is genuinely missing, `Find Skills` discovers external candidates, pins immutable 40-character Git commit SHAs in `skills-lock.json`, and enforces `CALL_ME_ACQUISITION_POLICY` (`ASK` default, `TRUSTED_AUTO`, or `OFFLINE`).
- **Native Specialist Composition**: Supports `1:1`, `N:1` (multiple complementary skills empowering one specialist), `1:N` (one shared skill across multiple specialists), and `M:N` assignments. Prefers suitable existing specialists and synthesizes `DynamicAgentSpec` configurations when no existing specialist fits.
- **Collective Intelligence & Bidirectional Sync**: Selective, permission-aware context routing (`call-me-sync`) across dependency-ordered execution waves, with interface mutation detection (`ProjectContractManager`) and evidence-backed specialist adaptation.
- **Independent Verification & False-Fulfillment Prevention**: Distinguishes raw exit codes from genuine objective fulfillment (`FULFILLED`, `PARTIAL_SUBSTITUTE`, `UNFULFILLED`), enforces required skill workflows and independent review, persists CAS-backed SHA-256 receipts, and detects artifact drift (`currently_valid` / `is_stale`).

---

## Supported Hosts

| Host | Integration Mechanism | Validation Status |
| :--- | :--- | :--- |
| **Google Antigravity** | `.agents/skills/call-me/SKILL.md` | Exercised in RC6–RC9 native acceptances |
| **Codex** | `.agents/skills/call-me/SKILL.md` | Adapter & installer tested |
| **Claude Code** | `.claude/commands/call-me.md` | Adapter & installer tested; full native validation pending |
| **OpenCode** | `.opencode/commands/call-me.md` | Adapter & installer tested; full native validation pending |
| **Custom Hosts** | Declarative JSON/YAML adapter spec | Path-traversal & shell-injection guarded |

---

## Installation

### System Requirements
- **Python**: `3.10–3.13` (`requires-python = ">=3.10"`)
- **Core Dependency**: `pyyaml >= 6.0`
- **Optional Dev / MCP Extras**: `pytest`, `pytest-cov`, `mcp`, `build`
- **Optional External Skill Acquisition**: Node.js `>= 22.20` (`npx`), Git, and HTTPS access (local-only workflows require neither Node.js nor network access)

### Install from Release (`v3.2.0rc10` Experimental Prerelease)

```bash
python3.11 -m venv ~/.call-me/rc10-venv
~/.call-me/rc10-venv/bin/pip install https://github.com/Vellorpavan/LCS/releases/download/v3.2.0rc10/lcs_core-3.2.0rc10-py3-none-any.whl
~/.call-me/rc10-venv/bin/lcs setup --global
~/.call-me/rc10-venv/bin/lcs setup --check
```

Or use the repository installers:
- **macOS / Linux**: `./install.sh` (`./uninstall.sh` to remove while preserving `~/.lcs` user data)
- **Windows (PowerShell)**: `.\install.ps1` (`.\uninstall.ps1` to remove)

### Configure a Workspace for Your Host

```bash
PATH="$HOME/.call-me/rc10-venv/bin:$PATH" lcs install-command --environment antigravity --overwrite
```

Supported `--environment` targets: `antigravity`, `claude-code`, `opencode`, `codex`, `all`.

---

## Single-Invocation Usage

In your AI coding host:
- **Google Antigravity / Claude Code / OpenCode:**
```text
/call-me Build a Python CLI utility with unit tests and packaging metadata
```
- **Codex** (`--host codex`):
```text
$call-me Build a Python CLI utility with unit tests and packaging metadata
```

From the command line:
```bash
call-me "<objective>"
call-me plan "<objective>"
call-me verify <run-id> --workspace <dir> --files <files...>
call-me setup --check
```

Full backward compatibility is preserved for `lcs` commands (`lcs call-me`, `lcs call-me-plan`, `lcs call-me-sync`, `lcs call-me-verify`, `lcs serve-mcp`, `lcs setup`).

---

## Current Release Status

- **Latest Published Release**: [`v3.2.0rc10`](https://github.com/Vellorpavan/LCS/releases/tag/v3.2.0rc10) (experimental prerelease)
- **Stable `v3.2.0`**: Not yet released.
- **Frozen Core Invariance**: 9/9 frozen core modules and SQL schemas verified bit-for-bit via `python3 scripts/verify_frozen_hashes.py`.

### Known Limitations
- **Experimental Status**: `3.2.0rc10` is a release candidate, not a final production release.
- **Cold Indexing Latency**: First-install indexing of large global inventories (~1,000+ skills) into SQLite + CAS takes ~44 seconds; subsequent warm planning runs in ~115ms on 10,000-capability catalogs.
- **Host-Reported Provenance Boundary**: When a host orchestrates specialists, `call-me-sync` records host-reported invocation and role metadata; it validates consistency against recorded execution history rather than cryptographically attesting the host's internal process boundary.
- **Incomplete Host Coverage**: Full live native acceptance is completed on Google Antigravity (`req-91e94c2cb364`, `req-9aa02d58166e`, `req-59f02f00d4e2`); full live-host validation for Codex (`--host codex`, `$call-me`), OpenCode, and Claude Code remains pending.
- **External Acquisition (`ASK` Policy)**: Discovered external skills remain gated on explicit user authorization before installation.
- **Optional Rattle/AnTT Adapter**: Bundled and disabled by default; `fulfillment_gate.antt` remains mathematically unchecked until run on a supported x86-64 Linux toolchain (`antt check --no-cache`).
- **Default `PATH` Precedence**: Older pre-RC6 global `lcs` binaries can shadow isolated venvs when invoked directly; generated host integration scripts verify compatibility via `call-me-plan --help` and `call-me-verify --help`.

---

## Security & Support

- **Zero-Trust Dual-Gate Governance**: Plans require Policy Gate 1 attestation and Gate 2 consent, bound to an RFC 8785 JCS `PlanIntegrityHash` with single-use replay protection (`BEGIN IMMEDIATE`) and an append-only HMAC-SHA256 audit ledger.
- **Content-Addressable Storage (CAS)**: Artifacts and verification receipts are stored by exact SHA-256 digest using traversal-resistant operations.
- **Master Architecture**: See [ARCHITECTURE.md](ARCHITECTURE.md) for the authoritative architecture specification, 15 original requirements, status matrix, frozen core list, and trust boundaries.
- **Security Policy**: See [SECURITY.md](SECURITY.md) for vulnerability reporting and trust boundaries.
- **Contributing & Conduct**: See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [CHANGELOG.md](CHANGELOG.md).
- **Onboarding Guide**: See [docs/CALL_ME_ONBOARDING_GUIDE.md](docs/CALL_ME_ONBOARDING_GUIDE.md).
- **License**: [MIT](LICENSE)
