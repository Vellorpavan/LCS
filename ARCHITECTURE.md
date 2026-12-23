# Call Me — Master Architecture Specification

> **Philosophy:** *One objective. Every relevant capability. Intelligent composition. Synchronized execution. Verified results.*
> **Published Baseline:** [`v3.2.0rc10`](https://github.com/Vellorpavan/LCS/releases/tag/v3.2.0rc10) (experimental prerelease)

---

## 1. System Overview & Execution Pipeline

**Call Me** is a universal, local-first multi-agent capability orchestrator built on the **Living Capability System (LCS)** cryptographic zero-trust substrate. Users invoke a single natural-language command (`/call-me <objective>`, or `$call-me <objective>` on Codex) without manually selecting skills, agents, or execution waves.

```text
User Objective (/call-me or $call-me)
        │
        ▼
┌───────────────────────────────────────────────────────────────────┐
│ 1. Objective Understanding & Requirement Decomposition            │
│    (lcs/intelligence/semantic_reasoner.py)                        │
│    Action, deliverables, functional requirements, context vs.     │
│    specialized-domain markers                                     │
└───────────────────────────┬───────────────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────────────┐
│ 2. Description-First Hybrid Discovery & Identity Qualification    │
│    (lcs/inventory/hybrid_retrieval.py, find_skills_provider.py)   │
│    SQLite FTS5 + semantic concepts + full SKILL.md inspection     │
│    Canonical provenance / SHA-256 digest identity (never name-only)│
│    Missing-expertise Find Skills (ASK / TRUSTED_AUTO / OFFLINE)   │
└───────────────────────────┬───────────────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────────────┐
│ 3. Dynamic Specialist Composition & Authoritative DAG Planning    │
│    (lcs/intelligence/composer.py, lcs/interface/core_bridge.py)   │
│    Topologies: 1:1, N:1, 1:N, M:N + DynamicAgentSpec              │
│    ProjectContractManager (.lcs/project_contract.json)            │
└───────────────────────────┬───────────────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────────────┐
│ 4. Wave-Ordered Native Execution & Collective Synchronization     │
│    (lcs/sync/contract.py, lcs/interface/entry_point.py)           │
│    Parallel execution within waves; collective board contributions│
│    Deliverable-path & component-ID routing; substitution audit    │
└───────────────────────────┬───────────────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────────────┐
│ 5. Independent Review, Accuracy & CAS Verification Gate           │
│    (lcs/verification/gates.py, accuracy.py, persistence.py)       │
│    SHA-256 digests, automated checks, workflow/resource gates,    │
│    staleness detection, optional disabled-by-default AnTT adapter │
└───────────────────────────┬───────────────────────────────────────┘
                            ▼
       FULFILLED  |  PARTIAL_SUBSTITUTE  |  UNFULFILLED
```

---

## 2. Core Architectural Principles

1. **Intelligence Contract:** *Names identify. Descriptions discover. Instructions qualify. Specialists execute. Collective intelligence connects. Verification confirms.*
2. **Universal Capability Identity:** Capabilities are distinguished by canonical source provenance (`owner/repo@skill`, resolved repository/commit, source location) and normalized SHA-256 content digests—never by name alone. Same-name install collisions refuse silent overwrites (`COLLISION`).
3. **Functional Coverage Over Literal Word Counting:** Audience/context modifiers (e.g., `personal`, `simple`, `modern`) are separated from functional requirements. Qualified general capabilities can satisfy software/UI deliverables without repeating domain nouns, while mandatory specialized-domain markers, contradictory-domain guards, and output-modality guards remain strictly enforced.
4. **Local-First & Host-Independent:** Core planning, retrieval, composition, synchronization, and verification operate locally without external APIs or Node.js. Host adapters decouple Call Me from any single AI IDE/CLI.
5. **Zero-Trust Verification & Governance:** Dual-gate plan attestation and consent, RFC 8785 JCS integrity hashing, HMAC-SHA256 audit logging, CAS-backed SHA-256 verification receipts, and `O_NOFOLLOW` symlink-safe file handling.

---

## 3. The 15 Original Engineering Requirements & Status Matrix

| # | Requirement | Key Modules | Status | Evidence / Notes |
| :-: | :--- | :--- | :--- | :--- |
| 1 | Single universal `/call-me` (`$call-me` on Codex) invocation | `lcs/interface/entry_point.py`, `generators.py`, `cli.py` | **Demonstrated Live** | Antigravity (`req-91e94c2cb364`, `req-9aa02d58166e`, `req-59f02f00d4e2`); Codex `$call-me` & `--host codex` template verified (`test_06`). |
| 2 | Complete objective understanding | `lcs/intelligence/semantic_reasoner.py` | **Implemented & Tested** | Separates action, deliverables, functional requirements, context modifiers, and specialized-domain markers. |
| 3 | Description-first capability discovery | `lcs/inventory/hybrid_retrieval.py`, `semantic_reasoner.py` | **Demonstrated Live** | Discovers skills across descriptions and concept equivalents regardless of name. |
| 4 | Direct, semantic, and complementary matching | `hybrid_retrieval.py`, `semantic_reasoner.py` | **Demonstrated Live** | Adaptive fallback pool + marginal contribution filtering across unrelated domains. |
| 5 | Complete skill instruction & resource qualification | `lcs/intelligence/capability_profile.py`, `entry_point.py` | **Demonstrated Live** | Enforces required workflow steps (6 steps in CSV `req-91e94c2cb364`) and required resources (`scripts/check-evidence.js` in `req-9aa02d58166e`). |
| 6 | Automatic `Find Skills` acquisition & reuse | `lcs/intelligence/find_skills_provider.py` | **Implemented / Live Acquisition Gated** | Parallel query expansion, 40-char commit pinning, provenance/digest dedup, and `ASK` policy verified; live external install pending explicit authorization. |
| 7 | Dynamic `1:1`, `N:1`, `1:N`, and `M:N` specialist composition | `lcs/intelligence/composer.py` | **Demonstrated Live** | `N:1` verified live in `req-59f02f00d4e2` (`database-migrations` + `postgres-patterns` → `dynamic-engineering-specialist-27019a`). |
| 8 | Parallel & dependency-aware execution | `lcs/dependencies/`, `core_bridge.py` | **Demonstrated Live** | Multi-wave concurrent execution verified in `req-91e94c2cb364` and CI suites. |
| 9 | Collective intelligence | `lcs/sync/contract.py` | **Demonstrated Live** | Structured contributions (`ctb-*`), recipient targeting, and deliverable-path routing verified live. |
| 10 | Bidirectional synchronization | `lcs/sync/contract.py`, `entry_point.py` | **Implemented & Tested** | Live forward consumption verified (`req-91e94c2cb364`, `req-59f02f00d4e2`); reverse/material-change adaptation verified in acceptance tests. |
| 11 | Automatic adaptation & replanning | `lcs/interface/core_bridge.py`, `entry_point.py` | **Implemented & Tested** | Controlled `call-me-reconcile`, authorized specialist-substitution propagation (`test_17`), and bounded replanning. |
| 12 | Independent accuracy verification | `lcs/verification/accuracy.py`, `entry_point.py` | **Demonstrated Live** | Independent `code-reviewer` `APPROVE` required on final deliverable digests. |
| 13 | Authoritative fulfillment receipts | `lcs/verification/persistence.py`, `gates.py` | **Demonstrated Live** | CAS-backed SHA-256 receipts (`VERIFIED`/`FULFILLED`/`UNFULFILLED`) with staleness detection (`--inspect`). |
| 14 | Optional Rattle / AnTT formal verification | `lcs/verification/formal_adapter.py`, `formal/fulfillment_gate.antt` | **Experimental (Unchecked)** | Disabled by default; bundled in wheel and sdist. Machine checking remains **pending** on a supported x86-64 Linux Rust/AnTT toolchain (`Darwin arm64` host unsupported). |
| 15 | Local-first & host-independent operation | `lcs/adapters/`, `lcs/setup.py` | **Partially Live / Pending Cross-Host** | Full live acceptance on Google Antigravity; Codex, OpenCode, and Claude Code adapter/installer-tested (`lcs setup --check` healthy), live native runs pending. |

---

## 4. Frozen Core Architecture (9/9 Bit-for-Bit Invariant)

Verified via `python3 scripts/verify_frozen_hashes.py`:

- `capability_retrieval_v1.py`
- `capability_retrieval_v1_1.py`
- `capability_parameter_v1.py`
- `capability_planning_v1.py`
- `governance_policy_v1.py`
- `lcs/schemas/lcs_schema_m3_migration.sql`
- `lcs/schemas/lcs_schema_m4_migration.sql`
- `lcs/schemas/lcs_schema_m5_sqlite_compat.sql`
- `lcs/schemas/lcs_schema_v2b.sql`

---

## 5. Trust Boundaries & Known Limitations

- **Host-reported provenance:** Native specialist execution and collective synchronization acknowledgments are validated against recorded run history, not cryptographically attested by the host runtime.
- **Cross-host live acceptance:** Live native runs are completed on Google Antigravity; Codex, OpenCode, and Claude Code live interactive acceptances remain open.
- **External acquisition governance:** Default `CALL_ME_ACQUISITION_POLICY=ASK` requires explicit user authorization before installing external skills.
- **Optional formal verification:** `fulfillment_gate.antt` is bundled and disabled by default; no mathematical proof completion is claimed until checked with `antt check --no-cache` on a supported toolchain.
- **Cold indexing latency:** First-install indexing of ~1,000+ skills takes ~44 seconds; warm planning runs in ~115ms on 10,000-capability catalogs.
- **Default `PATH` precedence:** Older pre-RC6 global `lcs` binaries on system `PATH` can shadow isolated venvs when invoked directly; generated host integration scripts probe `call-me-plan --help` and `call-me-verify --help`.
