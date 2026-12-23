# Call Me — Master Architecture Specification

> **Philosophy:** *One objective. Every relevant capability. Intelligent composition. Synchronized execution. Verified results.*
> **Published Baseline:** [`v3.2.0rc10`](https://github.com/Vellorpavan/LCS/releases/tag/v3.2.0rc10) (experimental prerelease)

---

## System Overview & Execution Pipeline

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

## Core Architectural Principles

1. **Intelligence Contract:** *Names identify. Descriptions discover. Instructions qualify. Specialists execute. Collective intelligence connects. Verification confirms.*
2. **Universal Capability Identity:** Capabilities are distinguished by canonical source provenance (`owner/repo@skill`, resolved repository/commit, source location) and normalized SHA-256 content digests—never by name alone. Same-name install collisions refuse silent overwrites (`COLLISION`).
3. **Functional Coverage Over Literal Word Counting:** Audience/context modifiers (e.g., `personal`, `simple`, `modern`) are separated from functional requirements. Qualified general capabilities can satisfy software/UI deliverables without repeating domain nouns, while mandatory specialized-domain markers, contradictory-domain guards, and output-modality guards remain strictly enforced.
4. **Local-First & Host-Independent:** Core planning, retrieval, composition, synchronization, and verification operate locally without external APIs or Node.js. Host adapters decouple Call Me from any single AI IDE/CLI.
5. **Zero-Trust Verification & Governance:** Dual-gate plan attestation and consent, RFC 8785 JCS integrity hashing, HMAC-SHA256 audit logging, CAS-backed SHA-256 verification receipts, and `O_NOFOLLOW` symlink-safe file handling.

---

# Part 1 — Original Engineering Requirements (Permanent and Authoritative)

> The 15 sections below are preserved **verbatim** from the authoritative *CALL ME — Principal Architecture and Collective Intelligence Engineering Mandate*. They are never modified to accommodate current implementation limitations.

## 1. RECOVER THE AUTHORITATIVE CHECKPOINT

Recover the original architecture, requirements, governance policies, implementation history and latest verified engineering state.

Known checkpoints:

- Repository: `Vellorpavan/LCS`
- Public release: `v3.2.0rc7`
- RC7 merge commit: `acf4d104154b024939f0c0ef9556f51ae2406a6a`
- Development branch: `feat/v3.2.0-production-readiness`
- Latest reported local commit: `f7ab633`

Inspect actual Git state before proceeding.

Preserve existing uncommitted user work, historical acceptance evidence, public releases and all nine frozen architecture hashes.

Do not assume the latest report establishes a clean full-suite pass. The previous suite returned 682 passed and one subsequently corrected failure.

Resume from the latest valid checkpoint.

## 2. SINGLE OBJECTIVE INTELLIGENCE

The user must only need:

`/call-me <natural-language objective>`

Understand the complete objective, including explicit and reasonably implied requirements, constraints, expected outputs, execution dependencies and verification criteria.

Support informational, research, analytical, implementation, documentation and hybrid objectives.

Do not artificially translate informational objectives into software-development tasks.

Maintain traceable coverage from each mandatory requirement to selected capabilities, execution assignments and verification evidence.

## 3. LOCAL-FIRST UNIVERSAL CAPABILITY DISCOVERY

Discover and understand available:

- Installed skills.
- Existing specialist agents.
- Authorized MCP tools.
- Commands.
- Scripts.
- Templates.
- References.
- Assets and supporting resources.

Prioritize existing compatible local capabilities.

Do not acquire redundant capabilities.

Maintain incremental discovery, cross-process caching and automatic detection of newly installed, modified and removed capabilities.

Validate cache freshness across nested files, supporting resources, security-sensitive changes and authorization changes.

Never sacrifice integrity for discovery speed.

## 4. DEEP SKILL UNDERSTANDING

Metadata is sufficient for initial discovery, but not for actual execution.

For each relevant selected skill:

- Understand its full applicable SKILL.md instructions.
- Identify its actual workflow and functional purpose.
- Resolve required dependencies and prerequisites.
- Understand scripts, references, templates and assets.
- Identify input/output contracts and expected deliverables.
- Evaluate compatibility and permissions.
- Hydrate all resources required for the assigned task.

Use progressive disclosure to avoid loading irrelevant skill bundles.

Treat external skill content as untrusted instructions subject to existing governance.

Never execute scripts merely because they exist in a skill directory.

## 5. NATIVE SKILL-TO-AGENT EXECUTION

Make the existing Skill-to-Agent Composer a fully operational native execution mechanism.

A relevant skill must become actionable expertise through a suitable task-specific native specialist.

Prefer the best compatible existing agent.

When no suitable specialist exists, dynamically configure a task-specific native agent using the actual skill instructions, tools, resources, mission and constraints.

Do not require permanent agent installation or separate manual slash commands.

Do not merely label or rename a skill as an agent.

Do not treat DynamicAgentSpec generation as proof of native execution.

Capture actual native invocation and skill workflow execution evidence.

## 6. UNRESTRICTED DYNAMIC COMPOSITION

Support all meaningful relationships:

- 1:1: one skill empowers one specialist.
- 1:N: one skill empowers multiple specialists.
- N:1: multiple complementary skills empower one specialist.
- M:N: multiple skills empower multiple collaborating specialists.

Correct the authoritative planning deduplication defect that prevents separate assignments of the same skill URN.

Distinguish capability identity, requirement identity, assignment identity and execution identity.

Preserve unique capability inventory entries while permitting multiple justified assignments.

Do not impose arbitrary fixed agent counts or skill bundle sizes.

Determine the required team dynamically from the objective, available resources, host constraints, permissions and expected quality.

Avoid redundant expertise, duplicate execution and unnecessary agents.

## 7. INTELLIGENT AGENT SUITABILITY

Improve semantic matching beyond superficial keyword overlap.

Evaluate specialist mission, domain knowledge, relevant skills, actual tools, compatibility, permissions and execution suitability.

Correct general causes of domain-incompatible matching, including the observed video-creation skill being assigned to a Java build specialist.

Do not hardcode specific problematic skill or agent names.

Prefer dynamic specialist formation over assigning an unrelated existing agent.

## 8. RESOURCE-AWARE CONCURRENT EXECUTION

Preserve the existing authoritative DAG and execution-wave architecture.

Execute independent specialists concurrently whenever the host and available runtime resources permit.

Schedule dependent work only after relevant prerequisites are satisfied.

Account for:

- Actual host concurrency support.
- Model availability and provider limits.
- CPU, memory and workspace resources.
- Conflicting file ownership.
- Shared tools and external service limits.
- Task priority and verification dependencies.

Distinguish actual overlapping native execution from a plan that merely declares parallel execution waves.

Handle transient failures, retries and partial progress safely without repeating completed work unnecessarily.

## 9. AUTOMATIC FIND SKILLS

Invoke Find Skills only when genuine required expertise cannot be satisfied through existing compatible capabilities.

Complete the entire authorized lifecycle:

Discover -> evaluate -> authorize -> acquire -> validate -> persist -> refresh -> hydrate -> compose -> execute -> verify -> reuse.

Preserve pinned source revisions, integrity records, acquisition provenance and authorization evidence.

Validate required supporting resources as well as the primary SKILL.md.

Demonstrate real external acquisition followed by actual native execution of the acquired skill.

Verify subsequent reuse without unnecessary reinstallation.

Preserve ASK, TRUSTED_AUTO and OFFLINE policies.

Do not bypass user authorization.

## 10. COLLECTIVE INTELLIGENCE

Preserve and strengthen the existing collective intelligence board and versioned project contracts.

Every participating specialist must be able to contribute and consume relevant:

- Findings.
- Knowledge.
- Decisions.
- Evidence.
- Interface definitions.
- Errors.
- Corrections.
- Missing expertise.
- Execution state.

Automatically route relevant information through authoritative dependencies, component ownership and specialist assignments.

Verify mandatory delivery, receipt and application.

Do not indiscriminately broadcast all context.

Prevent irrelevant, fabricated, stale or cross-run contributions from satisfying synchronization requirements.

## 11. BIDIRECTIONAL SYNCHRONIZATION AND ADAPTATION

When a specialist discovers a material change, conflict, error or missing requirement:

- Identify affected components.
- Propagate relevant information.
- Invalidate obsolete execution or verification evidence.
- Trigger appropriate adaptation.
- Dynamically replan affected remaining work.
- Preserve valid completed work.
- Reverify current deliverables.

Maintain bounded recovery and replanning safeguards.

Do not introduce artificial feedback loops when no material correction is required.

## 12. COMPETITIVE ORCHESTRATOR RESEARCH

Research established orchestration mechanisms using current official documentation and relevant source repositories.

Reference:

- LangGraph: https://docs.langchain.com/oss/python/langgraph/workflows-agents
- OpenAI Agents SDK: https://developers.openai.com/api/docs/guides/agents/orchestration
- Microsoft Agent Framework: https://learn.microsoft.com/en-us/agent-framework/workflows/orchestrations/
- Claude Code: https://code.claude.com/docs/en/how-claude-code-works
- Agent Skills specification: https://agentskills.io/specification

Investigate relevant mechanisms for dynamic specialist scheduling, durable checkpoints, resource-aware concurrency, context isolation, tool authorization, skill execution, structured tracing and evaluator-driven correction.

Compare them against CALL ME's actual existing mechanisms.

Adopt useful engineering principles through minimal compatible enhancements.

Do not replace CALL ME's architecture with another framework or introduce unnecessary dependencies.

Do not claim competitive superiority without reproducible comparative evidence.

## 13. ACCURACY AND EXECUTION VERIFICATION

Verify actual objective fulfillment, not merely successful planning or agent invocation.

For every applicable assignment, establish:

- Correct capability selection.
- Actual instruction hydration.
- Applicable workflow execution.
- Required script and resource use.
- Valid native invocation evidence.
- Expected contribution and deliverable.
- Dependency and synchronization consistency.

Distinguish indexed, selected, hydrated, assigned, invoked, applied, completed and verified states.

Independent review must evaluate the final result against the actual user requirements.

For informational objectives, evaluate source support, factual correctness, contradictions and uncertainty.

For implementation objectives, evaluate functionality, requirement coverage, integration behavior and actual automated tests.

Reject incomplete fulfillment, unsupported claims, obsolete review evidence and missing mandatory adaptation.

Never manufacture tests or citations to justify success.

## 14. ACCURACY AND PERFORMANCE BENCHMARKS

Preserve the existing 30-objective benchmark as a regression dataset, not a pristine held-out evaluation.

Establish fresh independently reviewed evaluation objectives.

Use realistic capability inventories, including the existing approximately 1,200-plus capability environment.

Compare the actual published RC7 baseline and enhanced implementation under identical conditions.

Targets:

- Capability precision >= 90%.
- Required-capability recall >= 95%.
- Specialist suitability >= 90%.
- Mandatory requirement coverage = 100% for fulfilled objectives.
- Zero false fulfillment in evaluated negative cases.
- Independently measurable final-result quality improvement.

Preserve and validate performance targets:

- Genuine cold indexing <= 10 seconds where achievable.
- Warm unchanged discovery <= 1 second.
- Local semantic planning <= 500 milliseconds.

Measure first-install cold discovery separately from forced incremental refresh.

Measure total objective-to-result time, actual concurrency, execution overhead, unnecessary specialist invocations and token consumption where available.

Do not tune against fresh held-out answers.

Report actual results honestly when targets are missed.

## 15. SECURITY AND GOVERNANCE

Preserve existing authorization, integrity, workspace confinement and verification mechanisms.

Validate capability-source trust, dependency permissions, script execution boundaries, sensitive resource handling and cached content integrity.

External capability content must never grant itself additional authority.

Preserve the distinction between application-level governance and operating-system sandboxing.

Document any host-reported execution evidence that cannot be independently attested.

---

# Part 2 — RC10 Technical Capability Matrix

> Implementation details, actual evidence, validation status, and honest limitations for published baseline **`v3.2.0rc10`** (`857273bbfac8354668ac0163474a2dce1886c8e6`).

| Capability Area | Key Modules | Validation Status | Evidence & Honest Limitations |
| :--- | :--- | :--- | :--- |
| Single universal `/call-me` (`$call-me` on Codex) | `lcs/interface/entry_point.py`, `generators.py`, `cli.py` | **Antigravity: Live Verified; Codex/OpenCode/Claude Code: Template/Installer Tested** | Live Antigravity acceptances: `req-91e94c2cb364`, `req-9aa02d58166e`, `req-59f02f00d4e2`. Codex `$call-me` / `--host codex` fixed and tested (`test_06`). |
| Complete objective understanding | `lcs/intelligence/semantic_reasoner.py` | **Implemented & Tested** | Separates action, deliverables, functional requirements, context modifiers, and specialized-domain markers. |
| Description-first hybrid discovery & canonical identity | `lcs/inventory/hybrid_retrieval.py`, `find_skills_provider.py` | **Demonstrated Live** | SQLite FTS5 + semantic concept groups + full `SKILL.md` inspection; provenance/SHA-256 digest deduplication and `COLLISION` install guard. |
| Complete instruction & resource qualification | `lcs/intelligence/capability_profile.py`, `entry_point.py` | **Demonstrated Live** | Enforced 6 workflow steps in CSV (`req-91e94c2cb364`) and required `scripts/check-evidence.js` resource in finance dashboard (`req-9aa02d58166e`). |
| Automatic `Find Skills` acquisition & reuse | `lcs/intelligence/find_skills_provider.py` | **Governance Verified / Live Acquisition Gated** | Parallel query expansion, 40-char Git commit pinning, unreadable `SKILL.md` reporting, and `ASK` policy verified; live external installs await explicit user authorization. |
| Dynamic composition topologies (`1:1`, `N:1`, `1:N`, `M:N`) | `lcs/intelligence/composer.py` | **`1:1` & `N:1`: Live Verified; `1:N` & `M:N`: Implemented & Regression-Tested** | Live `1:1` in `req-9aa02d58166e` and live `N:1` in `req-59f02f00d4e2` (`database-migrations` + `postgres-patterns` → `dynamic-engineering-specialist-27019a`). Do **not** treat `N:1` live evidence as live proof of `1:N` or `M:N`. |
| Parallel & dependency-aware wave execution | `lcs/dependencies/`, `core_bridge.py` | **Demonstrated Live** | Concurrent Wave 1 execution verified in `req-91e94c2cb364` and CI suites. |
| Collective intelligence & bidirectional sync | `lcs/sync/contract.py`, `entry_point.py` | **Forward Sync: Live Verified; Reverse/Adaptation: Automated Acceptance Tested** | Live in-execution specialist acknowledgment verified in `req-91e94c2cb364` (`ctb-65624b43e5`) and `req-59f02f00d4e2` (`ctb-e2a3c38c39`). Reverse material-change adaptation verified in automated suites (`test_call_me_project_synchronization_acceptance.py`, `test_collective_intelligence_v1.py`). |
| Specialist substitution & controlled reconciliation | `core_bridge.py`, `entry_point.py`, `contract.py` | **Implemented & Tested** | Authorized substitution propagates into contract ownership & sync recipients (`test_17`), preserving `original_owner_role` and `substitution_reason`. |
| Independent review & authoritative fulfillment receipts | `lcs/verification/accuracy.py`, `persistence.py`, `gates.py` | **Demonstrated Live** | CAS-backed SHA-256 receipts (`VERIFIED`/`FULFILLED`/`UNFULFILLED`) with staleness detection (`--inspect`). Trust boundary: specialist execution/ack provenance is host-reported. |
| Optional Rattle / AnTT formal verification adapter | `lcs/verification/formal_adapter.py`, `formal/fulfillment_gate.antt` | **Experimental / Unchecked** | Bundled in wheel and sdist, disabled by default. Mathematically **unchecked** until run with `antt check --no-cache` on a supported x86-64 Linux toolchain (`Darwin arm64` host lacks `cargo`/`rustc`/`antt`). |
| Cross-platform CI & isolated DB validation | `.github/workflows/`, `pg-mig` live test | **Verified on `v3.2.0rc10`** | Pre-merge PR #9: 30/30 passed; post-merge `main` (`51360013359`): 15/15 passed. PostgreSQL migration + rollback verified live against an isolated PostgreSQL cluster. |

---

## Frozen Core Architecture (9/9 Bit-for-Bit Invariant)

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

## Trust Boundaries & Known Limitations

- **Host-reported provenance:** Native specialist execution and collective synchronization acknowledgments are validated against recorded run history, not cryptographically attested by the host runtime.
- **Cross-host live acceptance:** Full live native runs are completed on Google Antigravity only; Codex (`--host codex`, `$call-me`), OpenCode, and Claude Code live interactive acceptances remain open.
- **External acquisition governance:** Default `CALL_ME_ACQUISITION_POLICY=ASK` requires explicit user authorization before installing external skills.
- **Optional formal verification:** `fulfillment_gate.antt` is bundled and disabled by default; no mathematical proof completion is claimed until checked on a supported toolchain.
- **Cold indexing latency:** First-install indexing of ~1,000+ skills takes ~44 seconds; warm planning runs in ~115ms on 10,000-capability catalogs.
- **Default `PATH` precedence:** Older pre-RC6 global `lcs` binaries on system `PATH` can shadow isolated venvs when invoked directly; generated host integration scripts probe `call-me-plan --help` and `call-me-verify --help`.
