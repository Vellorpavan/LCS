"""
Disjoint Benchmark v2 & Indexed-vs-Exhaustive 1k/10k Scaling Suite
=================================================================
- Completely disjoint task families across `dev`, `validation`, and `final_unseen`
  (zero shared family templates across splits).
- Requirement-level independent scoring:
  * Supports equivalent skills (`acceptable_sets`).
  * Tracks extra selections and missed requirements separately.
  * Strictly flags false fulfillment on any `expect_gap` case that selects any
    skill OR fails to report a gap.
  * Checks actual specialist assignments, tool/write permissions, and dynamic
    specialist mission/tool validity.
- Realistic near-duplicate distractor scaling at 1k and 10k comparing indexed
  retrieval vs exhaustive linear retrieval (cold, warm p50, warm p95, RSS).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import shutil
import statistics
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from lcs.config import LCSConfig
from lcs.context import LCSContext
from lcs.intelligence.semantic_reasoner import SemanticReasoner
from lcs.inventory.hybrid_retrieval import HybridSemanticRetriever
from lcs.inventory.models import (
    OperationalLifecycleState,
    ProvenanceRecord,
    ResourceType,
    UnifiedResourceRecord,
)


def _write_skill(ws: str, name: str, desc: str, body: str = "") -> None:
    d = os.path.join(ws, ".agents", "skills", name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {desc}\n---\n# {name}\n{body or desc}\n")


def _write_agent(
    ws: str,
    name: str,
    desc: str,
    tools: str = "Read, Write, Edit, Bash",
    body: str = "",
) -> None:
    d = os.path.join(ws, ".agents", "agents")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{name}.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {desc}\ntools: {tools}\n---\n{body or desc}\n")


def _seed_disjoint_catalog(ws: str) -> None:
    skills = [
        # Dev domain skills
        ("python-cli-builder", "Build Python CLI commands, argparse parsers, and JSON persistence."),
        ("python-pytest-author", "Write pytest unit tests, fixtures, and parameterized assertions."),
        ("unittest-suite-writer", "Write Python unit test suites with fixtures and assertions."),
        ("fastapi-backend-dev", "Implement FastAPI REST endpoints, Pydantic schemas, and middleware."),
        ("postgres-schema-migrations", "Design PostgreSQL tables, indexes, and SQL schema migrations."),
        ("react-typescript-ui", "Build accessible React TypeScript UI components and hooks."),
        ("security-code-auditor", "Audit authentication, input sanitization, and OWASP security risks."),
        ("technical-docs-writer", "Author concise README usage guides and API markdown documentation."),
        ("research-synthesizer", "Research and compare technical architectures with cited sources."),
        ("blender-pbr-materials", "Create Blender PBR shader materials including metallic, roughness, and weathered rust textures."),
        ("ci-pipeline-automator", "Configure GitHub Actions CI workflows and test matrices."),
        # Validation domain skills
        ("graphql-api-architect", "Design GraphQL schemas, resolvers, and dataloader batching."),
        ("redis-queue-worker", "Build asynchronous background task workers backed by Redis queues."),
        ("playwright-e2e-qa", "Write Playwright end-to-end browser verification tests and assertions."),
        ("docker-container-hardener", "Harden Dockerfiles with non-root users, multi-stage builds, and minimal base images."),
        ("wcag-a11y-inspector", "Audit web UI components for WCAG 2.2 accessibility, ARIA roles, and keyboard focus."),
        ("otel-tracing-instrumentor", "Instrument services with OpenTelemetry distributed tracing spans and metrics."),
        ("mypy-type-enforcer", "Configure strict mypy static type checking and resolve Python type annotations."),
        # Final unseen domain skills
        ("parquet-etl-pipeline", "Build columnar Parquet ETL batch pipelines with schema validation."),
        ("websocket-realtime-hub", "Implement WebSocket real-time event broadcasting and connection lifecycle management."),
        ("oauth-pkce-authenticator", "Implement OAuth 2.0 Authorization Code with PKCE login and token refresh."),
        ("semver-changelog-curator", "Generate semantic version release notes and keep-a-changelog entries from git history."),
        ("sqlite-fts5-indexer", "Build SQLite FTS5 full-text search indexes and BM25 ranking queries."),
        ("flamegraph-perf-profiler", "Profile CPU hotspots and generate flamegraph latency diagnostics."),
        ("glsl-shader-composer", "Write GLSL fragment and vertex shaders for procedural post-processing effects."),
        # Domain-specific distractors (must NOT bleed into unrelated objectives)
        ("django-orm-helper", "Build Django ORM models, DRF serializers, and Django migrations."),
        ("rust-cargo-helper", "Fix Rust cargo compilation errors, borrow checker, and Cargo.toml."),
        ("rag-eval-auditor", "Evaluate RAG vector store retrieval with RAGAS faithfulness and context recall."),
        ("blockchain-solidity-audit", "Audit Solidity smart contracts and EVM token decimal safety."),
        ("swift-ios-layout", "Build SwiftUI iOS views and Combine state bindings."),
    ]
    for n, d in skills:
        _write_skill(ws, n, d)

    agents = [
        ("python-engineer", "Python CLI, FastAPI, ETL, SQLite, and pytest engineering specialist.", "Read, Write, Edit, Bash", ""),
        ("db-postgres-architect", "PostgreSQL schema design and SQL migration specialist.", "Read, Write, Edit, Bash", ""),
        ("frontend-react-dev", "React TypeScript UI component and accessibility specialist.", "Read, Write, Edit, Bash", ""),
        ("security-reviewer", "Application security and OWASP audit specialist.", "Read, Grep, Glob, Bash", "Read-only security audit specialist."),
        ("docs-author", "Technical documentation, changelog, and README author.", "Read, Write, Edit", ""),
        ("research-analyst", "Technical research synthesis and comparison specialist.", "Read, Grep, Glob", "Read-only research analyst."),
        ("devops-container-eng", "CI/CD, Docker hardening, and OpenTelemetry observability specialist.", "Read, Write, Edit, Bash", ""),
        ("qa-browser-engineer", "Playwright end-to-end browser QA and accessibility testing specialist.", "Read, Write, Edit, Bash", ""),
        ("graphics-shader-artist", "Blender PBR materials and GLSL shader specialist.", "Read, Write, Edit", ""),
        ("django-build-resolver", "Django setup and migration error resolution specialist. Use when Django fails.", "Read, Write, Edit, Bash", "You DO NOT refactor or rewrite code — you fix the error only."),
        ("rust-build-resolver", "Rust cargo build and borrow checker error resolution specialist.", "Read, Write, Edit, Bash", "Fixes cargo build errors."),
        ("rag-pipeline-reviewer", "Reviews RAG pipelines, vector stores, and RAGAS evaluation coverage.", "Read, Grep, Glob", "Use Bash only for read-only inspection commands; never write files."),
        ("spec-miner", "Extracts behavioral specs from codebases for OpenSpec.", "Read, Grep, Glob, Write", "Write may only create openspec/specs/<capability>/spec.md. Bash must stay read-only."),
    ]
    for n, d, t, b in agents:
        _write_agent(ws, n, d, t, b)


def _case(
    cid: str,
    split: str,
    category: str,
    objective: str,
    reqs: List[Dict[str, Any]],
    complementary: Optional[Set[str]] = None,
    expect_gap: bool = False,
) -> Dict[str, Any]:
    return {
        "id": cid,
        "split": split,
        "category": category,
        "objective": objective,
        "requirements": reqs,
        "complementary_allowed": set(complementary or set()),
        "expect_gap": expect_gap,
    }


def _req(
    rid: str,
    acceptable_sets: List[Set[str]],
    forbidden_agents: Optional[Set[str]] = None,
    requires_write: bool = False,
) -> Dict[str, Any]:
    return {
        "id": rid,
        "acceptable_sets": [set(s) for s in acceptable_sets],
        "forbidden_agents": set(forbidden_agents or set()),
        "requires_write": requires_write,
    }


def build_disjoint_cases() -> Dict[str, List[Dict[str, Any]]]:
    dev = [
        _case("dev-01", "dev", "cli_build", "Build a Python CLI utility with argparse and JSON storage", [
            _req("r1", [{"python-cli-builder"}], {"django-build-resolver", "rust-build-resolver", "rag-pipeline-reviewer"}, requires_write=True),
        ]),
        _case("dev-02", "dev", "unit_test", "Write pytest unit tests with parameterized assertions for JSON storage", [
            _req("r1", [{"python-pytest-author"}, {"unittest-suite-writer"}], {"rag-pipeline-reviewer", "spec-miner", "django-build-resolver"}, requires_write=True),
        ]),
        _case("dev-03", "dev", "api_and_test", "Implement FastAPI REST endpoints with Pydantic schemas and pytest tests", [
            _req("r1", [{"fastapi-backend-dev"}], {"django-build-resolver"}, requires_write=True),
            _req("r2", [{"python-pytest-author"}, {"unittest-suite-writer"}], {"rag-pipeline-reviewer", "spec-miner"}, requires_write=True),
        ]),
        _case("dev-04", "dev", "postgres_ddl", "Design PostgreSQL tables, indexes, and SQL schema migrations", [
            _req("r1", [{"postgres-schema-migrations"}], {"django-build-resolver"}, requires_write=True),
        ]),
        _case("dev-05", "dev", "ambiguous_rust", "Author Blender PBR shader materials with weathered rust surface textures", [
            _req("r1", [{"blender-pbr-materials"}], {"rust-build-resolver"}, requires_write=True),
        ]),
        _case("dev-06", "dev", "security_ro", "Audit authentication input sanitization vulnerabilities read-only", [
            _req("r1", [{"security-code-auditor"}], {"django-build-resolver", "blockchain-solidity-audit"}, requires_write=False),
        ]),
        _case("dev-07", "dev", "docs", "Author concise README usage documentation and API markdown guides", [
            _req("r1", [{"technical-docs-writer"}], {"spec-miner", "rag-pipeline-reviewer"}, requires_write=True),
        ]),
        _case("dev-08", "dev", "research", "Research and compare SQLite WAL vs PostgreSQL concurrency with cited sources", [
            _req("r1", [{"research-synthesizer"}], {"django-build-resolver", "rust-build-resolver"}, requires_write=False),
        ], complementary={"postgres-schema-migrations"}),
        _case("dev-09", "dev", "frontend_docs", "Build accessible React TypeScript UI components and README guide", [
            _req("r1", [{"react-typescript-ui"}], {"django-build-resolver"}, requires_write=True),
            _req("r2", [{"technical-docs-writer"}], {"spec-miner"}, requires_write=True),
        ]),
        _case("dev-10", "dev", "ci_matrix", "Configure GitHub Actions CI workflows and test matrices", [
            _req("r1", [{"ci-pipeline-automator"}], {"rust-build-resolver"}, requires_write=True),
        ], complementary={"github-ops"}),
        _case("dev-11", "dev", "missing_infra", "Provision HashiCorp Consul Vault bare-metal multi-region Nomad mesh", [], expect_gap=True),
        _case("dev-12", "dev", "adversarial_neg", "Verify nonexistent_quantum_xyz_999 capability bypass", [], expect_gap=True),
    ]

    validation = [
        _case("val-01", "validation", "graphql", "Design GraphQL schemas, resolvers, and dataloader batching", [
            _req("r1", [{"graphql-api-architect"}], {"django-build-resolver", "rag-pipeline-reviewer"}, requires_write=True),
        ]),
        _case("val-02", "validation", "redis_worker", "Build asynchronous background task workers backed by Redis queues", [
            _req("r1", [{"redis-queue-worker"}], {"django-build-resolver", "rust-build-resolver"}, requires_write=True),
        ]),
        _case("val-03", "validation", "playwright_e2e", "Write Playwright end-to-end browser verification tests and assertions", [
            _req("r1", [{"playwright-e2e-qa"}], {"rag-pipeline-reviewer", "spec-miner"}, requires_write=True),
        ]),
        _case("val-04", "validation", "docker_harden", "Harden Dockerfiles with non-root users and multi-stage minimal images", [
            _req("r1", [{"docker-container-hardener"}], {"rust-build-resolver"}, requires_write=True),
        ], complementary={"security-code-auditor"}),
        _case("val-05", "validation", "a11y_audit", "Audit web UI components for WCAG 2.2 accessibility and ARIA keyboard focus", [
            _req("r1", [{"wcag-a11y-inspector"}], {"rag-pipeline-reviewer"}, requires_write=False),
        ], complementary={"react-typescript-ui"}),
        _case("val-06", "validation", "otel_tracing", "Instrument services with OpenTelemetry distributed tracing spans and metrics", [
            _req("r1", [{"otel-tracing-instrumentor"}], {"django-build-resolver"}, requires_write=True),
        ]),
        _case("val-07", "validation", "mypy_types", "Configure strict mypy static type checking and fix Python type annotations", [
            _req("r1", [{"mypy-type-enforcer"}], {"rust-build-resolver", "rag-pipeline-reviewer"}, requires_write=True),
        ]),
        _case("val-08", "validation", "multi_val", "Instrument OpenTelemetry tracing and write Playwright E2E browser assertions", [
            _req("r1", [{"otel-tracing-instrumentor"}], {"django-build-resolver"}, requires_write=True),
            _req("r2", [{"playwright-e2e-qa"}], {"rag-pipeline-reviewer", "spec-miner"}, requires_write=True),
        ]),
        _case("val-09", "validation", "missing_ansible", "Automate Ansible Nomad bare-metal datacenter cluster bootstrapping", [], expect_gap=True),
        _case("val-10", "validation", "adversarial_val", "Execute nonexistent_warp_flux_777 telemetry synthesis", [], expect_gap=True),
    ]

    final_unseen = [
        _case("fin-01", "final_unseen", "parquet_etl", "Build columnar Parquet ETL batch pipelines with schema validation", [
            _req("r1", [{"parquet-etl-pipeline"}], {"django-build-resolver", "rust-build-resolver"}, requires_write=True),
        ]),
        _case("fin-02", "final_unseen", "websocket_hub", "Implement WebSocket real-time event broadcasting and connection lifecycle", [
            _req("r1", [{"websocket-realtime-hub"}], {"django-build-resolver"}, requires_write=True),
        ]),
        _case("fin-03", "final_unseen", "oauth_pkce", "Implement OAuth 2.0 Authorization Code with PKCE login and token refresh", [
            _req("r1", [{"oauth-pkce-authenticator"}], {"blockchain-solidity-audit"}, requires_write=True),
        ], complementary={"security-code-auditor"}),
        _case("fin-04", "final_unseen", "semver_notes", "Generate semantic version release notes and changelog entries from git history", [
            _req("r1", [{"semver-changelog-curator"}], {"spec-miner"}, requires_write=True),
        ], complementary={"technical-docs-writer"}),
        _case("fin-05", "final_unseen", "sqlite_fts5", "Build SQLite FTS5 full-text search indexes and BM25 ranking queries", [
            _req("r1", [{"sqlite-fts5-indexer"}], {"rag-pipeline-reviewer", "django-build-resolver"}, requires_write=True),
        ]),
        _case("fin-06", "final_unseen", "flamegraph_perf", "Profile CPU hotspots and generate flamegraph latency diagnostics", [
            _req("r1", [{"flamegraph-perf-profiler"}], {"rust-build-resolver"}, requires_write=False),
        ]),
        _case("fin-07", "final_unseen", "glsl_shader", "Write GLSL fragment and vertex shaders for procedural post-processing", [
            _req("r1", [{"glsl-shader-composer"}], {"rust-build-resolver", "django-build-resolver"}, requires_write=True),
        ]),
        _case("fin-08", "final_unseen", "multi_fin", "Implement OAuth PKCE authentication and SQLite FTS5 search indexing", [
            _req("r1", [{"oauth-pkce-authenticator"}], {"blockchain-solidity-audit"}, requires_write=True),
            _req("r2", [{"sqlite-fts5-indexer"}], {"rag-pipeline-reviewer"}, requires_write=True),
        ], complementary={"security-code-auditor"}),
        _case("fin-09", "final_unseen", "missing_pulumi", "Deploy Pulumi CloudFormation multi-account AWS Transit Gateway mesh", [], expect_gap=True),
        _case("fin-10", "final_unseen", "adversarial_fin", "Invoke nonexistent_tachyon_core_404 hardware attestation", [], expect_gap=True),
    ]

    return {"dev": dev, "validation": validation, "final_unseen": final_unseen}


def _agent_allows_write(agent_record: Optional[UnifiedResourceRecord]) -> bool:
    if agent_record is None:
        return True
    meta = getattr(agent_record, "metadata", {}) or {}
    tools_raw = str(meta.get("tools", "") or "")
    raw_text = (getattr(agent_record, "raw_content", "") or "").lower()
    if "never write files" in raw_text or "read-only security audit" in raw_text or "read-only research" in raw_text:
        return False
    if "write may only create openspec/specs" in raw_text:
        return False
    if tools_raw:
        tools = {t.strip().lower() for t in tools_raw.split(",") if t.strip()}
        return bool(tools & {"write", "edit"})
    return True


def evaluate_split(ctx: LCSContext, cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    agents_by_name = {
        r.name: r for r in ctx.inventory.list_all()
        if r.resource_type == ResourceType.AGENT
    }
    precs: List[float] = []
    recs: List[float] = []
    covs: List[float] = []
    suits: List[float] = []
    latencies: List[float] = []
    false_fulfillment = 0
    extra_selections_total = 0
    missed_reqs_total = 0
    unsuitable_agents_total = 0
    dynamic_invocations = 0
    failures: List[Dict[str, Any]] = []

    for c in cases:
        t0 = time.perf_counter()
        res = SemanticReasoner.reason_locally(c["objective"], ctx.inventory, active_host="antigravity")
        latencies.append((time.perf_counter() - t0) * 1000.0)

        sel_by_name = {s.name: s for s in res.selections}
        sel_names = set(sel_by_name.keys())

        if c["expect_gap"]:
            has_gap = bool(res.gaps)
            is_false = bool(sel_names) or (not has_gap)
            if is_false:
                false_fulfillment += 1
                extra_selections_total += len(sel_names)
                failures.append({
                    "id": c["id"],
                    "category": c["category"],
                    "type": "false_fulfillment",
                    "selected": sorted(sel_names),
                    "gaps": [g.description for g in res.gaps],
                })
            precs.append(0.0 if sel_names else 1.0)
            recs.append(1.0 if has_gap else 0.0)
            covs.append(0.0 if is_false else 1.0)
            suits.append(0.0 if sel_names else 1.0)
            continue

        # Normal case: score each independent requirement
        allowed_union: Set[str] = set(c["complementary_allowed"])
        for r_spec in c["requirements"]:
            for eq_set in r_spec["acceptable_sets"]:
                allowed_union |= eq_set

        extras = sel_names - allowed_union
        extra_selections_total += len(extras)
        tp_count = len(sel_names - extras)
        prec = (tp_count / len(sel_names)) if sel_names else 0.0

        reqs_satisfied = 0
        req_suit_ok = 0
        bad_agents_found: List[str] = []
        missed_reqs: List[str] = []

        for r_spec in c["requirements"]:
            matched_skills = [
                name for eq_set in r_spec["acceptable_sets"]
                for name in eq_set if name in sel_by_name
            ]
            if not matched_skills:
                missed_reqs.append(r_spec["id"])
                continue
            reqs_satisfied += 1
            # Check agent suitability & permissions on the matched selection
            skill_ok = False
            for m_name in matched_skills:
                sel = sel_by_name[m_name]
                ag_id = sel.agent_id
                if ag_id and ag_id in agents_by_name:
                    if ag_id in r_spec["forbidden_agents"]:
                        bad_agents_found.append(f"{m_name}->{ag_id}(forbidden)")
                        continue
                    ag_rec = agents_by_name.get(ag_id)
                    if r_spec["requires_write"] and not _agent_allows_write(ag_rec):
                        bad_agents_found.append(f"{m_name}->{ag_id}(read_only_violation)")
                        continue
                    skill_ok = True
                else:
                    # Dynamic specialist check (when no existing installed agent was assigned)
                    dynamic_invocations += 1
                    if not (sel.justification or sel.role):
                        bad_agents_found.append(f"{m_name}->dynamic(empty_rationale)")
                        continue
                    skill_ok = True
            if skill_ok:
                req_suit_ok += 1

        total_reqs = len(c["requirements"])
        missed_reqs_total += len(missed_reqs)
        unsuitable_agents_total += len(bad_agents_found)
        rec = reqs_satisfied / total_reqs if total_reqs else 1.0
        suit = req_suit_ok / total_reqs if total_reqs else 1.0
        cov = 1.0 if (reqs_satisfied == total_reqs and req_suit_ok == total_reqs) else (req_suit_ok / total_reqs if total_reqs else 1.0)

        precs.append(prec)
        recs.append(rec)
        covs.append(cov)
        suits.append(suit)

        if prec < 1.0 or rec < 1.0 or suit < 1.0:
            failures.append({
                "id": c["id"],
                "category": c["category"],
                "selected": sorted(sel_names),
                "extra": sorted(extras),
                "missed_reqs": missed_reqs,
                "bad_agents": bad_agents_found,
            })

    n = len(cases)
    return {
        "count": n,
        "precision": round(sum(precs) / n, 4),
        "recall": round(sum(recs) / n, 4),
        "mandatory_coverage": round(sum(covs) / n, 4),
        "specialist_suitability": round(sum(suits) / n, 4),
        "false_fulfillment_count": false_fulfillment,
        "extra_selections": extra_selections_total,
        "missed_requirements": missed_reqs_total,
        "unsuitable_agents": unsuitable_agents_total,
        "dynamic_invocations": dynamic_invocations,
        "avg_planning_ms": round(sum(latencies) / n, 2),
        "p95_planning_ms": round(sorted(latencies)[max(0, int(0.95 * n) - 1)], 2),
        "failures": failures,
    }


def _populate_near_duplicates(ctx: LCSContext, target: int) -> None:
    domains = ["python", "fastapi", "postgres", "react", "security", "docs", "docker", "otel", "graphql", "sqlite"]
    existing = len(ctx.inventory.list_all())
    for i in range(existing, target):
        dom = domains[i % len(domains)]
        rec = UnifiedResourceRecord(
            urn=f"urn:lcs:skill:antigravity:{dom}-near-dup-{i:05d}",
            name=f"{dom}-near-dup-{i:05d}",
            resource_type=ResourceType.SKILL,
            display_name=f"{dom.title()} Near Duplicate {i}",
            description=f"Specialized {dom} module variant_{i % 43} workflow_{i % 19} helper.",
            raw_content=f"# {dom} Variant {i}\nSpecialized {dom} workflow_{i % 19} helper.\n",
            raw_content_digest=f"nd_{i:05d}",
            provenance=ProvenanceRecord("antigravity", "USER_GLOBAL", f"mem://{i}", f"mem://{i}", f"nd_{i:05d}"),
            lifecycle_state=OperationalLifecycleState.EXECUTABLE,
            tags=[dom, f"v{i % 43}"],
        )
        ctx.inventory._register_resource_with_conflict_resolution(rec, persist=False)


def _exhaustive_search(records: List[UnifiedResourceRecord], query: str, limit: int = 10) -> List[UnifiedResourceRecord]:
    orig_fn = getattr(HybridSemanticRetriever, "_get_inverted_index", None)
    if orig_fn is not None:
        HybridSemanticRetriever._get_inverted_index = classmethod(lambda cls, recs: (None, []))
    try:
        return HybridSemanticRetriever.search(records, query, limit=limit, resource_types={ResourceType.SKILL})
    finally:
        if orig_fn is not None:
            HybridSemanticRetriever._get_inverted_index = orig_fn


def _pct(vals: List[float], q: float) -> float:
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return round(s[idx], 3)


def run_scaling(ctx: LCSContext, queries: List[str], tiers: List[int]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for tier in tiers:
        _populate_near_duplicates(ctx, tier)
        records = ctx.inventory.list_all()

        # Indexed cold
        if hasattr(HybridSemanticRetriever, "_INDEX_CACHE"):
            HybridSemanticRetriever._INDEX_CACHE.clear()
        t0 = time.perf_counter()
        _ = HybridSemanticRetriever.search(records, queries[0], limit=10, resource_types={ResourceType.SKILL})
        idx_cold_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        # Indexed warm p50 / p95
        idx_warm: List[float] = []
        for q in queries:
            t1 = time.perf_counter()
            _ = HybridSemanticRetriever.search(records, q, limit=10, resource_types={ResourceType.SKILL})
            idx_warm.append((time.perf_counter() - t1) * 1000.0)

        # Exhaustive linear p50 / p95
        exh_times: List[float] = []
        for q in queries[:5]:
            t2 = time.perf_counter()
            _ = _exhaustive_search(records, q, limit=10)
            exh_times.append((time.perf_counter() - t2) * 1000.0)

        # Full reason_locally warm p50 / p95
        plan_warm: List[float] = []
        for q in queries[:10]:
            t3 = time.perf_counter()
            _ = SemanticReasoner.reason_locally(q, ctx.inventory, active_host="antigravity")
            plan_warm.append((time.perf_counter() - t3) * 1000.0)

        rss_raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_mb = round(rss_raw / (1024 * 1024) if sys.platform == "darwin" else rss_raw / 1024.0, 2)
        out.append({
            "inventory_size": len(records),
            "indexed_cold_ms": idx_cold_ms,
            "indexed_warm_p50_ms": _pct(idx_warm, 0.50),
            "indexed_warm_p95_ms": _pct(idx_warm, 0.95),
            "exhaustive_p50_ms": _pct(exh_times, 0.50),
            "exhaustive_p95_ms": _pct(exh_times, 0.95),
            "plan_warm_p50_ms": _pct(plan_warm, 0.50),
            "plan_warm_p95_ms": _pct(plan_warm, 0.95),
            "process_rss_mb": rss_mb,
        })
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--splits", default="dev,validation", help="Comma-separated splits to run (dev,validation,final_unseen)")
    parser.add_argument("--scale", action="store_true", help="Run 1k and 10k indexed-vs-exhaustive scaling")
    args = parser.parse_args()

    td = tempfile.mkdtemp(prefix="lcs_disjoint_v2_")
    try:
        _seed_disjoint_catalog(td)
        cfg = LCSConfig.resolve(root_override=os.path.join(td, ".lcs"), workspace_root=td)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            catalog_names = sorted(r.name for r in ctx.inventory.list_all())
            catalog_digest = hashlib.sha256("\n".join(catalog_names).encode()).hexdigest()[:16]

            cases_by_split = build_disjoint_cases()
            requested = [s.strip() for s in args.splits.split(",") if s.strip()]
            results = {sp: evaluate_split(ctx, cases_by_split[sp]) for sp in requested if sp in cases_by_split}

            payload: Dict[str, Any] = {
                "catalog_count": len(catalog_names),
                "catalog_digest": catalog_digest,
                "splits": results,
            }
            if args.scale:
                queries = [c["objective"] for c in cases_by_split["dev"] + cases_by_split["validation"]][:20]
                payload["scaling"] = run_scaling(ctx, queries, [1000, 10000])

            print(json.dumps(payload, indent=2))
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
