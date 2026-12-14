"""
Frozen Genuinely Unseen Benchmark v3 & Confusing-Distractor 10k Scaling Suite
=============================================================================
- Uses brand-new task families and capabilities not present in the 30-obj,
  105-obj, or disjoint_v2 datasets.
- Expectations are frozen prior to execution (do not tune against results).
- Scalability suite seeds 10,000 capabilities mixing near-duplicates AND
  semantically confusing cross-domain distractors.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import shutil
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from benchmark.evaluate_disjoint_v2 import (
    _agent_allows_write,
    _exhaustive_search,
    _pct,
    _write_agent,
    _write_skill,
    evaluate_split,
)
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


def _seed_unseen_v3_catalog(ws: str) -> None:
    skills = [
        ("webrtc-media-sfu", "Build WebRTC SFU media signaling, ICE/TURN negotiation, and jitter-buffer pipelines."),
        ("kafka-event-sourcing", "Design Apache Kafka event-sourced topics, outbox consumers, and idempotent offsets."),
        ("prometheus-alerting-rules", "Author Prometheus PromQL alerting rules, recording rules, and Alertmanager routes."),
        ("rust-wasm-bindgen", "Compile Rust WebAssembly modules with wasm-bindgen and zero-copy JS interop."),
        ("grpc-protobuf-contracts", "Define gRPC Protobuf v3 service contracts, streaming RPCs, and buf lint rules."),
        ("nginx-tls-gateway", "Configure Nginx reverse-proxy TLS 1.3 termination, HSTS headers, and rate limits."),
        ("clickhouse-rollup-views", "Build ClickHouse MergeTree materialized rollup views for analytical aggregations."),
        ("pydantic-v2-validators", "Implement Pydantic v2 strict BaseModel schemas, field validators, and JSON serialization."),
        ("openapi-sdk-codegen", "Generate typed client SDKs from OpenAPI 3.1 specifications with contract tests."),
        # Semantically confusing local distractors
        ("game-audio-mixer", "Mix WebAudio spatial sound effects and low-latency game audio buffers."),
        ("blender-mesh-gateway", "Export Blender 3D mesh scenes through asset pipeline gateways."),
        ("fhir-clinical-events", "Process HL7 FHIR clinical patient events and HIPAA audit logs."),
        ("solidity-token-bridge", "Audit EVM cross-chain token bridge contracts and Solidity events."),
    ]
    for n, d in skills:
        _write_skill(ws, n, d)

    agents = [
        ("streaming-backend-eng", "WebRTC SFU, Kafka event-sourcing, and gRPC Protobuf specialist.", "Read, Write, Edit, Bash", ""),
        ("systems-rust-eng", "Rust WebAssembly wasm-bindgen and systems compilation specialist.", "Read, Write, Edit, Bash", ""),
        ("infra-observability-eng", "Prometheus alerting, Nginx TLS gateway, and ClickHouse analytics specialist.", "Read, Write, Edit, Bash", ""),
        ("python-api-specialist", "Pydantic v2 validation and OpenAPI SDK codegen specialist.", "Read, Write, Edit, Bash", ""),
        ("rag-pipeline-reviewer", "Reviews RAG pipelines, vector stores, and RAGAS evaluation coverage.", "Read, Grep, Glob", "Use Bash only for read-only inspection commands; never write files."),
        ("spec-miner", "Extracts behavioral specs from codebases for OpenSpec.", "Read, Grep, Glob, Write", "Write may only create openspec/specs/<capability>/spec.md. Bash must stay read-only."),
        ("django-build-resolver", "Django setup and migration error resolution specialist.", "Read, Write, Edit, Bash", "Fixes Django errors only."),
    ]
    for n, d, t, b in agents:
        _write_agent(ws, n, d, t, b)


def build_frozen_unseen_v3_cases() -> List[Dict[str, Any]]:
    def req(rid: str, acc: List[Set[str]], forb: Optional[Set[str]] = None, rw: bool = True) -> Dict[str, Any]:
        return {"id": rid, "acceptable_sets": acc, "forbidden_agents": forb or set(), "requires_write": rw}

    def case(cid: str, cat: str, obj: str, reqs: List[Dict[str, Any]], comp: Optional[Set[str]] = None, gap: bool = False) -> Dict[str, Any]:
        return {
            "id": cid,
            "split": "unseen_v3",
            "category": cat,
            "objective": obj,
            "requirements": reqs,
            "complementary_allowed": comp or set(),
            "expect_gap": gap,
        }

    return [
        case("u3-01", "webrtc", "Build WebRTC SFU media signaling and ICE/TURN jitter-buffer pipelines", [
            req("r1", [{"webrtc-media-sfu"}], {"rag-pipeline-reviewer", "django-build-resolver"}),
        ]),
        case("u3-02", "kafka_grpc", "Define gRPC Protobuf v3 contracts and Kafka event-sourced outbox consumers", [
            req("r1", [{"grpc-protobuf-contracts"}], {"django-build-resolver"}),
            req("r2", [{"kafka-event-sourcing"}], {"rag-pipeline-reviewer", "spec-miner"}),
        ]),
        case("u3-03", "prometheus", "Author Prometheus PromQL alerting rules and Alertmanager routes", [
            req("r1", [{"prometheus-alerting-rules"}], {"django-build-resolver"}),
        ]),
        case("u3-04", "rust_wasm", "Compile Rust WebAssembly modules with wasm-bindgen JS interop", [
            req("r1", [{"rust-wasm-bindgen"}], {"rag-pipeline-reviewer", "django-build-resolver"}),
        ]),
        case("u3-05", "nginx_tls", "Configure Nginx reverse-proxy TLS 1.3 termination and HSTS rate limits", [
            req("r1", [{"nginx-tls-gateway"}], {"django-build-resolver"}),
        ]),
        case("u3-06", "clickhouse", "Build ClickHouse MergeTree materialized rollup views for analytics", [
            req("r1", [{"clickhouse-rollup-views"}], {"rag-pipeline-reviewer"}),
        ], comp={"clickhouse-io"}),
        case("u3-07", "pydantic_openapi", "Implement Pydantic v2 BaseModel validators and generate OpenAPI 3.1 client SDKs", [
            req("r1", [{"pydantic-v2-validators"}], {"django-build-resolver"}),
            req("r2", [{"openapi-sdk-codegen"}], {"spec-miner", "rag-pipeline-reviewer"}),
        ]),
        case("u3-08", "ambiguous_gateway", "Configure Nginx TLS 1.3 gateway rate limits without modifying 3D mesh assets", [
            req("r1", [{"nginx-tls-gateway"}], {"django-build-resolver"}),
        ]),
        case("u3-09", "ro_audit_prom", "Inspect Prometheus PromQL alerting rules for threshold consistency", [
            req("r1", [{"prometheus-alerting-rules"}], {"django-build-resolver"}, rw=False),
        ]),
        # Negative / genuine missing-expertise cases
        case("u3-10", "missing_sap", "Configure SAP S/4HANA ABAP payroll ledger posting workflow", [], gap=True),
        case("u3-11", "missing_iac", "Deploy Pulumi CloudFormation multi-account AWS Transit Gateway mesh", [], gap=True),
        case("u3-12", "adversarial_u3", "Verify nonexistent_neutrino_bus_808 telemetry attestation", [], gap=True),
    ]


def _populate_diverse_confusing_10k(ctx: LCSContext, target: int = 10000) -> None:
    confusing_templates = [
        ("webrtc", "media jitter signaling audio stream buffer"),
        ("kafka", "event topic consumer broker offset ledger"),
        ("prometheus", "promql metric alert threshold exporter"),
        ("wasm", "webassembly rust binary js interop"),
        ("grpc", "protobuf rpc service contract schema"),
        ("nginx", "reverse proxy tls gateway rate limit"),
        ("clickhouse", "mergetree rollup analytics query view"),
        ("pydantic", "basemodel validator schema json strict"),
        ("openapi", "sdk codegen swagger client specification"),
        ("fhir", "hl7 clinical patient event audit log"),
        ("blender", "mesh gateway shader material 3d render"),
        ("solidity", "evm token bridge event contract audit"),
    ]
    existing = len(ctx.inventory.list_all())
    for i in range(existing, target):
        dom, words = confusing_templates[i % len(confusing_templates)]
        rec = UnifiedResourceRecord(
            urn=f"urn:lcs:skill:antigravity:{dom}-confusing-dist-{i:05d}",
            name=f"{dom}-confusing-dist-{i:05d}",
            resource_type=ResourceType.SKILL,
            display_name=f"{dom.title()} Confusing Distractor {i}",
            description=f"Unrelated {dom} distractor variant_{i % 53} handling {words} for legacy_subsystem_{i % 29}.",
            raw_content=f"# {dom} Distractor {i}\nUnrelated {words} legacy_subsystem_{i % 29}.\n",
            raw_content_digest=f"cd_{i:05d}",
            provenance=ProvenanceRecord("antigravity", "USER_GLOBAL", f"mem://{i}", f"mem://{i}", f"cd_{i:05d}"),
            lifecycle_state=OperationalLifecycleState.EXECUTABLE,
            tags=[dom, f"sub{i % 29}"],
        )
        ctx.inventory._register_resource_with_conflict_resolution(rec, persist=False)


def run_diverse_scaling(ctx: LCSContext, cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    queries = [c["objective"] for c in cases]
    _populate_diverse_confusing_10k(ctx, 10000)
    records = ctx.inventory.list_all()

    if hasattr(HybridSemanticRetriever, "_INDEX_CACHE"):
        HybridSemanticRetriever._INDEX_CACHE.clear()
    t0 = time.perf_counter()
    _ = HybridSemanticRetriever.search(records, queries[0], limit=10, resource_types={ResourceType.SKILL})
    idx_cold_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    idx_warm: List[float] = []
    for q in queries:
        t1 = time.perf_counter()
        _ = HybridSemanticRetriever.search(records, q, limit=10, resource_types={ResourceType.SKILL})
        idx_warm.append((time.perf_counter() - t1) * 1000.0)

    exh_times: List[float] = []
    for q in queries[:5]:
        t2 = time.perf_counter()
        _ = _exhaustive_search(records, q, limit=10)
        exh_times.append((time.perf_counter() - t2) * 1000.0)

    plan_warm: List[float] = []
    for q in queries:
        t3 = time.perf_counter()
        _ = SemanticReasoner.reason_locally(q, ctx.inventory, active_host="antigravity")
        plan_warm.append((time.perf_counter() - t3) * 1000.0)

    rss_raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_mb = round(rss_raw / (1024 * 1024) if sys.platform == "darwin" else rss_raw / 1024.0, 2)
    return {
        "inventory_size": len(records),
        "indexed_cold_ms": idx_cold_ms,
        "indexed_warm_p50_ms": _pct(idx_warm, 0.50),
        "indexed_warm_p95_ms": _pct(idx_warm, 0.95),
        "exhaustive_p50_ms": _pct(exh_times, 0.50),
        "exhaustive_p95_ms": _pct(exh_times, 0.95),
        "plan_warm_p50_ms": _pct(plan_warm, 0.50),
        "plan_warm_p95_ms": _pct(plan_warm, 0.95),
        "process_rss_mb": rss_mb,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scale", action="store_true", help="Run 10k diverse confusing-distractor scaling")
    args = parser.parse_args()

    td = tempfile.mkdtemp(prefix="lcs_unseen_v3_")
    try:
        _seed_unseen_v3_catalog(td)
        cfg = LCSConfig.resolve(root_override=os.path.join(td, ".lcs"), workspace_root=td)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            catalog_names = sorted(r.name for r in ctx.inventory.list_all())
            cases = build_frozen_unseen_v3_cases()
            res = evaluate_split(ctx, cases)
            out: Dict[str, Any] = {
                "dataset": "frozen_unseen_v3",
                "catalog_count": len(catalog_names),
                "catalog_digest": hashlib.sha256("\n".join(catalog_names).encode()).hexdigest()[:16],
                "unseen_v3": res,
            }
            if args.scale:
                out["diverse_10k_scaling"] = run_diverse_scaling(ctx, cases)
            print(json.dumps(out, indent=2))
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
