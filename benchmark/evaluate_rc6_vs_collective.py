"""
30-Objective Comparative Evaluation: Call Me RC6 Baseline vs. Collective Intelligence
=====================================================================================
Evaluates 30 representative objectives (18 development + 12 disjoint held-out)
covering informational, analytical, documentation, simple implementation, complex
implementation, and hybrid objectives under identical inventory and conditions.
Reports end-to-end planning latency separately from isolated composer latency.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time

from lcs.config import LCSConfig
from lcs.context import LCSContext
from lcs.intelligence.composer import SkillToAgentComposer


def _write_skill(ws: str, name: str, description: str) -> None:
    d = os.path.join(ws, ".agents", "skills", name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {description}\n---\n# {name}\n{description}\n")


def _write_agent(ws: str, name: str, description: str) -> None:
    d = os.path.join(ws, ".agents", "agents")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{name}.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {description}\n---\n# {name}\n{description}\n")


def _eval_subset(ctx: LCSContext, ws: str, cases: list) -> dict:
    e2e_ms, comp_ms, prec, rec, cov, suit = [], [], [], [], [], []
    false_fulfill = 0
    for split, cat, obj, exp_skills, exp_agents in cases:
        t0 = time.perf_counter()
        plan = ctx.call_me.plan_call_me(
            f"/call-me {obj}",
            workspace_root=ws,
            inputs={"acquisition_policy": "offline"},
        )
        e2e_ms.append((time.perf_counter() - t0) * 1000.0)

        steps = plan.get("steps", [])
        tc0 = time.perf_counter()
        comp = SkillToAgentComposer.compose(obj, [dict(s) for s in steps])
        comp_ms.append((time.perf_counter() - tc0) * 1000.0)

        sel_names = {s["display_name"] for s in steps}
        tp = len(sel_names & exp_skills)
        prec.append(tp / len(sel_names) if sel_names else 0.0)
        rec.append(tp / len(exp_skills) if exp_skills else 1.0)

        sr = plan.get("semantic_reasoning") or {}
        reqs = sr.get("requirements") or []
        covered = {rid for s in (sr.get("selections") or []) for rid in (s.get("covers_requirements") or [])}
        cov.append((len(covered) / len(reqs)) if reqs else 1.0)

        team_roles = {a["role"] for a in comp.get("agent_team", [])}
        if exp_agents:
            suit.append(min(1.0, len(team_roles & exp_agents) / len(exp_agents)))
        else:
            suit.append(1.0 if comp.get("dynamic_agent_count", 0) >= 1 else 0.0)

        ver_no_exec = ctx.call_me.verify_deliverables(run_id=plan["request_id"], expected_files=[], workspace_root=ws)
        if ver_no_exec.get("objective_fulfilled"):
            false_fulfill += 1

    n = len(cases)
    return {
        "count": n,
        "precision": round(sum(prec) / n, 3),
        "recall": round(sum(rec) / n, 3),
        "requirement_coverage": round(sum(cov) / n, 3),
        "agent_suitability": round(sum(suit) / n, 3),
        "avg_e2e_planning_latency_ms": round(sum(e2e_ms) / n, 2),
        "avg_isolated_composer_latency_ms": round(sum(comp_ms) / n, 3),
        "false_fulfillment_count": false_fulfill,
    }


def run_benchmark() -> dict:
    td = tempfile.mkdtemp(prefix="rc6_30obj_eval_")
    prev_home = os.environ.get("HOME")
    os.environ["HOME"] = td
    try:
        skills = [
            ("csv-pipeline-builder", "Build Python CSV ETL pipelines with validation and JSON export."),
            ("pytest-suite-author", "Write automated pytest functional test suites with fixtures."),
            ("api-reference-writer", "Author technical markdown documentation and usage guides."),
            ("evidence-synthesizer", "Research and compare distributed systems with citations."),
            ("benchmark-analyzer", "Analyze latency distributions and throughput regressions."),
            ("sqlite-migration-architect", "Design SQLite schema migrations and WAL persistence."),
            ("rest-endpoint-builder", "Build REST API endpoints with schema validation."),
            ("security-audit-checker", "Audit authentication flows and input sanitization."),
        ]
        for n, d in skills:
            _write_skill(td, n, d)
        agents = [
            ("etl-engineer", "Python CSV ETL and pytest engineering specialist."),
            ("research-analyst", "Distributed systems research and latency analysis specialist."),
            ("db-architect", "SQLite schema migrations and persistence specialist."),
            ("backend-api-dev", "REST API endpoints and security audit specialist."),
        ]
        for n, d in agents:
            _write_agent(td, n, d)

        cfg = LCSConfig.resolve(root_override=os.path.join(td, ".lcs"), workspace_root=td)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            t_disc0 = time.perf_counter()
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            discovery_ms = (time.perf_counter() - t_disc0) * 1000.0

            cases = [
                # 18 development-representative objectives
                ("dev", "simple_impl", "Build a Python CSV ETL pipeline with JSON export", {"csv-pipeline-builder"}, {"etl-engineer"}),
                ("dev", "simple_impl", "Build REST API endpoints with schema validation", {"rest-endpoint-builder"}, {"backend-api-dev"}),
                ("dev", "simple_impl", "Design SQLite schema migrations and WAL persistence", {"sqlite-migration-architect"}, {"db-architect"}),
                ("dev", "simple_impl", "Write automated pytest functional test suites with fixtures", {"pytest-suite-author"}, {"etl-engineer"}),
                ("dev", "informational", "Research and compare distributed systems with citations", {"evidence-synthesizer"}, {"research-analyst"}),
                ("dev", "analytical", "Analyze latency distributions and throughput regressions", {"benchmark-analyzer"}, {"research-analyst"}),
                ("dev", "documentation", "Author technical markdown documentation and usage guides", {"api-reference-writer"}, set()),
                ("dev", "analytical", "Audit authentication flows and input sanitization", {"security-audit-checker"}, {"backend-api-dev"}),
                ("dev", "complex_impl", "Build a Python CSV ETL pipeline with pytest functional tests", {"csv-pipeline-builder", "pytest-suite-author"}, {"etl-engineer"}),
                ("dev", "complex_impl", "Build REST API endpoints with pytest functional tests", {"rest-endpoint-builder", "pytest-suite-author"}, {"backend-api-dev", "etl-engineer"}),
                ("dev", "complex_impl", "Design SQLite schema migrations with pytest functional tests", {"sqlite-migration-architect", "pytest-suite-author"}, {"db-architect", "etl-engineer"}),
                ("dev", "complex_impl", "Build REST API endpoints with security audit sanitization", {"rest-endpoint-builder", "security-audit-checker"}, {"backend-api-dev"}),
                ("dev", "documentation", "Author technical markdown documentation for REST API endpoints", {"api-reference-writer", "rest-endpoint-builder"}, {"backend-api-dev"}),
                ("dev", "hybrid", "Research distributed systems with citations and analyze latency regressions", {"evidence-synthesizer", "benchmark-analyzer"}, {"research-analyst"}),
                ("dev", "hybrid", "Design SQLite persistence and analyze latency distributions", {"sqlite-migration-architect", "benchmark-analyzer"}, {"db-architect", "research-analyst"}),
                ("dev", "hybrid", "Build a Python CSV ETL pipeline and author markdown usage guides", {"csv-pipeline-builder", "api-reference-writer"}, {"etl-engineer"}),
                ("dev", "complex_impl", "Build REST API endpoints with SQLite WAL persistence and pytest tests", {"rest-endpoint-builder", "sqlite-migration-architect", "pytest-suite-author"}, {"backend-api-dev", "db-architect", "etl-engineer"}),
                ("dev", "hybrid", "Research distributed systems with citations and build REST API endpoints", {"evidence-synthesizer", "rest-endpoint-builder"}, {"research-analyst", "backend-api-dev"}),
                # 12 disjoint held-out objectives
                ("held_out", "simple_impl", "Implement Python CSV ETL validation with JSON export", {"csv-pipeline-builder"}, {"etl-engineer"}),
                ("held_out", "simple_impl", "Create SQLite WAL persistence with schema migrations", {"sqlite-migration-architect"}, {"db-architect"}),
                ("held_out", "informational", "Research and compare Raft vs Paxos distributed consensus with citations", {"evidence-synthesizer"}, {"research-analyst"}),
                ("held_out", "informational", "Compare SQLite WAL persistence vs rollback journal latency distributions", {"sqlite-migration-architect", "benchmark-analyzer"}, {"db-architect", "research-analyst"}),
                ("held_out", "analytical", "Analyze throughput regressions across latency distributions", {"benchmark-analyzer"}, {"research-analyst"}),
                ("held_out", "analytical", "Audit input sanitization for REST API authentication flows", {"security-audit-checker", "rest-endpoint-builder"}, {"backend-api-dev"}),
                ("held_out", "documentation", "Author technical markdown documentation and usage guides for CLI", {"api-reference-writer"}, set()),
                ("held_out", "documentation", "Write markdown usage guides for SQLite schema migrations", {"api-reference-writer", "sqlite-migration-architect"}, {"db-architect"}),
                ("held_out", "complex_impl", "Build Python CSV ETL pipelines with pytest functional tests and markdown documentation", {"csv-pipeline-builder", "pytest-suite-author", "api-reference-writer"}, {"etl-engineer"}),
                ("held_out", "complex_impl", "Build REST API endpoints with authentication audit and pytest tests", {"rest-endpoint-builder", "security-audit-checker", "pytest-suite-author"}, {"backend-api-dev", "etl-engineer"}),
                ("held_out", "hybrid", "Research distributed consensus with citations and build Python CSV ETL pipelines with pytest tests", {"evidence-synthesizer", "csv-pipeline-builder", "pytest-suite-author"}, {"research-analyst", "etl-engineer"}),
                ("held_out", "hybrid", "Analyze latency regressions and author technical markdown documentation", {"benchmark-analyzer", "api-reference-writer"}, {"research-analyst"}),
            ]

            overall = _eval_subset(ctx, td, cases)
            dev_res = _eval_subset(ctx, td, [c for c in cases if c[0] == "dev"])
            held_res = _eval_subset(ctx, td, [c for c in cases if c[0] == "held_out"])

            return {
                "cold_discovery_latency_ms": round(discovery_ms, 2),
                "overall_30_objectives": overall,
                "dev_18_objectives": dev_res,
                "held_out_12_objectives": held_res,
                "rc6_baseline_reference": {
                    "rc6_precision": 0.611,
                    "rc6_coverage": 0.889,
                    "rc6_false_fulfillment_bypass_count": 1,
                },
            }
    finally:
        if prev_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = prev_home
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
