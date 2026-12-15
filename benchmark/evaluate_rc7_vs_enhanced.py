"""
Fresh Disjoint Intelligence Evaluation: Published RC7 vs. Enhanced Candidate
===========================================================================
Runs 10 fresh, disjoint objectives across a representative 60-skill / 20-agent
inventory (including cross-domain distractors, internal meta-guides, and
non-matching agents) on identical inputs for both RC7 (acf4d104) and Enhanced.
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


def run_fresh_eval() -> dict:
    td = tempfile.mkdtemp(prefix="rc7_vs_enh_fresh_")
    prev_home = os.environ.get("HOME")
    os.environ["HOME"] = td
    try:
        # 10 target skills + 50 realistic distractor skills (60 total)
        target_skills = [
            ("openapi-spec-author", "Design OpenAPI 3.1 REST specifications and endpoint schemas."),
            ("graphql-resolver-builder", "Build GraphQL resolvers with schema type checking."),
            ("docker-compose-architect", "Author multi-service Docker Compose files and healthchecks."),
            ("prometheus-metrics-exporter", "Expose Prometheus counters and histograms for services."),
            ("oauth2-pkce-integrator", "Implement OAuth2 PKCE authentication and token refresh."),
            ("markdown-changelog-generator", "Generate release changelogs and markdown usage guides."),
            ("asyncio-worker-pool", "Build bounded asyncio worker pools with graceful shutdown."),
            ("json-schema-validator", "Validate JSON payloads against strict JSON Schema rules."),
            ("pytest-contract-tester", "Write pytest contract tests for HTTP and CLI services."),
            ("remotion-video-creation", "Programmatic video creation in React with Remotion."),
        ]
        for n, d in target_skills:
            _write_skill(td, n, d)

        distractors = [
            ("antigravity-guide", "Comprehensive guide for Antigravity IDE and AGY CLI."),
            ("token-card", "Display token usage card for IDE sessions."),
            ("java-spring-security", "Configure Spring Security in Java Maven projects."),
            ("golang-grpc-server", "Implement gRPC microservices in Go."),
            ("blender-hard-surface", "Model hard-surface 3D assets in Blender."),
            ("swiftui-navigation", "Build SwiftUI navigation stacks for iOS."),
            ("laravel-eloquent-orm", "Configure Laravel PHP Eloquent ORM models."),
            ("rust-tokio-runtime", "Build async Rust services with Tokio."),
            ("unity-shader-graph", "Create URP shader graphs in Unity."),
            ("clinical-fhir-mapper", "Map HL7 FHIR clinical patient resources."),
        ]
        for i in range(40):
            distractors.append((f"domain-distractor-{i:02d}", f"Specialized domain utility module {i} for unrelated legacy batch workflows."))
        for n, d in distractors:
            _write_skill(td, n, d)

        # 6 matching domain agents + 14 distractor agents (20 total)
        agents = [
            ("api-architect", "OpenAPI REST specifications, GraphQL resolvers, and JSON Schema validation specialist."),
            ("devops-container-eng", "Docker Compose orchestration and Prometheus metrics exporter specialist."),
            ("auth-security-eng", "OAuth2 PKCE authentication and token security specialist."),
            ("python-async-eng", "Python asyncio worker pools and pytest contract testing specialist."),
            ("java-build-resolver", "Java Maven Gradle Spring Boot build resolver."),
            ("marketing-agent", "Marketing campaign and copywriter strategist for video scripts."),
        ]
        for i in range(14):
            agents.append((f"unrelated-agent-{i:02d}", f"Legacy mainframe COBOL and ERP integration specialist {i}."))
        for n, d in agents:
            _write_agent(td, n, d)

        cfg = LCSConfig.resolve(root_override=os.path.join(td, ".lcs"), workspace_root=td)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())

            # 10 fresh disjoint objectives (never seen in 30-objective benchmark)
            cases = [
                ("Design OpenAPI 3.1 REST specifications with OAuth2 PKCE authentication", {"openapi-spec-author", "oauth2-pkce-integrator"}, {"api-architect", "auth-security-eng"}),
                ("Build GraphQL resolvers with JSON Schema payload validation", {"graphql-resolver-builder", "json-schema-validator"}, {"api-architect"}),
                ("Author Docker Compose multi-service orchestration with Prometheus metrics", {"docker-compose-architect", "prometheus-metrics-exporter"}, {"devops-container-eng"}),
                ("Build bounded asyncio worker pools with pytest contract tests", {"asyncio-worker-pool", "pytest-contract-tester"}, {"python-async-eng"}),
                ("Generate release changelogs and markdown usage guides", {"markdown-changelog-generator"}, set()),
                ("Create a programmatic video in React using Remotion", {"remotion-video-creation"}, set()),
                ("Validate JSON payloads against JSON Schema and write pytest contract tests", {"json-schema-validator", "pytest-contract-tester"}, {"api-architect", "python-async-eng"}),
                ("Implement OAuth2 PKCE token refresh and expose Prometheus metrics", {"oauth2-pkce-integrator", "prometheus-metrics-exporter"}, {"auth-security-eng", "devops-container-eng"}),
                ("Build asyncio worker pools with Docker Compose healthchecks", {"asyncio-worker-pool", "docker-compose-architect"}, {"python-async-eng", "devops-container-eng"}),
                ("Design OpenAPI REST schemas and generate markdown usage guides", {"openapi-spec-author", "markdown-changelog-generator"}, {"api-architect"}),
            ]

            prec, rec, cov, suit = [], [], [], []
            false_fulfill = 0
            lat_ms = []
            for obj, exp_skills, exp_agents in cases:
                t0 = time.perf_counter()
                plan = ctx.call_me.plan_call_me(f"/call-me {obj}", workspace_root=td, inputs={"acquisition_policy": "offline"})
                lat_ms.append((time.perf_counter() - t0) * 1000.0)
                steps = plan.get("steps", [])
                comp = SkillToAgentComposer.compose(obj, [dict(s) for s in steps])
                sel = {s["display_name"] for s in steps}
                tp = len(sel & exp_skills)
                prec.append(tp / len(sel) if sel else 0.0)
                rec.append(tp / len(exp_skills) if exp_skills else 1.0)
                sr = plan.get("semantic_reasoning") or {}
                reqs = sr.get("requirements") or []
                covered = {rid for s in (sr.get("selections") or []) for rid in (s.get("covers_requirements") or [])}
                cov.append((len(covered) / len(reqs)) if reqs else 1.0)
                roles = {a["role"] for a in comp.get("agent_team", [])}
                if exp_agents:
                    suit.append(min(1.0, len(roles & exp_agents) / len(exp_agents)))
                else:
                    suit.append(1.0 if comp.get("dynamic_agent_count", 0) >= 1 else 0.0)
                ver = ctx.call_me.verify_deliverables(run_id=plan["request_id"], expected_files=[], workspace_root=td)
                if ver.get("objective_fulfilled"):
                    false_fulfill += 1

            n = len(cases)
            return {
                "inventory_size": ctx.inventory.total_count,
                "objectives": n,
                "precision": round(sum(prec) / n, 3),
                "recall": round(sum(rec) / n, 3),
                "requirement_coverage": round(sum(cov) / n, 3),
                "agent_suitability": round(sum(suit) / n, 3),
                "false_fulfillment_count": false_fulfill,
                "avg_planning_latency_ms": round(sum(lat_ms) / n, 2),
            }
    finally:
        if prev_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = prev_home
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps(run_fresh_eval(), indent=2))
