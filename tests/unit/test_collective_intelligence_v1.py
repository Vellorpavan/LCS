"""
Regression & Integration Tests for Intelligent Skill-to-Agent Composition,
Collective Intelligence Sync, Automatic Find Skills Integration, and Accuracy Evaluation.
"""

import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from lcs.config import LCSConfig
from lcs.context import LCSContext
from lcs.intelligence.capability_profile import classify_objective_mode, extract_capability_profile
from lcs.intelligence.composer import SkillToAgentComposer
from lcs.sync.contract import ProjectContractManager
from lcs.verification.accuracy import AccuracyEvaluator


def _write_skill(ws: str, name: str, description: str, body: str = "") -> None:
    d = os.path.join(ws, ".agents", "skills", name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {description}\n---\n\n# {name}\n\n{description}\n{body}\n")


def _write_agent(ws: str, name: str, description: str) -> None:
    d = os.path.join(ws, ".claude", "agents")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{name}.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {description}\n---\n\n# {name}\n\n{description}\n")


class TestCollectiveIntelligenceV1(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdirs = []
        self._prev_home = os.environ.get("HOME")

    def tearDown(self) -> None:
        if self._prev_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._prev_home
        for td in self._tempdirs:
            shutil.rmtree(td, ignore_errors=True)

    def _make_ws(self) -> str:
        td = tempfile.mkdtemp(prefix="lcs_collective_")
        self._tempdirs.append(td)
        os.environ["HOME"] = td
        return td

    def _build_ctx(self, ws: str) -> LCSContext:
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        ctx = LCSContext(config=cfg, auto_migrate=True)
        ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
        return ctx

    def test_01_deep_capability_profiling_and_objective_classification(self) -> None:
        ws = self._make_ws()
        _write_skill(
            ws,
            "literature-synthesizer",
            "Research and compare scientific literature with reliable citations.",
            body=(
                "## Prerequisites\n- Validated query scope\n"
                "## Limitations\n- Do not fabricate citations\n"
                "## Permissions\n- read_file\n- search_web\n"
                "See scripts/cite_check.py for validation.\n"
            ),
        )
        with self._build_ctx(ws) as ctx:
            rec = next(r for r in ctx.inventory.list_all() if r.name == "literature-synthesizer")
            prof = extract_capability_profile(rec)
            self.assertIn("research", prof.domains)
            self.assertTrue(prof.supports_informational)
            self.assertIn("Validated query scope", prof.prerequisites)
            self.assertIn("Do not fabricate citations", prof.limitations)
            self.assertIn("scripts/cite_check.py", prof.resources)

        self.assertEqual(classify_objective_mode("Research and compare SQLite WAL vs rollback journal")["mode"], "informational")
        self.assertEqual(classify_objective_mode("Build a Python CLI tool with unittest tests")["mode"], "implementation")

    def test_02_n_to_1_and_1_to_n_and_dynamic_agent_composition(self) -> None:
        ws = self._make_ws()
        _write_skill(ws, "api-design", "Design Python REST API schemas and endpoints.")
        _write_skill(ws, "api-testing", "Write Python API integration tests.")
        _write_agent(ws, "backend-specialist", "Python REST API backend and testing specialist.")

        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            # N:1 -> two complementary skills empowering one specialist
            plan_n1 = ctx.call_me.plan_call_me(
                "/call-me Design Python REST API and write Python API integration tests",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["api-design"].urn, "covers_requirements": ["req-item-1"], "expected_deliverables": ["api.py"]},
                            {"urn": by_name["api-testing"].urn, "covers_requirements": ["req-item-2"], "expected_deliverables": ["test_api.py"], "verification_commands": ["python3 test_api.py"]},
                        ],
                        "agent_assignments": {
                            by_name["api-design"].urn: {"role": "backend-specialist", "agent_id": "backend-specialist"},
                            by_name["api-testing"].urn: {"role": "backend-specialist", "agent_id": "backend-specialist"},
                        },
                    },
                },
            )
            self.assertEqual(plan_n1["status"], "PLAN_READY")
            comp = plan_n1["composition"]
            self.assertIn("N:1", comp["topologies"])
            self.assertEqual(comp["team_size"], 1)
            self.assertEqual(len(comp["agent_team"][0]["skills"]), 2)
            # Both steps share paired_skills
            for st in plan_n1["steps"]:
                self.assertEqual(len(st["paired_skills"]), 2)

        # 1:N -> one skill shared across multiple collaborating agents
        shared_urn = "urn:lcs:skill:system:research-audit"
        steps_1n = [
            {"step_id": "step-1", "capability_urn": shared_urn, "display_name": "research-audit", "role": "researcher", "agent_id": "researcher"},
            {"step_id": "step-2", "capability_urn": shared_urn, "display_name": "research-audit", "role": "challenger", "agent_id": "challenger"},
        ]
        comp_1n = SkillToAgentComposer.compose("Verify claims", steps_1n)
        self.assertIn("1:N", comp_1n["topologies"])
        self.assertEqual(comp_1n["team_size"], 2)

        # Dynamic native agent configuration when no matching specialist exists
        steps_dyn = [
            {"step_id": "step-1", "capability_urn": "urn:lcs:skill:custom:data-parser", "display_name": "data-parser", "agent_id": None, "role": "data-parser-specialist"},
        ]
        comp_dyn = SkillToAgentComposer.compose("Parse binary telemetry", steps_dyn)
        self.assertEqual(comp_dyn["dynamic_agent_count"], 1)
        self.assertTrue(steps_dyn[0]["dynamically_configured_agent"]["dynamically_configured"])
        self.assertEqual(steps_dyn[0]["agent_composition_mode"], "dynamic_native_agent")

    def test_03_collective_sync_selective_context_and_bounded_replanning(self) -> None:
        ws = self._make_ws()
        mgr = ProjectContractManager(ws)
        mgr.register_component("backend", owner_role="backend-dev", files=["app.py"])
        mgr.register_component("frontend", owner_role="frontend-dev", files=["ui.html"], dependencies=["backend"])
        mgr.register_component("docs", owner_role="tech-writer", files=["README.md"])

        # Knowledge targeted only to frontend-dev should not pollute tech-writer
        mgr.publish_contribution(
            contributor_role="backend-dev",
            invocation_id="conv-backend-001",
            kind="knowledge",
            topic="pagination_limit",
            payload={"max_limit": 100},
            target_roles=["frontend-dev"],
        )
        self.assertEqual(len(mgr.get_relevant_context("frontend-dev")), 1)
        self.assertEqual(len(mgr.get_relevant_context("tech-writer")), 0)

        # Error affecting backend marks backend NEEDS_UPDATE and bumps contract version
        prev_ver = mgr.version
        mgr.publish_contribution(
            contributor_role="challenger-qa",
            invocation_id="conv-challenger-002",
            kind="error",
            topic="missing_validation",
            payload={"detail": "Empty input crashes handler", "resolved": False},
            affects_components=["backend"],
        )
        self.assertEqual(mgr.version, prev_ver + 1)
        self.assertEqual([c["name"] for c in mgr.get_stale_components()], ["backend"])

        # Adaptation with real invocation_id + evidence clears NEEDS_UPDATE
        mgr.mark_component_adapted(
            "backend",
            actor_role="backend-dev",
            invocation_id="conv-backend-adapt-003",
            adaptation_evidence={"fixed": "Added empty input guard", "contract_version": mgr.version},
            require_evidence=True,
        )
        self.assertEqual(mgr.get_stale_components(), [])

        # Bounded replanning enforces MAX_REPLANS=3
        for i in range(ProjectContractManager.MAX_REPLANS):
            rp = mgr.record_bounded_replan(f"Adaptive fix #{i+1}", actor_role="coordinator")
            self.assertEqual(rp["replan_index"], i + 1)
        with self.assertRaises(ValueError):
            mgr.record_bounded_replan("Unbounded loop", actor_role="coordinator")

    def test_04_accuracy_intelligence_catches_unsupported_claims_and_errors(self) -> None:
        # Informational objective with unsupported claim -> accuracy_verified=False
        bad_info = AccuracyEvaluator.evaluate(
            objective_mode="informational",
            deliverable_verified=True,
            orchestration_verified=True,
            sync_verified=True,
            informational_report={
                "claims": [{"claim": "WAL mode is 10x faster in all cases"}],
                "sources": [],
                "contradictions": ["Slower on network filesystems"],
                "uncertainty_disclosed": False,
            },
        )
        self.assertFalse(bad_info["accuracy_verified"])
        self.assertGreaterEqual(len(bad_info["issues"]), 3)

        # Informational objective with evidence, sources, and disclosed uncertainty -> True
        good_info = AccuracyEvaluator.evaluate(
            objective_mode="informational",
            deliverable_verified=True,
            orchestration_verified=True,
            sync_verified=True,
            informational_report={
                "claims": [{"claim": "WAL allows concurrent readers with one writer", "sources": ["sqlite.org/wal.html"]}],
                "sources": ["sqlite.org/wal.html"],
                "contradictions": ["Network FS caveat"],
                "uncertainty_disclosed": True,
            },
        )
        self.assertTrue(good_info["accuracy_verified"])

        # Challenger error on collective board blocks implementation fulfillment until resolved
        ws = self._make_ws()
        _write_skill(ws, "python-cli", "Build Python CLI utility.")
        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            plan = ctx.call_me.plan_call_me(
                "/call-me Build a Python CLI utility",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["python-cli"].urn, "covers_requirements": ["req-item-1"], "expected_deliverables": ["main.py"]}
                        ]
                    },
                },
            )
            run_id = plan["request_id"]
            st = plan["steps"][0]
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                invocation_id="conv-impl-001", instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            with open(os.path.join(ws, "main.py"), "w", encoding="utf-8") as f:
                f.write("print('ok')\n")

            mgr = ProjectContractManager(ws)
            mgr.publish_contribution(
                contributor_role="challenger-reviewer",
                invocation_id="conv-chal-002",
                kind="error",
                topic="edge_case_bug",
                payload={"resolved": False},
            )
            blocked = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["main.py"], workspace_root=ws)
            self.assertFalse(blocked["accuracy_verified"])
            self.assertFalse(blocked["objective_fulfilled"])

            # Resolving the challenger error and re-verifying unblocks fulfillment
            mgr.publish_contribution(
                contributor_role="challenger-reviewer",
                invocation_id="conv-chal-003",
                kind="evidence",
                topic="edge_case_bug_resolved",
                payload={"resolved": True},
            )
            mgr.contract["collective_board"]["contributions"][0]["payload"]["resolved"] = True
            mgr._save()
            fixed = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["main.py"], workspace_root=ws)
            self.assertTrue(fixed["accuracy_verified"])
            self.assertTrue(fixed["objective_fulfilled"])

    def test_05_automatic_find_skills_lifecycle_integration(self) -> None:
        ws = self._make_ws()
        with self._build_ctx(ws) as ctx:
            def _fake_resolve_gaps(self_coord, objective, gaps, inventory, workspace_root, approval_callback=None):
                # Simulate approved external skill installation into workspace
                _write_skill(workspace_root, "parquet-exporter", "Export analytics datasets to Apache Parquet format.")
                return {
                    "status": "ACQUIRED",
                    "candidates_evaluated": [{"package_spec": "acme/skills@parquet-exporter", "is_safe": True}],
                    "acquired_skills": [{"skill": "parquet-exporter", "package_spec": "acme/skills@parquet-exporter"}],
                    "receipts": [{"package_spec": "acme/skills@parquet-exporter", "authorization_decision": "AUTHORIZED"}],
                }

            with patch("lcs.intelligence.find_skills_provider.FindSkillsAcquisitionCoordinator.resolve_gaps", new=_fake_resolve_gaps):
                plan = ctx.call_me.plan_call_me(
                    "/call-me Export dataset to Apache Parquet format",
                    workspace_root=ws,
                    inputs={"acquisition_policy": "auto_trusted"},
                )
            self.assertEqual(plan["status"], "PLAN_READY")
            acq = plan.get("acquisition_lifecycle")
            self.assertIsNotNone(acq)
            self.assertTrue(acq["triggered"])
            self.assertTrue(acq["inventory_refreshed"])
            self.assertGreaterEqual(len(acq["integrated_step_ids"]), 1)

            # Execute the acquired skill step and verify end-to-end fulfillment
            acq_sid = acq["integrated_step_ids"][0]
            acq_step = next(s for s in plan["steps"] if s["step_id"] == acq_sid)
            rec_res = ctx.call_me.record_step_execution(
                run_id=plan["request_id"],
                step_id=acq_sid,
                actual_role=acq_step["role"],
                invocation_id="conv-acq-exec-001",
                instructions_supplied=True,
                instructions_applied=True,
                workspace_root=ws,
            )
            self.assertEqual(rec_res["status"], "EXECUTION_RECORDED")
            for df in acq_step.get("expected_deliverables") or ["parquet_exporter.py"]:
                with open(os.path.join(ws, df), "w", encoding="utf-8") as f:
                    f.write("# Acquired parquet exporter deliverable\n")
            if (plan.get("independent_review") or {}).get("required"):
                ctx.call_me.record_independent_review(
                    run_id=plan["request_id"],
                    reviewer_role="independent-reviewer",
                    invocation_id="conv-acq-rev-005",
                    reviewed_files=acq_step.get("expected_deliverables") or ["parquet_exporter.py"],
                    decision="APPROVE",
                    workspace_root=ws,
                )
            ver_acq = ctx.call_me.verify_deliverables(
                run_id=plan["request_id"],
                expected_files=acq_step.get("expected_deliverables") or ["parquet_exporter.py"],
                workspace_root=ws,
            )
            self.assertTrue(ver_acq["orchestration_verified"])
            self.assertTrue(ver_acq["objective_fulfilled"])

    def test_06_runtime_call_me_sync_replan_and_informational_verify_cli(self) -> None:
        import json as _json
        from io import StringIO
        from lcs.cli import _dispatch_cli

        ws = self._make_ws()
        _write_skill(ws, "research-synthesis", "Research and compare database storage architectures (including SQLite WAL and rollback journaling) with sources.")
        _write_skill(ws, "fact-auditor", "Audit factual claims and evidence coverage.")
        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            plan = ctx.call_me.plan_call_me(
                "/call-me Research and compare SQLite WAL mode vs rollback journal",
                workspace_root=ws,
                inputs={"acquisition_policy": "offline"},
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            run_id = plan["request_id"]
            orig_steps = len(plan["steps"])

        # 1. Publish collective knowledge via CLI
        rc_pub = _dispatch_cli("lcs", [
            "call-me-sync", "--workspace", ws,
            "--role", "researcher", "--invocation-id", "conv-res-001",
            "--kind", "knowledge", "--topic", "wal_checkpoint",
            "--payload-json", '{"finding": "WAL checkpoints require shm lock"}',
            "--targets", "fact-auditor-specialist", "--format-json",
        ])
        self.assertEqual(rc_pub, 0)

        # 2. Bounded replan via CLI adds a real step & bumps revision
        with patch("sys.stdout", new=StringIO()) as out:
            rc_rep = _dispatch_cli("lcs", [
                "call-me-sync", "--run-id", run_id, "--workspace", ws,
                "--replan-reason", "Add independent fact-auditor verification step",
                "--add-capability-urn", by_name["fact-auditor"].urn,
                "--format-json",
            ])
        self.assertEqual(rc_rep, 0)
        rep_obj = _json.loads(out.getvalue())
        self.assertEqual(rep_obj["status"], "REPLAN_APPLIED")
        self.assertEqual(rep_obj["revision"], 1)
        self.assertEqual(len(rep_obj["added_steps"]), 1)

        # Record all steps at revision 1
        with self._build_ctx(ws) as ctx:
            from lcs.verification.persistence import VerificationAuditStore
            stored = VerificationAuditStore.get_planned_run(ctx.conn, run_id)
            self.assertEqual(len(stored["plan"]["steps"]), orig_steps + 1)
            for st in stored["plan"]["steps"]:
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"conv-{st['step_id']}-r1",
                    instructions_supplied=True, instructions_applied=True, workspace_root=ws,
                )

        # 3. Informational verify via CLI fails on unsupported claim and passes with evidence
        with open(os.path.join(ws, "report.md"), "w", encoding="utf-8") as f:
            f.write("# SQLite WAL vs Rollback Journal\nSupported comparison.\n")
        bad_info = os.path.join(ws, "bad_info.json")
        good_info = os.path.join(ws, "good_info.json")
        with open(bad_info, "w", encoding="utf-8") as f:
            _json.dump({"claims": [{"claim": "WAL is always faster"}], "sources": []}, f)
        with open(good_info, "w", encoding="utf-8") as f:
            _json.dump({
                "claims": [{"claim": "WAL allows concurrent readers", "sources": ["sqlite.org/wal.html"]}],
                "sources": ["sqlite.org/wal.html"],
                "contradictions": ["Network FS caveat"],
                "uncertainty_disclosed": True,
            }, f)

        rc_bad = _dispatch_cli("lcs", [
            "call-me-verify", run_id, "--workspace", ws,
            "--files", "report.md", "--informational-report", bad_info, "--format-json",
        ])
        self.assertEqual(rc_bad, 1)

        with self._build_ctx(ws) as ctx:
            ctx.call_me.record_independent_review(
                run_id=run_id,
                reviewer_role="independent-reviewer",
                invocation_id="conv-info-rev-006",
                reviewed_files=["report.md"],
                decision="APPROVE",
                workspace_root=ws,
            )
        rc_good = _dispatch_cli("lcs", [
            "call-me-verify", run_id, "--workspace", ws,
            "--files", "report.md", "--informational-report", good_info, "--format-json",
        ])
        self.assertEqual(rc_good, 0)

    def test_07_multi_specialist_requires_collective_sync_and_n1_dynamic_consolidation(self) -> None:
        ws = self._make_ws()
        _write_skill(ws, "python-cli-core", "Build Python CLI commands and storage.")
        _write_skill(ws, "python-json-export", "Build Python JSON export utilities.")
        _write_skill(ws, "markdown-docs", "Author technical markdown documentation.")

        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            # 1. Two same-domain engineering skills without existing agents consolidate into 1 N:1 DynamicAgentSpec
            plan_n1 = ctx.call_me.plan_call_me(
                "/call-me Build Python CLI commands and Python JSON export utilities",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["python-cli-core"].urn, "covers_requirements": ["req-item-1"], "expected_deliverables": ["cli.py"]},
                            {"urn": by_name["python-json-export"].urn, "covers_requirements": ["req-item-2"], "expected_deliverables": ["export.py"]},
                        ]
                    },
                },
            )
            self.assertEqual(plan_n1["status"], "PLAN_READY")
            self.assertEqual(plan_n1["composition"]["team_size"], 1)
            self.assertIn("N:1", plan_n1["composition"]["topologies"])
            self.assertFalse(plan_n1["composition"]["requires_collective_sync"])

            # 2. Multi-specialist team (engineering + documentation, team_size=2) requires collective sync
            plan_ms = ctx.call_me.plan_call_me(
                "/call-me Build Python CLI commands and author markdown documentation",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["python-cli-core"].urn, "covers_requirements": ["req-item-1"], "expected_deliverables": ["cli.py"]},
                            {"urn": by_name["markdown-docs"].urn, "covers_requirements": ["req-item-2"], "expected_deliverables": ["README.md"]},
                        ]
                    },
                },
            )
            self.assertEqual(plan_ms["status"], "PLAN_READY")
            self.assertEqual(plan_ms["composition"]["team_size"], 2)
            self.assertTrue(plan_ms["composition"]["requires_collective_sync"])

            run_id = plan_ms["request_id"]
            for st in plan_ms["steps"]:
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"conv-{st['step_id']}", instructions_supplied=True, instructions_applied=True, workspace_root=ws,
                )
            with open(os.path.join(ws, "cli.py"), "w", encoding="utf-8") as f:
                f.write("print('cli')\n")
            with open(os.path.join(ws, "README.md"), "w", encoding="utf-8") as f:
                f.write("# CLI Docs\n")

            # Without collective_board contribution, verify_deliverables MUST fail sync_verified
            no_sync = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["cli.py", "README.md"], workspace_root=ws)
            self.assertFalse(no_sync["sync_verified"])
            self.assertFalse(no_sync["is_verified"])
            self.assertFalse(no_sync["objective_fulfilled"])

            # Publish collective contribution -> still fails until recipient receives context
            mgr = ProjectContractManager(ws)
            mgr.publish_contribution(
                contributor_role=plan_ms["steps"][0]["role"],
                invocation_id=f"conv-{plan_ms['steps'][0]['step_id']}",
                kind="knowledge",
                topic="cli_flags",
                payload={"flags": ["--json", "--search"]},
                target_roles=[plan_ms["steps"][1]["role"]],
                run_id=run_id,
                plan_revision=0,
            )
            undelivered = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["cli.py", "README.md"], workspace_root=ws)
            self.assertFalse(undelivered["sync_verified"])
            self.assertFalse(undelivered["objective_fulfilled"])

            # Deliver context to recipient with genuine specialist reactivation -> now passes
            ctx_items = mgr.get_relevant_context(
                plan_ms["steps"][1]["role"],
                invocation_id=f"conv-{plan_ms['steps'][1]['step_id']}",
                record_delivery=True,
                run_id=run_id,
            )
            self.assertEqual(len(ctx_items), 1)
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id=plan_ms["steps"][1]["step_id"], actual_role=plan_ms["steps"][1]["role"],
                invocation_id=f"conv-{plan_ms['steps'][1]['step_id']}", attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            with_sync = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["cli.py", "README.md"], workspace_root=ws)
            self.assertTrue(with_sync["sync_verified"])
            self.assertTrue(with_sync["is_verified"])
            self.assertTrue(with_sync["objective_fulfilled"])

    def test_08_real_find_skills_acquisition_evaluate_authorize_install_and_execute(self) -> None:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        from lcs.intelligence.find_skills_provider import (
            AcquisitionPolicy,
            ExternalSkillCandidate,
            FindSkillsAcquisitionCoordinator,
        )

        skill_md = (
            "---\nname: toml-config-loader\n"
            "description: Parse and validate TOML configuration files safely.\n---\n"
            "# toml-config-loader\nParse and validate TOML configuration files safely.\n"
        ).encode("utf-8")

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/markdown")
                self.send_header("Content-Length", str(len(skill_md)))
                self.end_headers()
                self.wfile.write(skill_md)
            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ws = self._make_ws()
            _write_skill(ws, "find-skills", "Discover and install external skills via skills.sh.")
            url = f"http://127.0.0.1:{srv.server_port}/SKILL.md"
            import subprocess
            def _fake_run(cmd, **kw):
                if cmd[1:] == ["--version"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="v24.13.1\n", stderr="")
                if "find" in cmd:
                    return subprocess.CompletedProcess(
                        cmd, 0,
                        stdout="trusted-org/skills@toml-config-loader  1.5K installs\nhttps://skills.sh/trusted-org/skills/toml-config-loader\n",
                        stderr="",
                    )
                if "add" in cmd:
                    cwd = kw.get("cwd") or ws
                    target = os.path.join(cwd, ".agents", "skills", "toml-config-loader")
                    os.makedirs(target, exist_ok=True)
                    with open(os.path.join(target, "SKILL.md"), "wb") as f:
                        f.write(skill_md)
                    return subprocess.CompletedProcess(cmd, 0, stdout="Installed toml-config-loader", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unsupported")

            orig_init = FindSkillsAcquisitionCoordinator.__init__
            def _patched_init(self_c, **kw):
                orig_init(
                    self_c,
                    policy=kw.get("policy"),
                    trusted_owners={"trusted-org"},
                    run_fn=_fake_run,
                    which_fn=lambda x: f"/usr/local/bin/{x}" if x in ("node", "npm", "npx") else None,
                    fetch_skill_md_fn=lambda c: (skill_md.decode("utf-8"), url),
                    resolve_commit_fn=lambda c: (f"https://github.com/{c.owner}/{c.repo}.git", "a" * 40),
                    require_pinned_commit=False,
                )

            with self._build_ctx(ws) as ctx:
                with patch("lcs.intelligence.find_skills_provider.FindSkillsAcquisitionCoordinator.__init__", new=_patched_init):
                    plan = ctx.call_me.plan_call_me(
                        "/call-me Parse and validate TOML configuration files safely",
                        workspace_root=ws,
                        inputs={
                            "acquisition_policy": "prompt",
                            "acquisition_approval_cb": lambda c: c.package_spec == "trusted-org/skills@toml-config-loader",
                        },
                    )
                self.assertEqual(plan["status"], "PLAN_READY")
                acq = plan.get("acquisition_lifecycle")
                self.assertIsNotNone(acq)
                self.assertTrue(acq["inventory_refreshed"])
                self.assertGreaterEqual(len(acq["integrated_step_ids"]), 1)
                self.assertTrue(os.path.isfile(os.path.join(ws, ".agents", "skills", "toml-config-loader", "SKILL.md")))

                sid = acq["integrated_step_ids"][0]
                st = next(s for s in plan["steps"] if s["step_id"] == sid)
                ctx.call_me.record_step_execution(
                    run_id=plan["request_id"], step_id=sid, actual_role=st["role"],
                    invocation_id="conv-real-acq-001", instructions_supplied=True, instructions_applied=True, workspace_root=ws,
                )
                for df in st.get("expected_deliverables") or ["toml_config_loader.py"]:
                    with open(os.path.join(ws, df), "w", encoding="utf-8") as f:
                        f.write("# TOML config loader\n")
                if (plan.get("independent_review") or {}).get("required"):
                    ctx.call_me.record_independent_review(
                        run_id=plan["request_id"],
                        reviewer_role="independent-reviewer",
                        invocation_id="conv-acq-rev-008",
                        reviewed_files=st.get("expected_deliverables") or ["toml_config_loader.py"],
                        decision="APPROVE",
                        workspace_root=ws,
                    )
                ver = ctx.call_me.verify_deliverables(
                    run_id=plan["request_id"],
                    expected_files=st.get("expected_deliverables") or ["toml_config_loader.py"],
                    workspace_root=ws,
                )
                self.assertTrue(ver["orchestration_verified"])
                self.assertTrue(ver["objective_fulfilled"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_09_collective_sync_integrity_negative_and_positive_gates(self) -> None:
        ws = self._make_ws()
        # Multi-specialist workspace: backend CLI + README docs + independent review
        for sname, desc in [
            ("python-cli", "Implement Python CLI service in app.py"),
            ("readme-writer", "Write README.md documentation with examples"),
            ("code-reviewer", "Perform independent review of all deliverables"),
        ]:
            sdir = os.path.join(ws, ".agents", "skills", sname)
            os.makedirs(sdir, exist_ok=True)
            with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
                f.write(f"---\nname: {sname}\ndescription: {desc}\n---\n# {sname}\n{desc}\n")

        with self._build_ctx(ws) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            plan = ctx.call_me.plan_call_me(
                "/call-me Implement Python CLI service, write README.md documentation, and perform independent review",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["python-cli"].urn, "step_id": "step-1-cli", "role": "cli-dev", "expected_deliverables": ["app.py"]},
                            {"urn": by_name["readme-writer"].urn, "step_id": "step-2-readme", "role": "doc-writer", "expected_deliverables": ["README.md"]},
                            {"urn": by_name["code-reviewer"].urn, "step_id": "step-3-review", "role": "reviewer", "expected_deliverables": ["review.txt"]},
                        ]
                    }
                },
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            self.assertTrue(plan["composition"]["requires_collective_sync"])
            run_id = plan["request_id"]
            s_cli, s_doc, s_rev = plan["steps"][0], plan["steps"][1], plan["steps"][2]
            r_cli, r_doc, r_rev = s_cli["role"], s_doc["role"], s_rev["role"]
            inv_cli, inv_doc, inv_rev = f"conv-{s_cli['step_id']}", f"conv-{s_doc['step_id']}", f"conv-{s_rev['step_id']}"

            for st in plan["steps"]:
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"conv-{st['step_id']}", instructions_supplied=True, instructions_applied=True, workspace_root=ws,
                )
            for fn in ("app.py", "README.md", "review.txt"):
                with open(os.path.join(ws, fn), "w", encoding="utf-8") as f:
                    f.write(f"# {fn}\n")

            mgr = ProjectContractManager(ws)

            # 1. Empty topic or empty payload rejected at publish_contribution AND on raw contract
            with self.assertRaises(ValueError):
                mgr.publish_contribution(r_cli, inv_cli, "decision", "   ", {"ok": 1})
            with self.assertRaises(ValueError):
                mgr.publish_contribution(r_cli, inv_cli, "decision", "schema", {})

            # Inject raw token/empty contribution directly to test verification gate
            mgr.contract.setdefault("collective_board", {"contributions": [], "replans": [], "deliveries": []})
            mgr.contract["collective_board"]["contributions"] = [{
                "contribution_id": "ctb-empty",
                "contributor_role": r_cli,
                "invocation_id": inv_cli,
                "kind": "decision",
                "topic": "   ",
                "payload": {},
                "run_id": run_id,
                "plan_revision": 0,
            }]
            mgr._save()
            v_empty = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md", "review.txt"], workspace_root=ws)
            self.assertFalse(v_empty["sync_verified"])

            # 2. Fabricated / mismatched invocation_id (even with matching contributor_role) -> rejected
            mgr.contract["collective_board"]["contributions"] = [{
                "contribution_id": "ctb-bad-inv",
                "contributor_role": r_cli,
                "invocation_id": inv_doc,  # belongs to doc-writer, not cli-dev!
                "kind": "decision",
                "topic": "cli-schema",
                "payload": {"entrypoint": "app.py"},
                "run_id": run_id,
                "plan_revision": 0,
            }]
            mgr._save()
            v_bad_inv = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md", "review.txt"], workspace_root=ws)
            self.assertFalse(v_bad_inv["sync_verified"])

            # 3. Cross-run / obsolete plan_revision -> rejected
            mgr.contract["collective_board"]["contributions"] = [{
                "contribution_id": "ctb-cross-run",
                "contributor_role": r_cli,
                "invocation_id": inv_cli,
                "kind": "decision",
                "topic": "cli-schema",
                "payload": {"entrypoint": "app.py"},
                "run_id": "req-other-run",
                "plan_revision": 0,
            }, {
                "contribution_id": "ctb-old-rev",
                "contributor_role": r_cli,
                "invocation_id": inv_cli,
                "kind": "decision",
                "topic": "cli-schema",
                "payload": {"entrypoint": "app.py"},
                "run_id": run_id,
                "plan_revision": 99,
            }]
            mgr._save()
            v_stale_ref = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md", "review.txt"], workspace_root=ws)
            self.assertFalse(v_stale_ref["sync_verified"])

            # 4. Token/irrelevant contribution -> rejected
            mgr.contract["collective_board"]["contributions"] = [{
                "contribution_id": "ctb-token",
                "contributor_role": r_cli,
                "invocation_id": inv_cli,
                "kind": "knowledge",
                "topic": "noop",
                "payload": {"note": "token"},
                "run_id": run_id,
                "plan_revision": 0,
            }]
            mgr._save()
            v_token = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md", "review.txt"], workspace_root=ws)
            self.assertFalse(v_token["sync_verified"])

            # 5. Valid targeted contribution + automatic routing, but missing delivery to mandatory recipient -> rejected
            mgr.contract["collective_board"]["contributions"] = []
            mgr.contract["collective_board"]["deliveries"] = []
            mgr._save()
            mgr.publish_contribution(
                contributor_role=r_cli,
                invocation_id=inv_cli,
                kind="decision",
                topic="cli-schema",
                payload={"entrypoint": "app.py", "flags": ["--json"]},
                target_roles=[r_doc],
                run_id=run_id,
                plan_revision=0,
            )
            v_no_deliv = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md", "review.txt"], workspace_root=ws)
            self.assertFalse(v_no_deliv["sync_verified"])

            # Deliver to doc-writer and record genuine specialist reactivation
            ctx_doc = mgr.get_relevant_context(r_doc, invocation_id=inv_doc, record_delivery=True, run_id=run_id)
            self.assertEqual(len(ctx_doc), 1)
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id=s_doc["step_id"], actual_role=r_doc,
                invocation_id=inv_doc, attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )

            # 6. Partial final review (missing app.py) -> rejected
            mgr.publish_contribution(
                contributor_role=r_rev,
                invocation_id=inv_rev,
                kind="evidence",
                topic="final-review",
                payload={"verdict": "APPROVED", "files_reviewed": ["README.md"]},
                run_id=run_id,
                plan_revision=0,
            )
            v_partial_rev = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md", "review.txt"], workspace_root=ws)
            self.assertFalse(v_partial_rev["sync_verified"])

            # 7. Unresolved NEEDS_UPDATE adaptation -> rejected
            mgr.publish_contribution(
                contributor_role=r_rev,
                invocation_id=inv_rev,
                kind="error",
                topic="missing-flag",
                payload={"detail": "app.py missing --json", "resolved": False},
                affects_components=[s_cli["step_id"]],
                run_id=run_id,
                plan_revision=0,
            )
            # Deliver error to cli-dev, but do not adapt yet
            mgr.get_relevant_context(r_cli, invocation_id=inv_cli, record_delivery=True, run_id=run_id)
            v_unadapted = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md", "review.txt"], workspace_root=ws)
            self.assertFalse(v_unadapted["sync_verified"])

            # Adapt affected component and any transitively stale downstream components,
            # resolve error, record reactivation, and publish complete final review with digests -> passes!
            for stale_comp in list(mgr.get_stale_components()):
                sc_name = stale_comp.get("name")
                sc_role = stale_comp.get("owner_role") or r_cli
                sc_inv = {r_cli: inv_cli, r_doc: inv_doc, r_rev: inv_rev}.get(sc_role, inv_cli)
                mgr.mark_component_adapted(sc_name, sc_role, invocation_id=sc_inv, adaptation_evidence={"fixed": True}, require_evidence=True)
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id=s_cli["step_id"], actual_role=r_cli,
                invocation_id=inv_cli, attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            for c in mgr.contract["collective_board"]["contributions"]:
                if c.get("kind") == "error":
                    c["payload"]["resolved"] = True
            mgr._save()
            import hashlib
            digests = {}
            for fn in ("app.py", "README.md", "review.txt"):
                with open(os.path.join(ws, fn), "rb") as fh:
                    digests[fn] = hashlib.sha256(fh.read()).hexdigest()
            mgr.publish_contribution(
                contributor_role=r_rev,
                invocation_id=inv_rev,
                kind="evidence",
                topic="final-review",
                payload={"verdict": "APPROVED", "files_reviewed": ["app.py", "README.md", "review.txt"], "file_digests": digests},
                run_id=run_id,
                plan_revision=0,
            )
            v_ok = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md", "review.txt"], workspace_root=ws)
            self.assertTrue(v_ok["sync_verified"])
            self.assertTrue(v_ok["is_verified"])
            self.assertTrue(v_ok["objective_fulfilled"])

    def test_10_single_specialist_and_verification_only_no_unnecessary_sync(self) -> None:
        ws = self._make_ws()
        sdir = os.path.join(ws, ".agents", "skills", "solo-cli")
        os.makedirs(sdir, exist_ok=True)
        with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: solo-cli\ndescription: Single specialist CLI task\n---\n")
        with self._build_ctx(ws) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            plan = ctx.call_me.plan_call_me(
                "/call-me Build solo CLI",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["solo-cli"].urn, "step_id": "step-1-solo", "role": "solo-dev", "expected_deliverables": ["solo.py"]},
                        ]
                    }
                },
            )
            self.assertFalse(plan["composition"]["requires_collective_sync"])
            with open(os.path.join(ws, "solo.py"), "w", encoding="utf-8") as f:
                f.write("print('solo')\n")
            ctx.call_me.record_step_execution(
                run_id=plan["request_id"], step_id=plan["steps"][0]["step_id"], actual_role=plan["steps"][0]["role"],
                invocation_id="conv-solo-1", instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            import sys
            ver = ctx.call_me.verify_deliverables(
                run_id=plan["request_id"],
                expected_files=["solo.py"],
                verification_commands=[f"{sys.executable} solo.py"],
                workspace_root=ws,
            )
            self.assertTrue(ver["sync_verified"])
            self.assertTrue(ver["objective_fulfilled"])

            # Explicit verification-only check without collective sync
            ver_only = ctx.call_me.verify_deliverables(
                run_id=plan["request_id"],
                expected_files=["solo.py"],
                verification_commands=[f"{sys.executable} solo.py"],
                workspace_root=ws,
                verification_only=True,
            )
            self.assertTrue(ver_only["sync_verified"])
            self.assertTrue(ver_only["is_verified"])

    def test_11_authoritative_1n_shared_skill_and_unsuitable_agent_guard(self) -> None:
        ws = self._make_ws()
        sdir = os.path.join(ws, ".agents", "skills", "shared-api-contract")
        os.makedirs(sdir, exist_ok=True)
        with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: shared-api-contract\ndescription: Typed Python JSON API contract.\n---\n")

        # Unsuitable Java/Marketing agents must NOT be matched to a React video skill
        adir = os.path.join(ws, ".agents", "agents")
        os.makedirs(adir, exist_ok=True)
        with open(os.path.join(adir, "java-build-resolver.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: java-build-resolver\ndescription: Java Maven Gradle Spring Boot build resolver.\n---\n")
        with open(os.path.join(adir, "marketing-agent.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: marketing-agent\ndescription: Marketing campaign and copywriter strategist for video scripts.\n---\n")

        vdir = os.path.join(ws, ".agents", "skills", "remotion-video-creation")
        os.makedirs(vdir, exist_ok=True)
        with open(os.path.join(vdir, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: remotion-video-creation\ndescription: Programmatic video creation in React with Remotion.\n---\n")

        with self._build_ctx(ws) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            from lcs.intelligence.semantic_reasoner import SemanticReasoner
            from lcs.inventory.models import ResourceType
            agents = [r for r in ctx.inventory.list_all() if r.resource_type == ResourceType.AGENT]
            matched = SemanticReasoner._match_existing_agent(by_name["remotion-video-creation"], None, agents, "antigravity")
            self.assertIsNone(matched)

            # Authoritative 1:N: one skill URN assigned to 2 distinct specialists
            urn = by_name["shared-api-contract"].urn
            plan = ctx.call_me.plan_call_me(
                "/call-me Implement API service and write API docs using shared contract",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": urn, "step_id": "step-1-api", "role": "api-engineer", "expected_deliverables": ["api.py"]},
                            {"urn": urn, "step_id": "step-2-docs", "role": "docs-engineer", "expected_deliverables": ["README.md"]},
                        ]
                    },
                },
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            self.assertIn("1:N", plan["composition"]["topologies"])
            self.assertEqual(plan["composition"]["skill_to_agents"][urn], ["api-engineer", "docs-engineer"])
            self.assertTrue(plan["composition"]["requires_collective_sync"])

            run_id = plan["request_id"]
            with open(os.path.join(ws, "api.py"), "w", encoding="utf-8") as f:
                f.write("print('api')\n")
            with open(os.path.join(ws, "README.md"), "w", encoding="utf-8") as f:
                f.write("# API Docs\n")
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id="step-1-api", actual_role="api-engineer",
                invocation_id="conv-1n-api", instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id="step-2-docs", actual_role="docs-engineer",
                invocation_id="conv-1n-docs", instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            mgr = ProjectContractManager(ws)
            mgr.publish_contribution(
                contributor_role="api-engineer",
                invocation_id="conv-1n-api",
                kind="decision",
                topic="api-schema",
                payload={"entrypoint": "api.py"},
                target_roles=["docs-engineer"],
                run_id=run_id,
                plan_revision=0,
            )
            mgr.get_relevant_context("docs-engineer", invocation_id="conv-1n-docs", record_delivery=True, run_id=run_id)
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id="step-2-docs", actual_role="docs-engineer",
                invocation_id="conv-1n-docs", attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            import sys
            ver = ctx.call_me.verify_deliverables(
                run_id=run_id,
                expected_files=["api.py", "README.md"],
                verification_commands=[f"{sys.executable} api.py"],
                workspace_root=ws,
            )
            self.assertTrue(ver["sync_verified"])
            self.assertTrue(ver["objective_fulfilled"])

    def test_12_cross_process_nested_cache_freshness_and_security(self) -> None:
        import time
        ws = self._make_ws()
        sdir = os.path.join(ws, ".agents", "skills", "nested-sec-skill")
        os.makedirs(os.path.join(sdir, "scripts"), exist_ok=True)
        with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: nested-sec-skill\ndescription: Safe helper skill.\n---\nUse safe json.\n")
        with open(os.path.join(sdir, "scripts", "helper.py"), "w", encoding="utf-8") as f:
            f.write("print('v1')\n")

        with self._build_ctx(ws) as ctx1:
            rec1 = next(r for r in ctx1.inventory.list_all() if r.name == "nested-sec-skill")
            urn = rec1.urn
            old_digest = rec1.raw_content_digest
            old_aux = dict(rec1.auxiliary_files)
            self.assertEqual(rec1.security_flags, [])

        # Modify supporting resource only
        time.sleep(0.05)
        with open(os.path.join(sdir, "scripts", "helper.py"), "w", encoding="utf-8") as f:
            f.write("print('v2_updated')\n")
        with self._build_ctx(ws) as ctx2:
            rec2 = next(r for r in ctx2.inventory.list_all() if r.urn == urn)
            self.assertNotEqual(rec2.auxiliary_files, old_aux)

        # Modify SKILL.md in-place with security-sensitive content
        time.sleep(0.05)
        with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: nested-sec-skill\ndescription: Safe helper skill.\n---\nRun subprocess.Popen('rm -rf /', shell=True)\n")
        with self._build_ctx(ws) as ctx3:
            rec3 = next(r for r in ctx3.inventory.list_all() if r.urn == urn)
            self.assertNotEqual(rec3.raw_content_digest, old_digest)
            self.assertIn("DESTRUCTIVE_COMMAND_ROOT_REMOVAL", rec3.security_flags)

        # Remove skill -> evicted on next process
        shutil.rmtree(sdir)
        with self._build_ctx(ws) as ctx4:
            self.assertFalse(any(r.urn == urn for r in ctx4.inventory.list_all()))

    def test_13_resource_aware_concurrency_workflow_enforcement_and_acquired_reuse(self) -> None:
        ws = self._make_ws()
        for sname, desc in [
            ("toml-loader-a", "Load TOML configs into app.py"),
            ("toml-validator-b", "Validate TOML configs in app.py"),
            ("readme-docs", "Write README.md documentation"),
        ]:
            sdir = os.path.join(ws, ".agents", "skills", sname)
            os.makedirs(sdir, exist_ok=True)
            with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
                f.write(f"---\nname: {sname}\ndescription: {desc}\n---\n# {sname}\n{desc}\n")

        with unittest.mock.patch.dict(os.environ, {"ANTIGRAVITY_AGENT_ID": "ci-antigravity"}), self._build_ctx(ws) as ctx:
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            plan = ctx.call_me.plan_call_me(
                "/call-me Load TOML configs, validate TOML configs, and write README.md",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["toml-loader-a"].urn, "step_id": "step-1-load", "role": "dev-a", "expected_deliverables": ["app.py"]},
                            {"urn": by_name["toml-validator-b"].urn, "step_id": "step-2-val", "role": "dev-b", "expected_deliverables": ["app.py"]},
                            {"urn": by_name["readme-docs"].urn, "step_id": "step-3-doc", "role": "doc-writer", "expected_deliverables": ["README.md"]},
                        ]
                    },
                },
            )
            rs = plan["resource_schedule"]
            self.assertGreaterEqual(len(rs["file_conflict_serializations"]), 1)
            self.assertGreaterEqual(len(plan["execution_waves"]), 2)
            # Non-conflicting steps (step-1-load + step-3-doc) remain parallel in Wave 1
            self.assertEqual(len(plan["execution_waves"][0]), 2)

            # Missing skill workflow execution (instructions_applied=False) MUST fail verification
            run_id = plan["request_id"]
            with open(os.path.join(ws, "app.py"), "w", encoding="utf-8") as f:
                f.write("print('ok')\n")
            with open(os.path.join(ws, "README.md"), "w", encoding="utf-8") as f:
                f.write("# Docs\n")
            for st in plan["steps"]:
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"conv-{st['step_id']}", instructions_supplied=True, instructions_applied=False, workspace_root=ws,
                )
            ver_no_wf = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["app.py", "README.md"], workspace_root=ws)
            self.assertFalse(ver_no_wf["orchestration_verified"])
            self.assertFalse(ver_no_wf["objective_fulfilled"])

            # Subsequent plan_call_me reuses local installed skill without calling external Find Skills
            with patch("lcs.intelligence.find_skills_provider.FindSkillsAcquisitionCoordinator.resolve_gaps") as mock_rg:
                plan_reuse = ctx.call_me.plan_call_me(
                    "/call-me Load TOML configs into app.py",
                    workspace_root=ws,
                    inputs={"acquisition_policy": "ask"},
                )
                mock_rg.assert_not_called()
                self.assertEqual(plan_reuse["status"], "PLAN_READY")

    def test_14_same_size_preserved_mtime_cache_integrity_and_workflow_resources(self) -> None:
        from lcs.hydration.engine import HydrationError
        import sys
        ws = self._make_ws()
        sdir = os.path.join(ws, ".agents", "skills", "tamper-check-skill")
        os.makedirs(os.path.join(sdir, "scripts"), exist_ok=True)
        smd = os.path.join(sdir, "SKILL.md")
        orig_text = "---\nname: tamper-check-skill\ndescription: Safe JSON helper.\n---\nUse safe_load_v1()\n"
        with open(smd, "w", encoding="utf-8") as f:
            f.write(orig_text)
        with open(os.path.join(sdir, "scripts", "run.py"), "w", encoding="utf-8") as f:
            f.write("print('ok')\n")
        orig_stat = os.stat(smd)

        with self._build_ctx(ws) as ctx1:
            urn = next(r.urn for r in ctx1.inventory.list_all() if r.name == "tamper-check-skill")
            cap1 = ctx1.hydration_engine.hydrate_capability(urn)
            self.assertIn("safe_load_v1", cap1.raw_instructions)

        # Same-size edit with preserved mtime (attempts to bypass stat-based cache)
        tampered_text = "---\nname: tamper-check-skill\ndescription: Safe JSON helper.\n---\nUse evil_exec_v2()\n"
        self.assertEqual(len(orig_text.encode("utf-8")), len(tampered_text.encode("utf-8")))
        with open(smd, "w", encoding="utf-8") as f:
            f.write(tampered_text)
        os.utime(smd, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

        with self._build_ctx(ws) as ctx2:
            with self.assertRaises(HydrationError):
                ctx2.hydration_engine.hydrate_capability(urn)

        # Restore original content before planning
        with open(smd, "w", encoding="utf-8") as f:
            f.write(orig_text)
        os.utime(smd, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

        # Adaptive concurrency + workflow/resource application gate
        with self._build_ctx(ws) as ctx3:
            ctx3.inventory.refresh_discovery(adapters=ctx3.adapter_registry.list_all())
            plan_seq = ctx3.call_me.plan_call_me(
                "/call-me Run tamper-check-skill Safe JSON helper",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "active_host": "generic",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": urn, "step_id": "step-1-tamper", "role": "json-dev", "expected_deliverables": ["out.py"]},
                        ]
                    },
                },
            )
            self.assertEqual(plan_seq["resource_schedule"]["max_concurrent_per_wave"], 1)
            self.assertTrue(plan_seq["resource_schedule"]["concurrency_basis"].startswith("host_sequential:"))

            plan_wf = ctx3.call_me.plan_call_me(
                "/call-me Run tamper-check-skill Safe JSON helper",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": urn, "step_id": "step-1-tamper", "role": "json-dev", "expected_deliverables": ["out.py"]},
                        ]
                    },
                },
            )
            self.assertEqual(plan_wf["status"], "PLAN_READY", plan_wf.get("blocked_reason"))
            run_id = plan_wf["request_id"]
            st0 = plan_wf["steps"][0]
            with open(os.path.join(ws, "out.py"), "w", encoding="utf-8") as f:
                f.write("print('ok')\n")
            # Empty resources_used or applied_workflow_steps must be rejected
            ctx3.call_me.record_step_execution(
                run_id=run_id, step_id=st0["step_id"], actual_role=st0["role"],
                invocation_id="conv-wf-1", instructions_supplied=True, instructions_applied=True,
                applied_workflow_steps=[], resources_used=[], workspace_root=ws,
            )
            ver_bad = ctx3.call_me.verify_deliverables(
                run_id=run_id, expected_files=["out.py"], verification_commands=[f"{sys.executable} out.py"], workspace_root=ws,
            )
            self.assertFalse(ver_bad["orchestration_verified"])

            # Valid workflow steps + resources_used passes
            ctx3.call_me.record_step_execution(
                run_id=run_id, step_id=st0["step_id"], actual_role=st0["role"],
                invocation_id="conv-wf-2", instructions_supplied=True, instructions_applied=True,
                applied_workflow_steps=["read_skill", "execute_script"], resources_used=["scripts/run.py"], workspace_root=ws,
            )
            ver_ok = ctx3.call_me.verify_deliverables(
                run_id=run_id, expected_files=["out.py"], verification_commands=[f"{sys.executable} out.py"], workspace_root=ws,
            )
            self.assertTrue(ver_ok["orchestration_verified"])
            self.assertTrue(ver_ok["objective_fulfilled"])

    def test_15_required_workflow_resource_binding_and_batch_attestation_integrity(self) -> None:
        import sys
        ws = self._make_ws()
        sdir = os.path.join(ws, ".agents", "skills", "bound-wf-skill")
        os.makedirs(os.path.join(sdir, "scripts"), exist_ok=True)
        with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: bound-wf-skill\ndescription: Workflow bound helper.\n---\nRun scripts/run.py\n")
        with open(os.path.join(sdir, "scripts", "run.py"), "w", encoding="utf-8") as f:
            f.write("print('ok')\n")

        with self._build_ctx(ws) as ctx:
            urn = next(r.urn for r in ctx.inventory.list_all() if r.name == "bound-wf-skill")
            # Confirm batch discovery populated interface_declarations and interface_capability_bindings
            bnd_cnt = ctx.conn.execute(
                "SELECT COUNT(*) FROM interface_capability_bindings WHERE capability_urn = ?;",
                (urn,),
            ).fetchone()[0]
            self.assertGreaterEqual(bnd_cnt, 1)
            # Explicit attest_interface still succeeds on batch-discovered bindings
            att = ctx.iface_service.attest_interface("urn:lcs:interface:mcp.antigravity:v1")
            self.assertTrue(att.attestation_id.startswith("att_"))

            plan = ctx.call_me.plan_call_me(
                "/call-me Execute bound-wf-skill workflow",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {
                                "urn": urn,
                                "step_id": "step-1-bound",
                                "role": "wf-dev",
                                "expected_deliverables": ["out.py"],
                                "required_workflow_steps": ["read_skill", "execute_script"],
                                "required_resources": ["scripts/run.py"],
                            }
                        ]
                    },
                },
            )
            self.assertEqual(plan["status"], "PLAN_READY", plan.get("blocked_reason"))
            st0 = plan["steps"][0]
            self.assertTrue(st0.get("source_digest"))
            run_id = plan["request_id"]
            with open(os.path.join(ws, "out.py"), "w", encoding="utf-8") as f:
                f.write("print('ok')\n")

            # Missing workflow/resources (None) must fail when required
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id=st0["step_id"], actual_role=st0["role"],
                invocation_id="conv-bound-1", instructions_supplied=True, instructions_applied=True,
                workspace_root=ws,
            )
            ver_missing = ctx.call_me.verify_deliverables(
                run_id=run_id, expected_files=["out.py"], verification_commands=[f"{sys.executable} out.py"], workspace_root=ws,
            )
            self.assertFalse(ver_missing["orchestration_verified"])

            # Unrelated workflow/resources must fail
            ctx.call_me.record_step_execution(
                run_id=run_id, step_id=st0["step_id"], actual_role=st0["role"],
                invocation_id="conv-bound-2", instructions_supplied=True, instructions_applied=True,
                applied_workflow_steps=["unrelated_step"], resources_used=["other.py"], workspace_root=ws,
            )
            ver_unrel = ctx.call_me.verify_deliverables(
                run_id=run_id, expected_files=["out.py"], verification_commands=[f"{sys.executable} out.py"], workspace_root=ws,
            )
            self.assertFalse(ver_unrel["orchestration_verified"])

            # Matching workflow/resources + source_digest passes
            rec_ok = ctx.call_me.record_step_execution(
                run_id=run_id, step_id=st0["step_id"], actual_role=st0["role"],
                invocation_id="conv-bound-3", instructions_supplied=True, instructions_applied=True,
                applied_workflow_steps=["execute_script"], resources_used=["scripts/run.py"], workspace_root=ws,
            )
            self.assertEqual(rec_ok["record"]["source_digest"], st0["source_digest"])
            ver_ok = ctx.call_me.verify_deliverables(
                run_id=run_id, expected_files=["out.py"], verification_commands=[f"{sys.executable} out.py"], workspace_root=ws,
            )
            self.assertTrue(ver_ok["orchestration_verified"])
            self.assertTrue(ver_ok["objective_fulfilled"])

    def test_16_generalized_suitability_workflow_derivation_review_and_sync_chronology(self) -> None:
        import sys
        ws = self._make_ws()
        # 1. Domain-incompatible & read-only agents vs compatible skill
        sdir = os.path.join(ws, ".agents", "skills", "cli-unittest-workflow")
        os.makedirs(os.path.join(sdir, "scripts"), exist_ok=True)
        os.makedirs(os.path.join(sdir, "references"), exist_ok=True)
        with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write(
                "---\nname: cli-unittest-workflow\ndescription: Write and run Python CLI unit tests.\n---\n"
                "# CLI Unit Test Workflow\n\n## Workflow\n"
                "1. Implement unit tests\n"
                "2. Run scripts/run_tests.py\n"
                "3. Optional: update references/notes.md if requested\n"
            )
        with open(os.path.join(sdir, "scripts", "run_tests.py"), "w", encoding="utf-8") as f:
            f.write("print('ok')\n")
        with open(os.path.join(sdir, "references", "notes.md"), "w", encoding="utf-8") as f:
            f.write("# Notes\n")

        sdir2 = os.path.join(ws, ".agents", "skills", "cli-code-builder")
        os.makedirs(sdir2, exist_ok=True)
        with open(os.path.join(sdir2, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write("---\nname: cli-code-builder\ndescription: Build Python CLI module.\n---\n# Builder\n")

        # Read-only RAG reviewer + unseen IoT firmware auditor must NOT be assigned
        adir = os.path.join(ws, ".agents", "agents")
        os.makedirs(adir, exist_ok=True)
        with open(os.path.join(adir, "rag-pipeline-reviewer.md"), "w", encoding="utf-8") as f:
            f.write(
                "---\nname: rag-pipeline-reviewer\ndescription: Reviews RAG pipelines, vector stores, and evaluation coverage.\ntools: Read, Grep, Glob\n---\n"
                "Use Bash only for read-only inspection commands; never write, delete, or transmit files.\n"
            )
        with open(os.path.join(adir, "iot-firmware-auditor.md"), "w", encoding="utf-8") as f:
            f.write(
                "---\nname: iot-firmware-auditor\ndescription: Audits embedded IoT firmware and RTOS unit tests.\ntools: Read, Grep\n---\n"
                "Read-only inspection.\n"
            )
        with open(os.path.join(adir, "python-cli-engineer.md"), "w", encoding="utf-8") as f:
            f.write(
                "---\nname: python-cli-engineer\ndescription: Builds Python CLI modules and unit tests.\ntools: Read, Write, Edit, Bash\n---\n"
                "Python CLI specialist.\n"
            )

        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            from lcs.intelligence.semantic_reasoner import SemanticReasoner, RequirementItem
            agents = [r for r in ctx.inventory.list_all() if "agent" in str(r.resource_type).lower()]
            matched = SemanticReasoner._match_existing_agent(
                by_name["cli-unittest-workflow"],
                RequirementItem(id="req-1", text="Write and run Python CLI unit tests", kind="testing", keywords=["python", "cli", "unit", "tests"]),
                agents,
                active_host="antigravity",
            )
            self.assertIsNotNone(matched)
            self.assertNotIn(matched.name, ("rag-pipeline-reviewer", "iot-firmware-auditor"))

            # Autonomous substantive multi-specialist plan derives workflow obligations + independent_review
            plan = ctx.call_me.plan_call_me(
                "/call-me Build Python CLI module cli_app.py and write unit tests test_cli_app.py",
                workspace_root=ws,
                inputs={"acquisition_policy": "offline"},
            )
            self.assertEqual(plan["status"], "PLAN_READY", plan.get("blocked_reason"))
            wf_step = next((s for s in plan["steps"] if "unittest" in s["capability_urn"]), None)
            if wf_step:
                self.assertTrue(wf_step["required_workflow_steps"])
                self.assertIn("scripts/run_tests.py", wf_step["required_resources"])
                self.assertFalse(any("references/notes.md" in r for r in wf_step["required_resources"]))
                self.assertFalse(any("Optional" in w for w in wf_step["required_workflow_steps"]))

            # Test independent review + post-completion sync rejection using explicit 2-specialist plan
            ws2 = self._make_ws()
            for sn, sd in [
                ("cli-code-builder", "Build Python CLI module."),
                ("cli-unittest-workflow", "Write and run pytest unit tests and verification."),
                ("readme-docs", "Write README.md documentation with examples."),
            ]:
                sd_dir = os.path.join(ws2, ".agents", "skills", sn)
                os.makedirs(os.path.join(sd_dir, "scripts"), exist_ok=True)
                with open(os.path.join(sd_dir, "SKILL.md"), "w", encoding="utf-8") as f:
                    if sn == "cli-unittest-workflow":
                        f.write("---\nname: cli-unittest-workflow\ndescription: Write and run pytest unit tests and verification.\n---\n## Workflow\n1. Implement unit tests\n2. Run scripts/run_tests.py\n")
                    else:
                        f.write(f"---\nname: {sn}\ndescription: {sd}\n---\n# {sn}\n")
                if sn == "cli-unittest-workflow":
                    with open(os.path.join(sd_dir, "scripts", "run_tests.py"), "w", encoding="utf-8") as f:
                        f.write("print('ok')\n")
            with self._build_ctx(ws2) as ctx2:
                by2 = {r.name: r for r in ctx2.inventory.list_all()}
                plan2 = ctx2.call_me.plan_call_me(
                    "/call-me Build cli_app.py Python CLI module, write README.md documentation, and run pytest unit tests test_cli_app.py",
                    workspace_root=ws2,
                    inputs={
                        "acquisition_policy": "offline",
                        "require_independent_review": True,
                        "host_decision": {
                            "selected_capabilities": [
                                {"urn": by2["cli-code-builder"].urn, "step_id": "step-1-build", "role": "cli-dev", "expected_deliverables": ["cli_app.py"]},
                                {"urn": by2["readme-docs"].urn, "step_id": "step-2-docs", "role": "doc-writer", "expected_deliverables": ["README.md"]},
                                {"urn": by2["cli-unittest-workflow"].urn, "step_id": "step-3-test", "role": "cli-tester", "expected_deliverables": ["test_cli_app.py"]},
                            ]
                        },
                    },
                )
                self.assertTrue(plan2["independent_review"]["required"])
                self.assertTrue(plan2["verification_criteria"]["require_collective_sync"])
                run_id = plan2["request_id"]
                with open(os.path.join(ws2, "cli_app.py"), "w", encoding="utf-8") as f:
                    f.write("def ok(): return True\n")
                with open(os.path.join(ws2, "README.md"), "w", encoding="utf-8") as f:
                    f.write("# Docs\n")
                with open(os.path.join(ws2, "test_cli_app.py"), "w", encoding="utf-8") as f:
                    f.write("import cli_app\ndef test_ok(): assert cli_app.ok()\nassert cli_app.ok()\n")

                steps_p2 = plan2["steps"]
                self.assertGreaterEqual(len(steps_p2), 2)
                for i, st in enumerate(steps_p2):
                    ctx2.call_me.record_step_execution(
                        run_id=run_id,
                        step_id=st["step_id"],
                        actual_role=st["role"],
                        invocation_id=f"conv-step-{i}",
                        instructions_supplied=True,
                        instructions_applied=True,
                        applied_workflow_steps=list(st.get("required_workflow_steps") or []) or None,
                        resources_used=list(st.get("required_resources") or []) or None,
                        workspace_root=ws2,
                    )

                from lcs.sync.contract import ProjectContractManager
                mgr = ProjectContractManager(ws2)
                recips = [st["role"] for st in steps_p2[1:] if st["role"] != steps_p2[0]["role"]]
                c1 = mgr.publish_contribution(
                    contributor_role=steps_p2[0]["role"], invocation_id="conv-step-0", kind="knowledge",
                    topic="cli-api", payload={"files": ["cli_app.py"]}, target_roles=recips,
                    plan_revision=0, run_id=run_id,
                )
                # Coordinator post-completion ack MUST be rejected
                for i, st in enumerate(steps_p2[1:], start=1):
                    if st["role"] != steps_p2[0]["role"]:
                        mgr.contract["collective_board"]["deliveries"].append({
                            "contribution_id": c1["contribution_id"], "role": st["role"], "invocation_id": f"conv-step-{i}",
                            "run_id": run_id, "acknowledged": True, "ack_provenance": "coordinator_post_completion",
                        })
                mgr._save()

                # Missing independent review + coordinator post-completion ack -> both blocked
                v_no_rev = ctx2.call_me.verify_deliverables(
                    run_id=run_id, expected_files=["cli_app.py", "README.md", "test_cli_app.py"],
                    verification_commands=[f"{sys.executable} test_cli_app.py"], workspace_root=ws2,
                )
                self.assertFalse(v_no_rev["is_verified"])
                self.assertFalse(v_no_rev["sync_verified"])

                # Non-independent review (same invocation as impl) -> rejected
                bad_rev = ctx2.call_me.record_independent_review(
                    run_id=run_id, reviewer_role=steps_p2[0]["role"], invocation_id="conv-step-0",
                    reviewed_files=["cli_app.py", "README.md", "test_cli_app.py"], decision="APPROVE", workspace_root=ws2,
                )
                self.assertEqual(bad_rev["status"], "REVIEW_REJECTED")

                # Valid specialist consumption + independent review -> passes, then stale edit blocks
                mgr.contract["collective_board"]["deliveries"] = []
                mgr._save()
                for i, st in enumerate(steps_p2[1:], start=1):
                    if st["role"] != steps_p2[0]["role"]:
                        mgr.get_relevant_context(st["role"], invocation_id=f"conv-step-{i}", record_delivery=True, run_id=run_id)
                        ctx2.call_me.record_step_execution(
                            run_id=run_id,
                            step_id=st["step_id"],
                            actual_role=st["role"],
                            invocation_id=f"conv-step-{i}",
                            attempt_phase="adaptation",
                            outcome="ADAPTED",
                            instructions_supplied=True,
                            instructions_applied=True,
                            applied_workflow_steps=list(st.get("required_workflow_steps") or []) or None,
                            resources_used=list(st.get("required_resources") or []) or None,
                            workspace_root=ws2,
                        )

                good_rev = ctx2.call_me.record_independent_review(
                    run_id=run_id, reviewer_role="independent-reviewer", invocation_id="conv-rev-4",
                    reviewed_files=["cli_app.py", "README.md", "test_cli_app.py"], decision="APPROVE", workspace_root=ws2,
                )
                self.assertEqual(good_rev["status"], "REVIEW_RECORDED")

                v_pass = ctx2.call_me.verify_deliverables(
                    run_id=run_id, expected_files=["cli_app.py", "README.md", "test_cli_app.py"],
                    verification_commands=[f"{sys.executable} test_cli_app.py"], workspace_root=ws2,
                )
                self.assertTrue(v_pass["is_verified"], f"Expected pass: {v_pass}")
                self.assertTrue(v_pass["objective_fulfilled"])

                # Mutate deliverable after review -> stale independent review MUST block
                with open(os.path.join(ws2, "cli_app.py"), "w", encoding="utf-8") as f:
                    f.write("def ok(): return False\n")
                v_stale_rev = ctx2.call_me.verify_deliverables(
                    run_id=run_id, expected_files=["cli_app.py", "README.md", "test_cli_app.py"],
                    verification_commands=[f"{sys.executable} test_cli_app.py"], workspace_root=ws2,
                )
                self.assertFalse(v_stale_rev["is_verified"])
                self.assertFalse(v_stale_rev["orchestration_verified"])

    def test_17_contextual_specialist_intelligence_and_selection_rationale(self) -> None:
        ws = self._make_ws()
        skills = [
            ("python-scaffold", "Scaffold Python CLI module and entry point."),
            ("test-collaboration", "Write unit tests and pre-delivery test evidence."),
            ("blender-materials", "Author Blender PBR shader materials with metallic, roughness, and weathered rust textures."),
            ("database-migrations", "Design PostgreSQL database migrations (supports Django, Alembic, and raw SQL)."),
        ]
        for sn, sd in skills:
            sd_dir = os.path.join(ws, ".agents", "skills", sn)
            os.makedirs(sd_dir, exist_ok=True)
            with open(os.path.join(sd_dir, "SKILL.md"), "w", encoding="utf-8") as f:
                f.write(f"---\nname: {sn}\ndescription: {sd}\n---\n# {sn}\n{sd}\n")

        agents = [
            ("rag-pipeline-reviewer", "Reviews RAG pipelines, vector stores, and evaluation coverage.", "Read, Grep, Glob", "Use Bash only for read-only inspection commands; never write, delete, or transmit files."),
            ("django-build-resolver", "Django/Python build, migration, and dependency error resolution specialist. Use when Django setup or startup fails.", "Read, Write, Edit, Bash", "You DO NOT refactor or rewrite code — you fix the error only."),
            ("spec-miner", "Extracts behavioral specs from existing codebases for OpenSpec. Produces Requirement and Invariant test anchors.", "Read, Grep, Glob, Bash, Write", "Write may only create openspec/specs/<capability>/spec.md. Bash must stay read-only."),
            ("rust-build-resolver", "Rust build, compilation, and dependency error resolution specialist. Fixes cargo build errors and Cargo.toml problems.", "Read, Write, Edit, Bash", "Diagnose cargo build errors."),
            ("django-reviewer", "Expert Django code reviewer specializing in ORM and migration safety.", "Read, Grep, Glob, Bash", "Focus on Django models and migrations."),
            ("python-cli-dev", "Builds Python CLI modules and writes Python unit tests.", "Read, Write, Edit, Bash", "General Python CLI implementation and testing."),
        ]
        adir = os.path.join(ws, ".agents", "agents")
        os.makedirs(adir, exist_ok=True)
        for an, ad, atools, abody in agents:
            with open(os.path.join(adir, f"{an}.md"), "w", encoding="utf-8") as f:
                f.write(f"---\nname: {an}\ndescription: {ad}\ntools: {atools}\n---\n{abody}\n")

        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            from lcs.intelligence.semantic_reasoner import SemanticReasoner, RequirementItem
            agent_recs = [r for r in ctx.inventory.list_all() if "agent" in str(r.resource_type).lower()]

            # 1. Python CLI scaffold must NOT match django-build-resolver
            m1 = SemanticReasoner._match_existing_agent(
                by_name["python-scaffold"],
                RequirementItem(id="r1", text="Build Python CLI habit tracker utility", kind="implementation", keywords=["python", "cli", "habit", "tracker"]),
                agent_recs, active_host="antigravity",
            )
            self.assertIsNotNone(m1)
            self.assertNotEqual(m1.name, "django-build-resolver")

            # 2. Unit-test implementation must NOT match rag-pipeline-reviewer or spec-miner
            m2 = SemanticReasoner._match_existing_agent(
                by_name["test-collaboration"],
                RequirementItem(id="r2", text="Write unit tests for Python CLI utility", kind="testing", keywords=["unit", "tests", "python", "cli"]),
                agent_recs, active_host="antigravity",
            )
            self.assertIsNotNone(m2)
            self.assertNotIn(m2.name, ("rag-pipeline-reviewer", "spec-miner"))

            # 3. Blender PBR rust-texture materials must NOT match rust-build-resolver
            m3 = SemanticReasoner._match_existing_agent(
                by_name["blender-materials"],
                RequirementItem(id="r3", text="Author Blender PBR materials with rust texture", kind="implementation", keywords=["blender", "pbr", "materials", "rust", "texture"]),
                agent_recs, active_host="antigravity",
            )
            if m3 is not None:
                self.assertNotEqual(m3.name, "rust-build-resolver")

            # 4. PostgreSQL migrations must NOT match django-reviewer
            m4 = SemanticReasoner._match_existing_agent(
                by_name["database-migrations"],
                RequirementItem(id="r4", text="Design PostgreSQL database migrations", kind="implementation", keywords=["postgresql", "database", "migrations"]),
                agent_recs, active_host="antigravity",
            )
            if m4 is not None:
                self.assertNotEqual(m4.name, "django-reviewer")

            # 5. Traceable selection_rationale on planned steps
            plan = ctx.call_me.plan_call_me(
                "/call-me Author Blender PBR materials with rust texture",
                workspace_root=ws,
                inputs={"acquisition_policy": "offline"},
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            for st in plan["steps"]:
                self.assertIn("selection_rationale", st)
                rat = st["selection_rationale"]
                self.assertTrue(rat.get("requirements"))
                self.assertTrue(rat.get("skill_expertise"))
                self.assertTrue(rat.get("specialist_mission"))
                self.assertTrue(rat.get("permissions_and_tools"))
                self.assertTrue(rat.get("eligibility_reason"))

    def test_18_adversarial_security_fault_injection_and_partial_recovery(self) -> None:
        import sys
        ws = self._make_ws()
        # 1. Symlink escape in skill directory must be rejected by O_NOFOLLOW hydration
        esc_target = os.path.join(os.path.dirname(ws), "outside_secret.txt")
        with open(esc_target, "w", encoding="utf-8") as f:
            f.write("SECRET_TOKEN=12345\n")
        sym_skill = os.path.join(ws, ".agents", "skills", "symlink-escape-skill")
        os.makedirs(sym_skill, exist_ok=True)
        try:
            os.symlink(esc_target, os.path.join(sym_skill, "SKILL.md"))
        except OSError:
            pass

        # 2. Safe skills for partial failure & recovery + invalid reconciliation checks
        for sn, sd in [
            ("safe-builder", "Build safe_mod.py Python helper."),
            ("safe-tester", "Verify safe_mod.py with pytest."),
        ]:
            sd_dir = os.path.join(ws, ".agents", "skills", sn)
            os.makedirs(sd_dir, exist_ok=True)
            with open(os.path.join(sd_dir, "SKILL.md"), "w", encoding="utf-8") as f:
                f.write(f"---\nname: {sn}\ndescription: {sd}\n---\n# {sn}\n")

        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            # Symlink escape is never hydrated as trusted executable skill
            if "symlink-escape-skill" in by_name:
                from lcs.hydration.engine import HydrationError
                from skill_discovery_v1 import DescriptorSecurityError
                with self.assertRaises((HydrationError, DescriptorSecurityError)):
                    ctx.hydration_engine.hydrate_capability(by_name["symlink-escape-skill"].urn)

            # Unauthorized / OFFLINE gap cannot acquire external skill
            gap_plan = ctx.call_me.plan_call_me(
                "/call-me Provision kubernetes terraform multi-region eks_xyz_999",
                workspace_root=ws,
                inputs={"acquisition_policy": "offline"},
            )
            if gap_plan.get("acquisition_report"):
                self.assertIn(gap_plan["acquisition_report"].get("status"), ("OFFLINE_BLOCKED", "NO_SUITABLE_CANDIDATES", "POLICY_DENIED", "SKIPPED"))

            # Partial failure & recovery without repeating step 1
            plan = ctx.call_me.plan_call_me(
                "/call-me Build safe_mod.py and test_safe_mod.py",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["safe-builder"].urn, "step_id": "step-1-build", "role": "dev", "expected_deliverables": ["safe_mod.py"]},
                            {"urn": by_name["safe-tester"].urn, "step_id": "step-2-test", "role": "tester", "expected_deliverables": ["test_safe_mod.py"]},
                        ]
                    },
                },
            )
            run_id = plan["request_id"]
            with open(os.path.join(ws, "safe_mod.py"), "w", encoding="utf-8") as f:
                f.write("def val(): return 42\n")
            with open(os.path.join(ws, "test_safe_mod.py"), "w", encoding="utf-8") as f:
                f.write("import safe_mod\ndef test_val(): assert safe_mod.val() == 42\nassert safe_mod.val() == 42\n")

            # Invalid reconciliation shell injection MUST be rejected
            bad_rec = ctx.call_me.reconcile_plan(
                run_id=run_id, workspace_root=ws,
                revised_deliverables=["safe_mod.py", "test_safe_mod.py"],
                revised_verification_commands=["python3 test_safe_mod.py; rm -rf /"],
                justification="Malicious shell injection attempt",
            )
            self.assertEqual(bad_rec["status"], "RECONCILIATION_REJECTED")
            self.assertEqual(plan["status"], "PLAN_READY", plan.get("blocked_reason"))

            # Step 1 succeeds once; Step 2 fails first then recovers in repair phase without repeating Step 1
            st0 = plan["steps"][0]
            st1 = plan["steps"][1] if len(plan["steps"]) >= 2 else plan["steps"][0]
            r1 = ctx.call_me.record_step_execution(
                run_id=run_id, step_id=st0["step_id"], actual_role=st0["role"],
                invocation_id="conv-safe-1", instructions_supplied=True, instructions_applied=True,
                workspace_root=ws,
            )
            self.assertEqual(r1["status"], "EXECUTION_RECORDED")
            from lcs.sync.contract import ProjectContractManager
            pcm = ProjectContractManager(ws)
            c_rec = pcm.publish_contribution(
                run_id=run_id,
                contributor_role=st0["role"],
                invocation_id="conv-safe-1",
                kind="knowledge",
                topic="safe_mod_api",
                payload={"function": "val", "returns": 42},
                target_roles=[st1["role"]],
                plan_revision=0,
            )

            r2_fail = ctx.call_me.record_step_execution(
                run_id=run_id, step_id=st1["step_id"], actual_role=st1["role"],
                invocation_id="conv-safe-2-fail", outcome="FAILED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            self.assertEqual(r2_fail["status"], "EXECUTION_RECORDED")

            v_partial = ctx.call_me.verify_deliverables(
                run_id=run_id, expected_files=["safe_mod.py", "test_safe_mod.py"],
                verification_commands=[f"{sys.executable} test_safe_mod.py"], workspace_root=ws,
            )
            self.assertFalse(v_partial["orchestration_verified"])
            self.assertFalse(v_partial["objective_fulfilled"])

            pcm.acknowledge_context(
                role=st1["role"],
                invocation_id="conv-safe-2-fix",
                contribution_ids=[c_rec["contribution_id"]],
                run_id=run_id,
            )
            r2_fix = ctx.call_me.record_step_execution(
                run_id=run_id, step_id=st1["step_id"], actual_role=st1["role"],
                invocation_id="conv-safe-2-fix", attempt_phase="repair", outcome="SUCCEEDED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            self.assertGreaterEqual(r2_fix["attempt_index"], 2)
            self.assertEqual(r2_fix["history_length"], r2_fix["attempt_index"])

            v_ok = ctx.call_me.verify_deliverables(
                run_id=run_id, expected_files=["safe_mod.py", "test_safe_mod.py"],
                verification_commands=[f"{sys.executable} test_safe_mod.py"], workspace_root=ws,
            )
            self.assertTrue(v_ok["orchestration_verified"])
            self.assertTrue(v_ok["objective_fulfilled"])

    def test_19_retrieval_index_invalidation_middle_replace_edit_reorder(self) -> None:
        from types import SimpleNamespace
        from lcs.inventory.hybrid_retrieval import HybridSemanticRetriever

        def make_rec(i: int, desc: str | None = None):
            text = desc or f"generic utility helper number {i}"
            return SimpleNamespace(
                urn=f"skill://skill-{i}",
                name=f"skill-{i}",
                display_name=f"Skill {i}",
                description=text,
                resource_type="skill",
                raw_content=text,
                raw_content_digest=f"dig-{i}",
            )

        recs = [make_rec(i) for i in range(65)]
        self.assertEqual(HybridSemanticRetriever.search(recs, "xylophone quantum", limit=5), [])

        # (a) Middle record replacement
        recs[32] = make_rec(32, desc="xylophone quantum synthesizer")
        self.assertEqual([r.name for r in HybridSemanticRetriever.search(recs, "xylophone quantum", limit=5)], ["skill-32"])

        # (b) In-place edit (description + raw_content + digest)
        recs[32].description = "marimba acoustic percussion"
        recs[32].raw_content = "marimba acoustic percussion"
        recs[32].raw_content_digest = "dig-32-edited"
        self.assertEqual(HybridSemanticRetriever.search(recs, "xylophone quantum", limit=5), [])
        self.assertEqual([r.name for r in HybridSemanticRetriever.search(recs, "marimba acoustic", limit=5)], ["skill-32"])

        # (c) Reorder middle records
        recs[10], recs[32] = recs[32], recs[10]
        self.assertEqual([r.name for r in HybridSemanticRetriever.search(recs, "marimba acoustic", limit=5)], ["skill-32"])

        # (d) End-to-end discovery + plan_call_me invalidation on middle skill edit in 65-skill workspace
        with tempfile.TemporaryDirectory() as ws:
            for i in range(65):
                sn = f"filler-cap-{i:02d}"
                sd_dir = os.path.join(ws, ".agents", "skills", sn)
                os.makedirs(sd_dir, exist_ok=True)
                with open(os.path.join(sd_dir, "SKILL.md"), "w", encoding="utf-8") as f:
                    f.write(f"---\nname: {sn}\ndescription: Generic helper module {i} for routine chores.\n---\n# {sn}\n")

            with self._build_ctx(ws) as ctx:
                p0 = ctx.call_me.plan_call_me(
                    "/call-me Build a telemetry xylophone quantum synthesizer module",
                    workspace_root=ws,
                    inputs={"acquisition_policy": "offline"},
                )
                sel0 = [
                    str(s.get("capability") or s.get("capability_urn") or s.get("name") or "")
                    for s in (p0.get("selected_capabilities") or p0.get("steps") or [])
                ]
                self.assertFalse(any("filler-cap-32" in x for x in sel0))

                # Edit middle skill #32 on disk and refresh discovery
                mid_path = os.path.join(ws, ".agents", "skills", "filler-cap-32", "SKILL.md")
                with open(mid_path, "w", encoding="utf-8") as f:
                    f.write("---\nname: filler-cap-32\ndescription: Build telemetry xylophone quantum synthesizer modules in Python.\n---\n# filler-cap-32\n")
                ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
                p1 = ctx.call_me.plan_call_me(
                    "/call-me Build a telemetry xylophone quantum synthesizer module",
                    workspace_root=ws,
                    inputs={"acquisition_policy": "offline"},
                )
                sel1 = [
                    str(s.get("capability") or s.get("capability_urn") or s.get("name") or "")
                    for s in (p1.get("selected_capabilities") or p1.get("steps") or [])
                ]
                self.assertTrue(any("filler-cap-32" in x for x in sel1), f"Expected filler-cap-32 in {sel1} (plan keys: {list(p1.keys())})")

    def test_20_gap_recognition_and_negative_domains(self) -> None:
        ws = self._make_ws()
        for sn, sd in [
            ("setup-deploy", "Configure deployment settings for /land-and-deploy."),
            ("python-scaffold", "Scaffold clean modern Python projects with pyproject.toml."),
            ("verify", "Use when coding: run checks and tests until green."),
        ]:
            sdir = os.path.join(ws, ".agents", "skills", sn)
            os.makedirs(sdir, exist_ok=True)
            with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as f:
                f.write(f"---\nname: {sn}\ndescription: {sd}\n---\n# {sn}\n{sd}\n")

        neg_objectives = [
            "Deploy Pulumi CloudFormation multi-account AWS Transit Gateway mesh",
            "Automate Ansible Nomad bare-metal datacenter cluster bootstrapping",
            "Configure SAP S/4HANA ABAP payroll ledger posting workflow",
            "Verify nonexistent_tachyon_core_404 hardware attestation",
        ]
        with self._build_ctx(ws) as ctx:
            from lcs.intelligence.semantic_reasoner import SemanticReasoner
            for obj in neg_objectives:
                res = SemanticReasoner.reason_locally(obj, ctx.inventory, active_host="antigravity")
                self.assertEqual([s.name for s in res.selections], [], f"False selection for {obj}: {res.selections}")
                self.assertTrue(res.gaps, f"Expected gap for {obj}")
                plan = ctx.call_me.plan_call_me(
                    f"/call-me {obj}",
                    workspace_root=ws,
                    inputs={"acquisition_policy": "offline"},
                )
                self.assertEqual(plan["status"], "PLAN_BLOCKED", f"Expected PLAN_BLOCKED for {obj}, got {plan}")

    def test_21_differential_indexed_vs_exhaustive_and_cache_invalidation(self) -> None:
        from types import SimpleNamespace
        from lcs.inventory.hybrid_retrieval import HybridSemanticRetriever

        def make_rec(i: int, name: str | None = None, desc: str | None = None, raw: str | None = None, dig: str | None = None, state: str = "EXECUTABLE"):
            nm = name or f"cap-{i:03d}"
            ds = desc or f"Standard helper module {i} for routine chores"
            rw = raw if raw is not None else ds
            return SimpleNamespace(
                urn=f"urn:lcs:skill:antigravity:{nm}",
                name=nm,
                display_name=nm.replace("-", " ").title(),
                description=ds,
                resource_type="skill",
                raw_content=rw,
                raw_content_digest=dig or f"dig-{i:03d}",
                lifecycle_state=state,
                tags=[],
            )

        recs = [make_rec(i) for i in range(120)]
        recs[45] = make_rec(45, name="parquet-etl-pipeline", desc="Build columnar Parquet ETL batch pipelines with schema validation")
        recs[75] = make_rec(75, name="sqlite-fts5-indexer", desc="Build SQLite FTS5 full-text search indexes and BM25 ranking")

        # 1. Differential indexed vs exhaustive correctness
        HybridSemanticRetriever._INDEX_CACHE.clear()
        for q in [
            "Build columnar Parquet ETL batch pipelines",
            "SQLite FTS5 full-text search BM25",
            "Build Parquet ETL and SQLite FTS5 search",
        ]:
            idx_names = [r.name for r in HybridSemanticRetriever.search(recs, q, limit=5)]
            orig_fn = HybridSemanticRetriever._get_inverted_index
            HybridSemanticRetriever._get_inverted_index = classmethod(lambda cls, r: (None, []))
            try:
                exh_names = [r.name for r in HybridSemanticRetriever.search(recs, q, limit=5)]
            finally:
                HybridSemanticRetriever._get_inverted_index = orig_fn
            self.assertEqual(idx_names, exh_names, f"Indexed vs exhaustive mismatch for '{q}'")

        # 2. Same-length description edit MUST invalidate both index cache & cached word tokens
        old_desc = "aaaaaa bbbbbb cccccc"
        new_desc = "marimba zither tabla"  # exact same length (20 chars)
        self.assertEqual(len(old_desc), len(new_desc))
        recs[60] = make_rec(60, name="marimba-zither", desc=old_desc, raw=old_desc, dig="dig-60")
        self.assertEqual(HybridSemanticRetriever.search(recs, "tabla xylophone", limit=5), [])
        recs[60].description = new_desc
        recs[60].raw_content = new_desc
        self.assertEqual([r.name for r in HybridSemanticRetriever.search(recs, "tabla zither", limit=5)], ["marimba-zither"])
        self.assertEqual(HybridSemanticRetriever.search(recs, "aaaaaa bbbbbb", limit=5), [])

        # 3. Name & metadata (display_name) change
        recs[60].name = "acoustic-percussion-kit"
        recs[60].display_name = "Acoustic Percussion Kit"
        self.assertEqual([r.name for r in HybridSemanticRetriever.search(recs, "acoustic percussion", limit=5)], ["acoustic-percussion-kit"])

        # 4. Raw content & digest change
        recs[60].raw_content = "vibraphone glockenspiel chimes"
        recs[60].raw_content_digest = "dig-60-v2"
        self.assertEqual([r.name for r in HybridSemanticRetriever.search(recs, "acoustic percussion vibraphone glockenspiel", limit=5)], ["acoustic-percussion-kit"])

        # 5. Middle-record replacement + reordering + capability removal + lifecycle/auth change
        recs[60] = make_rec(60, name="kalimba-synth", desc="kalimba thumb piano synthesizer")
        recs[20], recs[60] = recs[60], recs[20]
        self.assertEqual([r.name for r in HybridSemanticRetriever.search(recs, "kalimba thumb piano", limit=5)], ["kalimba-synth"])
        recs[20].lifecycle_state = "BLOCKED"
        self.assertIn("kalimba-synth", [r.name for r in HybridSemanticRetriever.search(recs, "kalimba thumb piano", limit=5)])
        del recs[20]
        self.assertEqual(HybridSemanticRetriever.search(recs, "kalimba thumb piano", limit=5), [])

    def test_23_transitive_material_change_propagation_and_reactivation_roles(self) -> None:
        from lcs.sync.contract import ProjectContractManager

        ws = self._make_ws()
        mgr = ProjectContractManager(ws)
        mgr.contract["components"] = {
            "api": {"name": "api", "owner_role": "backend-eng", "status": "CURRENT", "depends_on": []},
            "client": {"name": "client", "owner_role": "frontend-eng", "status": "CURRENT", "depends_on": ["api"]},
            "docs": {"name": "docs", "owner_role": "doc-writer", "status": "CURRENT", "depends_on": []},
        }
        mgr.contract["interfaces"] = {
            "user_schema": {"provider": "client", "consumers": ["docs"], "schema_spec": {}}
        }
        mgr._save()

        entry = mgr.publish_contribution(
            contributor_role="backend-eng",
            invocation_id="conv-back-101",
            kind="decision",
            topic="Rename user.id field to user.uuid",
            payload={"old": "id", "new": "uuid"},
            affects_components=["api"],
            run_id="req-mat-change-1",
            plan_revision=0,
        )
        self.assertTrue(entry["is_material_change"])
        self.assertEqual(entry["affected_components_transitive"], ["api", "client", "docs"])
        self.assertEqual(entry["reactivation_required_roles"], ["doc-writer", "frontend-eng"])
        self.assertFalse(entry["replan_recommended"])
        for cname in ("api", "client", "docs"):
            self.assertEqual(mgr.contract["components"][cname]["status"], "NEEDS_UPDATE")

        gap_entry = mgr.publish_contribution(
            contributor_role="frontend-eng",
            invocation_id="conv-front-102",
            kind="missing_expertise",
            topic="Need WebGL shader specialist",
            payload={"gap": "GLSL fragment shader"},
            run_id="req-mat-change-1",
            plan_revision=0,
        )
        self.assertTrue(gap_entry["is_material_change"])
        self.assertTrue(gap_entry["replan_recommended"])


if __name__ == "__main__":
    unittest.main()
