"""
Focused regression tests for RC6 Mandatory Orchestration Integrity Closure.
Covers:
- Empty plans, empty host decisions, missing capability coverage
- Verification without execution records & partial mandatory step execution
- Invalid/placeholder invocation identities & dependency violations
- Retroactive execution evidence & stale plan revisions
- Duplicate workspace state stores & --root ambiguity resolution
- Legitimate verification-only workflows vs. /call-me bypass prevention
- Host detection with multi-host setup (.claude + .opencode + .agents)
- Reproduction of the req-92c775116f20 / req-505c9be35f65 / ver-dd4e3ac1be5b bypass in isolated fixtures
"""

import json
import os
import shutil
import sqlite3
import tempfile
import unittest

from lcs.cli import _dispatch_cli
from lcs.config import LCSConfig
from lcs.context import LCSContext
from lcs.interface.generators import SlashCommandGenerator
from lcs.verification.persistence import VerificationAuditStore


def _write_skill(workspace: str, name: str, description: str) -> None:
    skill_dir = os.path.join(workspace, ".agents", "skills", name)
    os.makedirs(skill_dir, exist_ok=True)
    with open(os.path.join(skill_dir, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {description}\n---\n\n# {name}\n\n{description}\n")


class TestRC6OrchestrationIntegrityClosure(unittest.TestCase):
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

    def _make_workspace(self) -> str:
        td = tempfile.mkdtemp(prefix="rc6_orch_closure_")
        self._tempdirs.append(td)
        os.environ["HOME"] = td
        return td

    def _build_ctx(self, ws: str, with_skills: bool = True) -> LCSContext:
        if with_skills:
            _write_skill(ws, "python-cli-core", "Build a Python CLI task manager with persistent storage and JSON export.")
            _write_skill(ws, "python-test-suite", "Write automated unittest functional tests for Python CLI applications.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        ctx = LCSContext(config=cfg, auto_migrate=True)
        from lcs.adapters.generic import GenericPOSIXAdapter
        import time as _time
        ctx.inventory.refresh_discovery(adapters=[GenericPOSIXAdapter(workspace_root=ws)])
        ctx.inventory._last_refresh_ts = _time.monotonic()
        return ctx

    def test_01_empty_plan_and_empty_host_decision_blocked(self) -> None:
        ws = self._make_workspace()
        with self._build_ctx(ws, with_skills=False) as ctx:
            # Empty host decision ("selections": []) must be PLAN_BLOCKED
            plan_empty = ctx.call_me.plan_call_me(
                "/call-me Build a command-line personal task manager with tests",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {"selections": [], "shared_interfaces": []},
                },
            )
            self.assertEqual(plan_empty["status"], "PLAN_BLOCKED")
            self.assertEqual(plan_empty["total_steps"], 0)
            self.assertIsNotNone(plan_empty.get("blocked_reason"))
            # Must not be registered as a valid planned run
            self.assertFalse(VerificationAuditStore.is_run_registered(ctx.conn, plan_empty["request_id"]))

            # Out-of-domain / missing capability coverage without host decision must also block
            plan_missing = ctx.call_me.plan_call_me(
                "/call-me Compose a baroque harpsichord fugue in D minor",
                workspace_root=ws,
                inputs={"acquisition_policy": "offline"},
            )
            self.assertEqual(plan_missing["status"], "PLAN_BLOCKED")
            self.assertEqual(plan_missing["total_steps"], 0)

    def test_02_verification_without_execution_records_fails_orchestration(self) -> None:
        ws = self._make_workspace()
        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            plan = ctx.call_me.plan_call_me(
                "/call-me Build a Python CLI task manager with automated tests",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {
                                "urn": by_name["python-cli-core"].urn,
                                "covers_requirements": ["req-item-1"],
                                "expected_deliverables": ["main.py"],
                            },
                            {
                                "urn": by_name["python-test-suite"].urn,
                                "covers_requirements": ["req-item-2"],
                                "expected_deliverables": ["test_service.py"],
                                "verification_commands": ["python3 -m unittest test_service.py"],
                            },
                        ]
                    },
                },
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            run_id = plan["request_id"]

            # Directly write deliverables & passing tests without specialist execution
            with open(os.path.join(ws, "main.py"), "w", encoding="utf-8") as f:
                f.write("def add_task(title): return {'title': title}\n")
            with open(os.path.join(ws, "test_service.py"), "w", encoding="utf-8") as f:
                f.write(
                    "import unittest\nfrom main import add_task\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_add(self): self.assertEqual(add_task('a')['title'], 'a')\n"
                )

            ver = ctx.call_me.verify_deliverables(
                run_id=run_id,
                expected_files=["main.py", "test_service.py"],
                verification_commands=["python3 -m unittest test_service.py"],
                workspace_root=ws,
            )
            self.assertTrue(ver["deliverable_verified"])
            self.assertFalse(ver["orchestration_verified"])
            self.assertEqual(ver["orchestration_status"], "FAILED")
            self.assertFalse(ver["is_verified"])
            self.assertFalse(ver["objective_fulfilled"])
            self.assertEqual(ver["fulfillment_status"], "UNFULFILLED")

            # Passing verification_only=True cannot bypass a /call-me orchestration plan
            bypass = ctx.call_me.verify_deliverables(
                run_id=run_id,
                expected_files=["main.py", "test_service.py"],
                verification_commands=["python3 -m unittest test_service.py"],
                workspace_root=ws,
                verification_only=True,
            )
            self.assertFalse(bypass["orchestration_verified"])
            self.assertFalse(bypass["is_verified"])

    def test_03_partial_execution_invalid_invocation_and_dependency_violation(self) -> None:
        ws = self._make_workspace()
        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            plan = ctx.call_me.plan_call_me(
                "/call-me Build a Python CLI task manager with automated tests",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {
                                "urn": by_name["python-cli-core"].urn,
                                "covers_requirements": ["req-item-1"],
                                "expected_deliverables": ["main.py"],
                            },
                            {
                                "urn": by_name["python-test-suite"].urn,
                                "covers_requirements": ["req-item-2"],
                                "expected_deliverables": ["test_service.py"],
                                "verification_commands": ["python3 -m unittest test_service.py"],
                            },
                        ]
                    },
                },
            )
            run_id = plan["request_id"]
            steps = plan["steps"]
            self.assertGreaterEqual(len(steps), 2)

            # Invalid placeholder invocation IDs rejected
            for bad_inv in ("placeholder", "fake", "n/a", "ab"):
                rej = ctx.call_me.record_step_execution(
                    run_id=run_id,
                    step_id=steps[0]["step_id"],
                    actual_role=steps[0]["role"],
                    invocation_id=bad_inv,
                    instructions_supplied=True,
                    instructions_applied=True,
                    workspace_root=ws,
                )
                self.assertEqual(rej["status"], "EXECUTION_RECORD_REJECTED")

            # Dependency violation: if dag_edges has (step0, step1), recording step1 before step0 must fail
            if plan.get("dag_edges"):
                dep_rej = ctx.call_me.record_step_execution(
                    run_id=run_id,
                    step_id=steps[1]["step_id"],
                    actual_role=steps[1]["role"],
                    invocation_id="conv-dep-early-001",
                    instructions_supplied=True,
                    instructions_applied=True,
                    workspace_root=ws,
                )
                self.assertEqual(dep_rej["status"], "EXECUTION_RECORD_REJECTED")
                self.assertIn("Dependency violation", dep_rej["error"])

            # Partial execution: record only step 0
            ok0 = ctx.call_me.record_step_execution(
                run_id=run_id,
                step_id=steps[0]["step_id"],
                actual_role=steps[0]["role"],
                invocation_id="conv-step0-valid-001",
                instructions_supplied=True,
                instructions_applied=True,
                workspace_root=ws,
            )
            self.assertEqual(ok0["status"], "EXECUTION_RECORDED")
            self.assertEqual(ok0["record"]["evidence_provenance"], "host_reported")

            with open(os.path.join(ws, "main.py"), "w", encoding="utf-8") as f:
                f.write("def add_task(title): return {'title': title}\n")
            with open(os.path.join(ws, "test_service.py"), "w", encoding="utf-8") as f:
                f.write(
                    "import unittest\nfrom main import add_task\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_add(self): self.assertEqual(add_task('a')['title'], 'a')\n"
                )

            partial_ver = ctx.call_me.verify_deliverables(
                run_id=run_id,
                expected_files=["main.py", "test_service.py"],
                verification_commands=["python3 -m unittest test_service.py"],
                workspace_root=ws,
            )
            self.assertFalse(partial_ver["orchestration_verified"])
            self.assertFalse(partial_ver["is_verified"])

            # Complete step 1 -> now full orchestration succeeds
            ok1 = ctx.call_me.record_step_execution(
                run_id=run_id,
                step_id=steps[1]["step_id"],
                actual_role=steps[1]["role"],
                invocation_id="conv-step1-valid-002",
                instructions_supplied=True,
                instructions_applied=True,
                workspace_root=ws,
            )
            self.assertEqual(ok1["status"], "EXECUTION_RECORDED")

            full_ver = ctx.call_me.verify_deliverables(
                run_id=run_id,
                expected_files=["main.py", "test_service.py"],
                verification_commands=["python3 -m unittest test_service.py"],
                workspace_root=ws,
            )
            self.assertTrue(full_ver["deliverable_verified"])
            self.assertTrue(full_ver["orchestration_verified"])
            self.assertTrue(full_ver["sync_verified"])
            self.assertTrue(full_ver["is_verified"])
            self.assertTrue(full_ver["objective_fulfilled"])
            self.assertEqual(full_ver["fulfillment_status"], "FULFILLED")

    def test_04_retroactive_evidence_and_stale_plan_revision_rejected(self) -> None:
        ws = self._make_workspace()
        with self._build_ctx(ws) as ctx:
            by_name = {r.name: r for r in ctx.inventory.list_all()}
            plan = ctx.call_me.plan_call_me(
                "/call-me Build a Python CLI task manager",
                workspace_root=ws,
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {
                                "urn": by_name["python-cli-core"].urn,
                                "covers_requirements": ["req-item-1"],
                                "expected_deliverables": ["main.py"],
                            }
                        ]
                    },
                },
            )
            run_id = plan["request_id"]
            st = plan["steps"][0]

            # Record valid step, then tamper recorded_at to predate plan creation (retroactive evidence)
            ctx.call_me.record_step_execution(
                run_id=run_id,
                step_id=st["step_id"],
                actual_role=st["role"],
                invocation_id="conv-retro-001",
                instructions_supplied=True,
                instructions_applied=True,
                workspace_root=ws,
            )
            stored = VerificationAuditStore.get_planned_run(ctx.conn, run_id)
            p_dict = dict(stored["plan"])
            p_dict["step_execution_history"][st["step_id"]][0]["recorded_at"] = "2020-01-01T00:00:00+00:00"
            p_dict["step_execution_records"][st["step_id"]]["recorded_at"] = "2020-01-01T00:00:00+00:00"
            VerificationAuditStore.record_planned_run(ctx.conn, run_id, stored["objective"], ws, p_dict)

            with open(os.path.join(ws, "main.py"), "w", encoding="utf-8") as f:
                f.write("print('ok')\n")

            retro_ver = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["main.py"], workspace_root=ws)
            self.assertFalse(retro_ver["orchestration_verified"])
            self.assertFalse(retro_ver["is_verified"])

            # Fix timestamp, then reconcile to revision 1 -> old revision 0 execution must be rejected as stale
            ctx.call_me.record_step_execution(
                run_id=run_id,
                step_id=st["step_id"],
                actual_role=st["role"],
                invocation_id="conv-rev0-002",
                instructions_supplied=True,
                instructions_applied=True,
                attempt_phase="retry",
                workspace_root=ws,
            )
            ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=ws,
                revised_deliverables=["main.py", "extra.py"],
                justification="Add extra module.",
            )
            with open(os.path.join(ws, "extra.py"), "w", encoding="utf-8") as f:
                f.write("X = 1\n")

            stale_rev_ver = ctx.call_me.verify_deliverables(run_id=run_id, workspace_root=ws)
            self.assertFalse(stale_rev_ver["orchestration_verified"])
            self.assertFalse(stale_rev_ver["is_verified"])

    def test_05_legitimate_verification_only_workflow_preserved(self) -> None:
        ws = self._make_workspace()
        with self._build_ctx(ws) as ctx:
            plan = ctx.call_me.plan_call_me(
                "Verify existing deliverables",
                workspace_root=ws,
                inputs={"verification_only": True, "acquisition_policy": "offline"},
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            self.assertTrue(plan["verification_only"])
            with open(os.path.join(ws, "main.py"), "w", encoding="utf-8") as f:
                f.write("def ok(): return True\n")
            ver = ctx.call_me.verify_deliverables(
                run_id=plan["request_id"],
                expected_files=["main.py"],
                workspace_root=ws,
                verification_only=True,
            )
            self.assertTrue(ver["deliverable_verified"])
            self.assertEqual(ver["orchestration_status"], "NOT_APPLICABLE")
            self.assertTrue(ver["is_verified"])
            self.assertTrue(ver["objective_fulfilled"])

    def test_06_duplicate_state_stores_conflict_and_root_resolution(self) -> None:
        ws = self._make_workspace()
        dot_lcs = os.path.join(ws, ".lcs")
        os.makedirs(dot_lcs, exist_ok=True)
        # Initialize .lcs/lcs.db
        rc1 = _dispatch_cli("lcs", ["--root", ws, "status"])
        self.assertEqual(rc1, 0)
        self.assertTrue(os.path.exists(os.path.join(dot_lcs, "lcs.db")))
        self.assertFalse(os.path.exists(os.path.join(ws, "lcs.db")))

        # Create conflicting root-level lcs.db
        sqlite3.connect(os.path.join(ws, "lcs.db")).close()
        rc_conflict = _dispatch_cli("lcs", ["call-me-verify", "req-nonexistent", "--workspace", ws])
        self.assertEqual(rc_conflict, 1)
        # Neither database was deleted or merged
        self.assertTrue(os.path.exists(os.path.join(ws, "lcs.db")))
        self.assertTrue(os.path.exists(os.path.join(dot_lcs, "lcs.db")))

    def test_07_reproduce_rc6_bypass_and_verify_antigravity_host_detection(self) -> None:
        ws = self._make_workspace()
        # Simulate lcs setup --project --environment all (creates .agents, .claude, .opencode)
        SlashCommandGenerator.install_antigravity(ws)
        SlashCommandGenerator.install_claude_code(ws)
        SlashCommandGenerator.install_opencode(ws)

        # Verify updated templates pass --host and do not pass --root <workspace_root>
        ag_skill = open(os.path.join(ws, ".agents", "skills", "call-me", "SKILL.md"), encoding="utf-8").read()
        self.assertIn("--host antigravity", ag_skill)
        self.assertNotIn('--root "<workspace_root>"', ag_skill)

        # With LCS_ACTIVE_HOST=antigravity (set by --host antigravity), AntigravityAdapter must win even with .claude/ present
        prev = os.environ.get("LCS_ACTIVE_HOST")
        try:
            os.environ["LCS_ACTIVE_HOST"] = "antigravity"
            with self._build_ctx(ws, with_skills=False) as ctx:
                active = ctx.adapter_registry.detect_active(ws)
                self.assertEqual(active.kind.value.lower(), "antigravity")
        finally:
            if prev is None:
                os.environ.pop("LCS_ACTIVE_HOST", None)
            else:
                os.environ["LCS_ACTIVE_HOST"] = prev


if __name__ == "__main__":
    unittest.main()
