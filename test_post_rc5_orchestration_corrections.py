"""Generalized regression tests for post-RC5 Call Me orchestration,
intelligence, contract synchronization, and reconciliation corrections.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lcs.adapters.generic import GenericPOSIXAdapter
from lcs.config import LCSConfig
from lcs.context import LCSContext
from lcs.intelligence.semantic_reasoner import RequirementItem, SemanticReasoner
from lcs.inventory.models import ProvenanceRecord, ResourceType, UnifiedResourceRecord
from lcs.sync.contract import ConcurrentContractConflictError, ProjectContractManager
from lcs.verification.persistence import VerificationAuditStore


def _make_record(
    urn: str,
    name: str,
    description: str,
    kind: str = "skill",
    tags: list[str] | None = None,
    domain: str = "general",
) -> UnifiedResourceRecord:
    rtype = ResourceType.AGENT if kind == "agent" else ResourceType.SKILL
    content_hash = hashlib.sha256(description.encode("utf-8")).hexdigest()
    return UnifiedResourceRecord(
        urn=urn,
        name=name,
        resource_type=rtype,
        display_name=name,
        description=description,
        raw_content=description,
        raw_content_digest=content_hash,
        provenance=ProvenanceRecord(
            origin_host="generic_posix",
            precedence_tier="WORKSPACE",
            source_path=f"/tmp/fake/{name}",
            resolved_path=f"/tmp/fake/{name}",
            content_hash=content_hash,
        ),
        tags=tags or [],
        metadata={"domain": domain},
    )


class _InMemoryInventory:
    """Lightweight inventory shim for isolated SemanticReasoner unit tests."""

    def __init__(self, records: list[UnifiedResourceRecord]) -> None:
        self._records = list(records)

    def list_all(self) -> list[UnifiedResourceRecord]:
        return list(self._records)

    def search(self, query: str, limit: int = 12) -> list[UnifiedResourceRecord]:
        q_tokens = {t for t in query.lower().replace("-", " ").split() if len(t) >= 3}
        scored: list[tuple[int, UnifiedResourceRecord]] = []
        for rec in self._records:
            hay = f"{rec.name} {rec.description} {' '.join(rec.tags)}".lower().replace("-", " ")
            overlap = sum(1 for t in q_tokens if t in hay)
            if overlap > 0:
                scored.append((overlap, rec))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [rec for _, rec in scored[:limit]]


def _write_workspace_skill(tmpdir: str, name: str, description: str) -> None:
    skill_dir = os.path.join(tmpdir, ".agents", "skills", name)
    os.makedirs(skill_dir, exist_ok=True)
    with open(os.path.join(skill_dir, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {description}\n---\n# {name}\n{description}\n")


def _build_ctx(tmpdir: str) -> LCSContext:
    cfg = LCSConfig.resolve(root_override=os.path.join(tmpdir, ".lcs"))
    ctx = LCSContext(cfg)
    ws_adapter = GenericPOSIXAdapter(workspace_root=tmpdir)
    ctx.adapter_registry.list_all = lambda: [ws_adapter]
    ctx.inventory.initialize_environment(adapters=[ws_adapter])
    return ctx


@contextlib.contextmanager
def _open_ctx(tmpdir: str):
    ctx = _build_ctx(tmpdir)
    try:
        yield ctx
    finally:
        ctx.close()


class TestPostRC5OrchestrationCorrections(unittest.TestCase):
    def _make_tempdir(self) -> str:
        d = tempfile.mkdtemp(prefix='lcs_rc6_test_')
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def _build_managed_ctx(self, tmpdir: str) -> LCSContext:
        ctx = _build_ctx(tmpdir)
        self.addCleanup(ctx.close)
        return ctx

    def test_coherent_requirement_decomposition_multiple_objectives(self) -> None:
        reasoner = SemanticReasoner()

        reqs_expense = reasoner.decompose_requirements(
            "Build a professionally designed, responsive personal expense tracker "
            "with a functional backend, persistent data storage, and automated tests"
        )
        texts_expense = [r.text for r in reqs_expense]
        self.assertTrue(
            any("professionally designed, responsive personal expense tracker" in t for t in texts_expense),
            f"Coordinate adjectives split prematurely: {texts_expense}",
        )
        self.assertNotIn("Build a professionally designed", texts_expense)

        reqs_ssg = reasoner.decompose_requirements(
            "Create a fast, accessible markdown static site generator with live reload, "
            "syntax highlighting, and unit tests"
        )
        texts_ssg = [r.text for r in reqs_ssg]
        self.assertTrue(
            any("fast, accessible markdown static site generator" in t for t in texts_ssg),
            f"Coordinate adjectives split prematurely: {texts_ssg}",
        )
        self.assertNotIn("Create a fast", texts_ssg)

    def test_irrelevant_capability_and_agent_rejection(self) -> None:
        reasoner = SemanticReasoner()
        records = [
            _make_record(
                "skill:local:frontend-patterns",
                "frontend-patterns",
                "Accessible responsive web UI components, state management, and CSS layouts.",
                tags=["frontend", "ui", "responsive", "css"],
                domain="frontend",
            ),
            _make_record(
                "skill:local:data-scraper-agent",
                "data-scraper-agent",
                "Automated web scraping and crawler pipelines for extracting external sites.",
                tags=["scraper", "crawler", "scraping"],
                domain="data",
            ),
            _make_record(
                "skill:local:vercel-storage",
                "vercel-storage",
                "Cloud storage integration for Vercel Blob and Vercel KV deployments.",
                tags=["vercel", "cloud", "storage"],
                domain="cloud",
            ),
            _make_record(
                "agent:local:scraper-bot",
                "data-scraper-agent",
                "Subagent specialized in web scraping and external crawler extraction.",
                kind="agent",
                tags=["scraper", "crawler"],
                domain="data",
            ),
            _make_record(
                "agent:local:ui-architect",
                "frontend-ui-architect",
                "Subagent specialized in responsive frontend web UI and accessible CSS.",
                kind="agent",
                tags=["frontend", "ui", "responsive"],
                domain="frontend",
            ),
        ]

        plan = reasoner.reason_locally(
            "Create a fast, accessible markdown static site generator UI with responsive CSS and local storage",
            _InMemoryInventory(records),
        )
        selected_names = {s.name for s in plan.selections}
        self.assertIn("frontend-patterns", selected_names)
        self.assertNotIn("data-scraper-agent", selected_names)
        self.assertNotIn("vercel-storage", selected_names)

        # Ensure contradictory agent is not matched to frontend-patterns
        matched = reasoner._match_existing_agent(
            records[0],
            RequirementItem(id="req-1", text="Create a responsive frontend web UI", keywords=["responsive", "frontend", "web", "ui"]),
            [r for r in records if r.resource_type == ResourceType.AGENT],
            "",
        )
        self.assertIsNotNone(matched)
        self.assertEqual(matched.name, "frontend-ui-architect")

    def test_host_decision_integration_and_shared_interfaces(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(
                tmpdir,
                "markdown-parser",
                "Parse markdown documents into HTML AST and validate CLI output with unit tests.",
            )
            with _open_ctx(tmpdir) as ctx:
                rec = next(r for r in ctx.inventory.list_all() if r.name == "markdown-parser")
                host_decision = {
                    "selected_skills": [
                        {
                            "urn": rec.urn,
                            "covers_requirements": ["req-item-1", "req-item-2"],
                            "justification": "Matches markdown parser CLI and unit test requirements.",
                            "expected_deliverables": ["cli.py", "parser.py", "test_cli.py"],
                            "verification_commands": ["python3 -m unittest test_cli.py"],
                        }
                    ],
                    "shared_interfaces": [
                        {
                            "name": "ParserAPI",
                            "provider": "markdown-parser",
                            "consumers": ["markdown-parser"],
                            "schema": {"parse_markdown": {"input": "str", "output": "dict"}},
                        }
                    ],
                }
                plan_res = ctx.call_me.plan_call_me(
                    "/call-me Build a markdown parser CLI with unit tests",
                    inputs={"acquisition_policy": "offline", "host_decision": host_decision},
                    workspace_root=tmpdir,
                )
                self.assertEqual(plan_res["status"], "PLAN_READY", f"Plan failed: {plan_res}")
                self.assertEqual(
                    plan_res["verification_criteria"]["expected_files"],
                    ["cli.py", "parser.py", "test_cli.py"],
                )
                self.assertEqual(
                    plan_res["verification_criteria"]["verification_commands"],
                    ["python3 -m unittest test_cli.py"],
                )

                mgr = ProjectContractManager(tmpdir)
                self.assertIn("ParserAPI", mgr.contract["interfaces"])
                self.assertEqual(mgr.contract["interfaces"]["ParserAPI"]["provider"], "step-1-markdown-parser")

    def test_reconcile_plan_legitimate_and_rejects_weakened_obligations(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(
                tmpdir,
                "inventory-analytics",
                "Python CLI inventory analytics and unittest verification.",
            )
            ctx = self._build_managed_ctx(tmpdir)
            rec = next(r for r in ctx.inventory.list_all() if r.name == "inventory-analytics")
            planned = ctx.call_me.plan_call_me(
                "/call-me Build an inventory analytics CLI with unit tests",
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_skills": [
                            {
                                "urn": rec.urn,
                                "covers_requirements": ["req-item-1", "req-item-2"],
                                "justification": "Matches inventory analytics CLI and unit tests.",
                                "expected_deliverables": ["app.py", "test_app.py"],
                                "verification_commands": ["python3 -m unittest test_app.py"],
                            }
                        ],
                    },
                },
                workspace_root=tmpdir,
            )
            run_id = planned["request_id"]

            # Reject empty justification
            bad_just = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=tmpdir,
                revised_deliverables=["cli.py", "test_cli.py"],
                revised_verification_commands=["python3 -m unittest test_cli.py"],
                justification="   ",
            )
            self.assertEqual(bad_just["status"], "RECONCILIATION_REJECTED")

            # Reject empty deliverables when physical files required
            bad_files = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=tmpdir,
                revised_deliverables=[],
                revised_verification_commands=["python3 -m unittest test_cli.py"],
                justification="Drop all files",
            )
            self.assertEqual(bad_files["status"], "RECONCILIATION_REJECTED")

            # Reject weakened / non-whitelisted verification commands
            bad_cmds = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=tmpdir,
                revised_deliverables=["cli.py", "test_cli.py"],
                revised_verification_commands=["echo ok"],
                justification="Skip real tests",
            )
            self.assertEqual(bad_cmds["status"], "RECONCILIATION_REJECTED")

            # Reject workspace mismatch
            bad_ws = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=os.path.join(tmpdir, "other"),
                revised_deliverables=["cli.py", "test_cli.py"],
                revised_verification_commands=["python3 -m unittest test_cli.py"],
                justification="Wrong workspace",
            )
            self.assertEqual(bad_ws["status"], "RECONCILIATION_REJECTED")

            # Legitimate reconciliation succeeds & preserves revision history
            good = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=tmpdir,
                revised_deliverables=["cli.py", "analytics.py", "test_cli.py"],
                revised_verification_commands=["python3 -m unittest test_cli.py"],
                justification="Split analytics module from CLI entrypoint for clean separation.",
                shared_interfaces=[
                    {
                        "name": "AnalyticsAPI",
                        "provider": "step-1-inventory-analytics",
                        "consumers": ["step-1-inventory-analytics"],
                        "schema": {"summarize": {"returns": "dict"}},
                    }
                ],
            )
            self.assertEqual(good["status"], "RECONCILED", f"Reconciliation failed: {good}")
            self.assertEqual(good["revision"], 1)

            stored = VerificationAuditStore.get_planned_run(ctx.conn, run_id)
            revisions = stored["plan"]["plan_revisions"]
            self.assertEqual(len(revisions), 1)
            self.assertEqual(revisions[0]["previous_expected_files"], ["app.py", "test_app.py"])

            # Create reconciled deliverables and verify end-to-end
            with open(os.path.join(tmpdir, "analytics.py"), "w", encoding="utf-8") as f:
                f.write("def summarize(items):\n    return {'count': len(items)}\n")
            with open(os.path.join(tmpdir, "cli.py"), "w", encoding="utf-8") as f:
                f.write("from analytics import summarize\n\ndef run(items):\n    return summarize(items)\n")
            with open(os.path.join(tmpdir, "test_cli.py"), "w", encoding="utf-8") as f:
                f.write(
                    "import unittest\nfrom cli import run\n\n"
                    "class TestCli(unittest.TestCase):\n"
                    "    def test_run(self):\n"
                    "        self.assertEqual(run([1, 2]), {'count': 2})\n"
                )

            for st in stored["plan"]["steps"]:
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"conv-{st['step_id']}-rev1",
                    instructions_supplied=True, instructions_applied=True,
                    workspace_root=tmpdir,
                )

            ver = ctx.call_me.verify_deliverables(
                run_id=run_id,
                expected_files=["cli.py", "analytics.py", "test_cli.py"],
                verification_commands=["python3 -m unittest test_cli.py"],
                workspace_root=tmpdir,
            )
            self.assertTrue(ver["is_verified"], f"Verification failed: {ver}")
            self.assertTrue(ver["objective_fulfilled"])

    def test_bidirectional_contract_sync_and_stale_blocking(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            mgr = ProjectContractManager(tmpdir)
            mgr.register_component("backend", "backend-specialist", ["server.py"])
            mgr.register_component("frontend", "frontend-specialist", ["app.js"], dependencies=["backend"])
            mgr.declare_interface(
                "NotificationFeed",
                provider_component="backend",
                consumer_components=["frontend"],
                schema_spec={"events": ["id", "message"]},
            )
            base_ver = mgr.version

            # Forward mutation invalidates consumer
            mut = mgr.update_interface(
                "NotificationFeed",
                {"events": ["id", "message", "severity"]},
                actor_role="backend-specialist",
            )
            self.assertTrue(mut["schema_mutated"])
            self.assertEqual(mut["affected_components"], ["frontend"])
            self.assertEqual(len(mgr.get_stale_components()), 1)

            # Stale write is blocked
            with self.assertRaises(ConcurrentContractConflictError):
                mgr.safe_write_file("frontend", "app.js", "// stale", base_ver, "frontend-specialist")

            # Adaptation without evidence is blocked when require_evidence=True
            with self.assertRaises(ValueError):
                mgr.mark_component_adapted("frontend", "frontend-specialist", require_evidence=True)

            # Reverse-direction request from consumer to provider
            chg = mgr.request_interface_change(
                "NotificationFeed",
                {"add_field": "created_at"},
                consumer_role="frontend-specialist",
                reason="Display relative timestamps in UI",
            )
            self.assertEqual(chg["provider_component"], "backend")
            self.assertEqual(chg["status"], "PENDING_PROVIDER_REVIEW")

            # Adaptation with evidence clears stale state
            mgr.mark_component_adapted(
                "frontend",
                "frontend-specialist",
                invocation_id="subagent-ui-001",
                adaptation_evidence={"updated_file": "app.js", "tests_passed": True},
                require_evidence=True,
            )
            self.assertEqual(mgr.get_stale_components(), [])

    def test_dynamic_inventory_refresh_new_modified_deleted(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(tmpdir, "ephemeral-skill", "Initial v1 behavior")
            skill_dir = os.path.join(tmpdir, ".agents", "skills", "ephemeral-skill")
            skill_md = os.path.join(skill_dir, "SKILL.md")

            ctx = self._build_managed_ctx(tmpdir)
            adapters = ctx.adapter_registry.list_all()
            rec1 = next((r for r in ctx.inventory.list_all() if r.name == "ephemeral-skill"), None)
            self.assertIsNotNone(rec1)
            digest1 = rec1.raw_content_digest

            # Modify skill
            with open(skill_md, "w", encoding="utf-8") as f:
                f.write("---\nname: ephemeral-skill\ndescription: Updated v2 behavior\n---\n# V2\n")
            ctx.inventory.refresh_discovery(adapters=adapters)
            rec2 = next((r for r in ctx.inventory.list_all() if r.name == "ephemeral-skill"), None)
            self.assertIsNotNone(rec2)
            self.assertNotEqual(rec2.raw_content_digest, digest1)

            # Delete skill
            os.remove(skill_md)
            os.rmdir(skill_dir)
            ctx.inventory.refresh_discovery(adapters=adapters)
            rec3 = next((r for r in ctx.inventory.list_all() if r.name == "ephemeral-skill"), None)
            self.assertIsNone(rec3)

    def test_reason_locally_latency_budget(self) -> None:
        reasoner = SemanticReasoner()
        records = [
            _make_record(
                f"skill:local:cap-{i}",
                f"cap-{i}",
                f"General capability {i} for software CLI tooling and unit testing.",
                tags=["cli", "tooling", "testing"],
            )
            for i in range(600)
        ]
        t0 = time.monotonic()
        plan = reasoner.reason_locally("Build a fast CLI tool with unit tests", _InMemoryInventory(records))
        elapsed = time.monotonic() - t0
        self.assertGreater(len(plan.selections), 0)
        self.assertLess(elapsed, 5.0)

    def test_reconcile_plan_integrity_and_obsolete_receipt_invalidation(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(
                tmpdir,
                "inventory-analytics",
                "Python CLI inventory analytics and unittest verification.",
            )
            ctx = self._build_managed_ctx(tmpdir)
            rec = next(r for r in ctx.inventory.list_all() if r.name == "inventory-analytics")
            orig_objective = "Build an inventory analytics CLI with unit tests"
            planned = ctx.call_me.plan_call_me(
                f"/call-me {orig_objective}",
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {
                                "urn": rec.urn,
                                "covers_requirements": ["req-item-1", "req-item-2"],
                                "justification": "Matches inventory analytics CLI and unit tests.",
                                "expected_deliverables": ["app.py", "test_app.py"],
                                "verification_commands": ["python3 -m unittest test_app.py"],
                            }
                        ],
                    },
                },
                workspace_root=tmpdir,
            )
            run_id = planned["request_id"]

            # 1. Reject removing mandatory test deliverables
            drop_tests = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=tmpdir,
                revised_deliverables=["app.py"],
                revised_verification_commands=["python3 -m unittest test_app.py"],
                justification="Omit test file",
            )
            self.assertEqual(drop_tests["status"], "RECONCILIATION_REJECTED")

            # 2. Reject trivial exit-zero commands (inline -c, --version, shell chaining)
            for trivial_cmd in (
                "python3 -c \"print('ok')\"",
                "pytest --version",
                "python3 -m unittest test_app.py && echo ok",
                "python3 /tmp/outside_test.py",
            ):
                bad = ctx.call_me.reconcile_plan(
                    run_id=run_id,
                    workspace_root=tmpdir,
                    revised_deliverables=["app.py", "test_app.py"],
                    revised_verification_commands=[trivial_cmd],
                    justification="Attempt trivial or escaped command",
                )
                self.assertEqual(bad["status"], "RECONCILIATION_REJECTED", f"Should reject: {trivial_cmd}")

            # 3. Reject path escape in deliverables
            bad_path = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=tmpdir,
                revised_deliverables=["../escape.py", "test_app.py"],
                revised_verification_commands=["python3 -m unittest test_app.py"],
                justification="Attempt workspace escape",
            )
            self.assertEqual(bad_path["status"], "RECONCILIATION_REJECTED")

            # 4. Verify initial revision 0
            with open(os.path.join(tmpdir, "app.py"), "w", encoding="utf-8") as f:
                f.write("def run():\n    return 1\n")
            with open(os.path.join(tmpdir, "test_app.py"), "w", encoding="utf-8") as f:
                f.write(
                    "import unittest\nfrom app import run\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_ok(self):\n        self.assertEqual(run(), 1)\n"
                )
            for st in VerificationAuditStore.get_planned_run(ctx.conn, run_id)["plan"]["steps"]:
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"conv-{st['step_id']}-rev0",
                    instructions_supplied=True, instructions_applied=True,
                    workspace_root=tmpdir,
                )
            v0 = ctx.call_me.verify_deliverables(run_id=run_id, workspace_root=tmpdir)
            self.assertTrue(v0["is_verified"])
            r0 = VerificationAuditStore.get_verification_receipt(ctx.conn, run_id=run_id, workspace_root=tmpdir)
            self.assertTrue(r0["currently_valid"])

            # 5. Reconcile plan to revision 1: old receipt must become stale / currently_valid=False
            reconciled = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=tmpdir,
                revised_deliverables=["app.py", "metrics.py", "test_app.py"],
                revised_verification_commands=["python3 -m unittest test_app.py"],
                justification="Add dedicated metrics module.",
            )
            self.assertEqual(reconciled["status"], "RECONCILED")
            stored_plan = VerificationAuditStore.get_planned_run(ctx.conn, run_id)
            self.assertEqual(stored_plan["objective"], orig_objective)

            r0_after = VerificationAuditStore.get_verification_receipt(ctx.conn, run_id=run_id, workspace_root=tmpdir)
            self.assertFalse(r0_after["currently_valid"])
            self.assertTrue(r0_after["is_stale"])
            self.assertFalse(r0_after["objective_fulfilled"])
            self.assertIn("obsolete plan revision", r0_after["stale_reason"])

            # 6. Create new deliverable and re-verify: new receipt is currently_valid=True
            with open(os.path.join(tmpdir, "metrics.py"), "w", encoding="utf-8") as f:
                f.write("def metric():\n    return 42\n")
            for st in VerificationAuditStore.get_planned_run(ctx.conn, run_id)["plan"]["steps"]:
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"conv-{st['step_id']}-rev1",
                    instructions_supplied=True, instructions_applied=True,
                    workspace_root=tmpdir,
                )
            v1 = ctx.call_me.verify_deliverables(run_id=run_id, workspace_root=tmpdir)
            self.assertTrue(v1["is_verified"])
            r1 = VerificationAuditStore.get_verification_receipt(ctx.conn, run_id=run_id, workspace_root=tmpdir)
            self.assertTrue(r1["currently_valid"])
            self.assertFalse(r1["is_stale"])

    def test_canonical_contract_identity_and_preliminary_isolation(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(tmpdir, "api-core", "Build Python REST API service.")
            _write_workspace_skill(tmpdir, "web-client", "Build HTML web client UI.")
            _write_workspace_skill(tmpdir, "extra-prelim", "Preliminary helper tool for REST API.")
            ctx = self._build_managed_ctx(tmpdir)
            by_name = {r.name: r for r in ctx.inventory.list_all()}

            # 1. Preliminary local plan registers components + AppIntegrationContract
            prelim = ctx.call_me.plan_call_me(
                "/call-me Build Python REST API service with web client UI",
                inputs={"acquisition_policy": "offline"},
                workspace_root=tmpdir,
            )
            self.assertEqual(prelim["status"], "PLAN_READY")

            # 2. Invalid/unresolved host contract reference must fail closed
            bad_contract = ctx.call_me.plan_call_me(
                "/call-me Build Python REST API service with web client UI",
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["api-core"].urn, "covers_requirements": ["req-item-1"], "expected_deliverables": ["api.py"]},
                            {"urn": by_name["web-client"].urn, "covers_requirements": ["req-item-2"], "expected_deliverables": ["ui.html"]},
                        ],
                        "shared_interfaces": [
                            {"name": "CoreAPI", "provider": "nonexistent-step", "consumers": ["web-client"], "schema": {"v": 1}}
                        ],
                    },
                },
                workspace_root=tmpdir,
            )
            self.assertEqual(bad_contract["status"], "CONTRACT_VALIDATION_FAILED")

            # 3. Valid host-assisted plan supersedes preliminary components & AppIntegrationContract
            good_plan = ctx.call_me.plan_call_me(
                "/call-me Build Python REST API service with web client UI",
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["web-client"].urn, "covers_requirements": ["req-item-2"], "expected_deliverables": ["ui.html"]},
                            {"urn": by_name["api-core"].urn, "covers_requirements": ["req-item-1"], "expected_deliverables": ["api.py"]},
                        ],
                        "shared_interfaces": [
                            {"name": "CoreAPI", "provider": "api-core", "consumers": ["web-client"], "schema": {"v": 1}}
                        ],
                    },
                },
                workspace_root=tmpdir,
            )
            self.assertEqual(good_plan["status"], "PLAN_READY")
            mgr = ProjectContractManager(tmpdir)
            self.assertNotIn("AppIntegrationContract", mgr.contract["interfaces"])
            self.assertNotIn("step-3-extra-prelim", mgr.contract["components"])
            core_iface = mgr.contract["interfaces"]["CoreAPI"]
            self.assertIn(core_iface["provider"], mgr.contract["components"])
            for c in core_iface["consumers"]:
                self.assertIn(c, mgr.contract["components"])

            # Provider mutation invalidates exactly the consumer
            mut = mgr.update_interface("CoreAPI", {"v": 2}, actor_role="api-core")
            self.assertEqual(mut["affected_components"], core_iface["consumers"])

    def test_requirement_level_and_browser_verification_enforcement(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(tmpdir, "web-app", "Build responsive web app with automated functional and browser tests.")
            ctx = self._build_managed_ctx(tmpdir)
            rec = next(r for r in ctx.inventory.list_all() if r.name == "web-app")
            planned = ctx.call_me.plan_call_me(
                "/call-me Build a web app with automated functional and browser tests",
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {
                                "urn": rec.urn,
                                "covers_requirements": ["req-item-1", "req-item-2", "req-item-3"],
                                "expected_deliverables": ["app.py", "test_app.py", "test_browser_e2e.py"],
                                "verification_commands": ["python3 -m unittest test_app.py"],
                            }
                        ],
                    },
                },
                workspace_root=tmpdir,
            )
            run_id = planned["request_id"]
            vc = planned["verification_criteria"]
            self.assertTrue(vc["require_browser_tests"])
            self.assertTrue(any("browser" in c for c in vc["verification_commands"]))

            with open(os.path.join(tmpdir, "app.py"), "w", encoding="utf-8") as f:
                f.write("def ok():\n    return True\n")
            with open(os.path.join(tmpdir, "test_app.py"), "w", encoding="utf-8") as f:
                f.write("import unittest\nfrom app import ok\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(ok())\n")
            with open(os.path.join(tmpdir, "test_browser_e2e.py"), "w", encoding="utf-8") as f:
                f.write("import sys\nprint('BROWSER_E2E_FAILED')\nsys.exit(1)\n")

            # Functional test passes, browser test fails -> must fail verification
            v_fail = ctx.call_me.verify_deliverables(run_id=run_id, workspace_root=tmpdir)
            self.assertFalse(v_fail["is_verified"])

            # Removing browser test via reconciliation must be rejected
            rej_browser = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=tmpdir,
                revised_deliverables=["app.py", "test_app.py"],
                revised_verification_commands=["python3 -m unittest test_app.py"],
                justification="Skip browser tests",
            )
            self.assertEqual(rej_browser["status"], "RECONCILIATION_REJECTED")

            # Passing browser test satisfies both functional & browser obligations
            with open(os.path.join(tmpdir, "test_browser_e2e.py"), "w", encoding="utf-8") as f:
                f.write("print('BROWSER_E2E_OK')\n")
            for st in VerificationAuditStore.get_planned_run(ctx.conn, run_id)["plan"]["steps"]:
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"conv-{st['step_id']}-ok",
                    instructions_supplied=True, instructions_applied=True,
                    workspace_root=tmpdir,
                )
            v_ok = ctx.call_me.verify_deliverables(run_id=run_id, workspace_root=tmpdir)
            self.assertTrue(v_ok["is_verified"], f"Expected verification pass: {v_ok}")

    def test_specialist_execution_and_substitution_tracking(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(tmpdir, "notes-backend", "Build SQLite notes backend.")
            ctx = self._build_managed_ctx(tmpdir)
            rec = next(r for r in ctx.inventory.list_all() if r.name == "notes-backend")
            planned = ctx.call_me.plan_call_me(
                "/call-me Build SQLite notes backend",
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": rec.urn, "covers_requirements": ["req-item-1"], "expected_deliverables": ["db.py"]}
                        ]
                    },
                },
                workspace_root=tmpdir,
            )
            run_id = planned["request_id"]
            step_id = planned["steps"][0]["step_id"]

            # Unrecorded substitution without reason is rejected
            bad_sub = ctx.call_me.record_step_execution(
                run_id=run_id,
                step_id=step_id,
                actual_role="custom-backend-specialist",
                invocation_id="conv-123",
                workspace_root=tmpdir,
            )
            self.assertEqual(bad_sub["status"], "EXECUTION_RECORD_REJECTED")

            # Validated substitution with reason & instruction flags succeeds
            good_sub = ctx.call_me.record_step_execution(
                run_id=run_id,
                step_id=step_id,
                actual_role="custom-backend-specialist",
                invocation_id="conv-123",
                substitution_reason="No installed backend agent matched; used dynamic specialist.",
                instructions_supplied=True,
                instructions_applied=True,
                workspace_root=tmpdir,
            )
            self.assertEqual(good_sub["status"], "EXECUTION_RECORDED")
            self.assertTrue(good_sub["record"]["substituted"])
            self.assertTrue(good_sub["record"]["is_dynamic_planned_role"])
            self.assertTrue(good_sub["record"]["instructions_supplied"])

    def test_instruction_purpose_eligibility_rejects_incompatible_host_claims(self) -> None:
        grafana_rec = _make_record(
            "urn:lcs:skill:local:dashboard-builder",
            "dashboard-builder",
            "Build monitoring dashboards that answer real operator questions for Grafana, SigNoz, and similar platforms.",
            tags=["dashboard", "grafana", "signoz"],
        )
        perm_rec = _make_record(
            "urn:lcs:skill:local:permissioned-github",
            "permissioned-github",
            "Guidelines for interacting with GitHub and request permissions from the user when commands fail due to restrictions.",
            tags=["github", "permissions"],
        )
        inv = _InMemoryInventory([grafana_rec, perm_rec])

        # Incompatible with PKM web app + README even if host tries to justify them
        reqs = SemanticReasoner.decompose_requirements("Build a personal note app with interactive dashboard and GitHub README")
        res_bad = SemanticReasoner.validate_and_build_from_host_decision(
            objective="Build a personal note app with interactive dashboard and GitHub README",
            requirements=reqs,
            host_decision={
                "selected_capabilities": [
                    {"urn": grafana_rec.urn, "covers_requirements": ["req-item-1"], "justification": "Has dashboard in name"},
                    {"urn": perm_rec.urn, "covers_requirements": ["req-item-2"], "justification": "Has github in name"},
                ]
            },
            inventory=inv,
        )
        self.assertEqual(len(res_bad.selections), 0)
        self.assertEqual(len(res_bad.rejected_candidates), 2)

        # Compatible when Grafana monitoring dashboard is explicitly requested
        reqs_ok = SemanticReasoner.decompose_requirements("Build a Grafana monitoring dashboard")
        res_ok = SemanticReasoner.validate_and_build_from_host_decision(
            objective="Build a Grafana monitoring dashboard",
            requirements=reqs_ok,
            host_decision={
                "selected_capabilities": [
                    {"urn": grafana_rec.urn, "covers_requirements": ["req-item-1"], "justification": "Matches Grafana monitoring"},
                ]
            },
            inventory=inv,
        )
        self.assertEqual(len(res_ok.selections), 1)

    def test_planning_snapshot_reuse_avoids_redundant_discovery(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(tmpdir, "fast-cli", "Build a fast CLI tool.")
            ctx = self._build_managed_ctx(tmpdir)
            calls = {"count": 0}
            orig_refresh = ctx.inventory.refresh_discovery

            def _counting_refresh(*args, **kwargs):
                calls["count"] += 1
                return orig_refresh(*args, **kwargs)

            ctx.inventory.refresh_discovery = _counting_refresh
            ctx.call_me.plan_call_me("/call-me Build a fast CLI tool", inputs={"acquisition_policy": "offline"}, workspace_root=tmpdir)
            ctx.call_me.plan_call_me("/call-me Build a fast CLI tool", inputs={"acquisition_policy": "offline"}, workspace_root=tmpdir)
            self.assertEqual(calls["count"], 1)

    def test_append_only_execution_history_and_placeholder_invocation_rejection(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(tmpdir, "svc-core", "Build Python REST service core module with service endpoints.")
            ctx = self._build_managed_ctx(tmpdir)
            rec = next(r for r in ctx.inventory.list_all() if r.name == "svc-core")
            planned = ctx.call_me.plan_call_me(
                "/call-me Build a Python REST service core module",
                inputs={
                    "acquisition_policy": "offline",
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": rec.urn, "covers_requirements": ["req-item-1"], "expected_deliverables": ["svc.py"]}
                        ]
                    },
                },
                workspace_root=tmpdir,
            )
            run_id = planned["request_id"]
            step_id = planned["steps"][0]["step_id"]

            r1 = ctx.call_me.record_step_execution(
                run_id=run_id, step_id=step_id, actual_role="svc-specialist",
                invocation_id="conv-init-001", substitution_reason="Dynamic specialist",
                attempt_phase="initial", outcome="FAILED", workspace_root=tmpdir,
            )
            self.assertEqual(r1["attempt_index"], 1)
            r2 = ctx.call_me.record_step_execution(
                run_id=run_id, step_id=step_id, actual_role="svc-specialist",
                invocation_id="conv-repair-002", substitution_reason="Repair after test failure",
                instructions_supplied=True, instructions_applied=True,
                attempt_phase="repair", outcome="SUCCEEDED", workspace_root=tmpdir,
            )
            self.assertEqual(r2["attempt_index"], 2)
            self.assertEqual(r2["history_length"], 2)
            stored = VerificationAuditStore.get_planned_run(ctx.conn, run_id)
            hist = stored["plan"]["step_execution_history"][step_id]
            self.assertEqual([h["invocation_id"] for h in hist], ["conv-init-001", "conv-repair-002"])

            # Placeholder invocation_id & unrecorded invocation_id rejected by ProjectContractManager
            mgr = ProjectContractManager(tmpdir)
            mgr.register_component("consumer", "ui-role", ["ui.js"])
            mgr.register_component("provider", "api-role", ["api.py"])
            mgr.declare_interface("SvcAPI", "provider", ["consumer"], {"v": 1})
            mgr.update_interface("SvcAPI", {"v": 2}, actor_role="api-role")
            for bad_inv in ("placeholder", "todo", "fake", "ab"):
                with self.assertRaises(ValueError):
                    mgr.mark_component_adapted("consumer", "ui-role", invocation_id=bad_inv, adaptation_evidence={"ok": True}, require_evidence=True)
            with self.assertRaises(ValueError):
                mgr.mark_component_adapted(
                    "consumer", "ui-role", invocation_id="conv-unrecorded-999",
                    adaptation_evidence={"ok": True}, require_evidence=True,
                    valid_invocation_ids={"conv-init-001", "conv-repair-002"},
                )
            mgr.mark_component_adapted(
                "consumer", "ui-role", invocation_id="conv-repair-002",
                adaptation_evidence={"ok": True}, require_evidence=True,
                valid_invocation_ids={"conv-init-001", "conv-repair-002"},
            )
            self.assertEqual(mgr.get_stale_components(), [])

            # Omitting valid_invocation_ids at mark_component_adapted cannot bypass verify_deliverables check
            with open(os.path.join(tmpdir, "svc.py"), "w", encoding="utf-8") as f:
                f.write("def ok():\n    return True\n")
            mgr.update_interface("SvcAPI", {"v": 3}, actor_role="api-role")
            mgr.mark_component_adapted(
                "consumer", "ui-role", invocation_id="unrecorded-bypass-999",
                adaptation_evidence={"ok": True}, require_evidence=True,
            )
            ver_bypass = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["svc.py"], workspace_root=tmpdir)
            self.assertFalse(ver_bypass["is_verified"])

            # Adapting with recorded invocation ID passes verify_deliverables
            mgr.update_interface("SvcAPI", {"v": 4}, actor_role="api-role")
            mgr.mark_component_adapted(
                "consumer", "ui-role", invocation_id="conv-repair-002",
                adaptation_evidence={"ok": True}, require_evidence=True,
            )
            ver_ok = ctx.call_me.verify_deliverables(run_id=run_id, expected_files=["svc.py"], workspace_root=tmpdir)
            self.assertTrue(ver_ok["is_verified"], f"Expected verification pass: {ver_ok}")

    def test_cross_process_snapshot_reuse_and_mtime_invalidation(self) -> None:
        tmpdir = self._make_tempdir()
        if True:
            _write_workspace_skill(tmpdir, "alpha-skill", "Alpha v1 skill")
            cfg = LCSConfig.resolve(root_override=os.path.join(tmpdir, ".lcs"))
            ctx1 = LCSContext(cfg)
            self.addCleanup(ctx1.close)
            ws_adapter1 = GenericPOSIXAdapter(workspace_root=tmpdir)
            ctx1.inventory.initialize_environment(adapters=[ws_adapter1])
            self.assertTrue(any(r.name == "alpha-skill" for r in ctx1.inventory.list_all()))

            # Separate context (simulating separate CLI process) reuses snapshot
            ctx2 = LCSContext(cfg)
            self.addCleanup(ctx2.close)
            ws_adapter2 = GenericPOSIXAdapter(workspace_root=tmpdir)
            ctx2.inventory._load_from_sqlite_catalog()
            self.assertTrue(ctx2.inventory._try_reuse_cross_process_snapshot([ws_adapter2]))

            # Adding a new skill invalidates snapshot automatically via mtime check
            _write_workspace_skill(tmpdir, "beta-skill", "Beta v1 skill")
            self.assertFalse(ctx2.inventory._try_reuse_cross_process_snapshot([ws_adapter2]))
            ctx2.inventory.initialize_environment(adapters=[ws_adapter2])
            self.assertTrue(any(r.name == "beta-skill" for r in ctx2.inventory.list_all()))


if __name__ == "__main__":
    unittest.main()
