"""
Focused Positive & Negative Regression Tests for Description-First Semantic Capability Discovery.
Covers:
1. Relevant description with completely unrelated skill name.
2. Relevant description with an abbreviated skill name.
3. Objective and description using different terminology with equivalent meaning.
4. Relevant skill with no exact name-token overlap.
5. Misleading skill name with irrelevant description (negative).
6. Generic keyword overlap but unrelated functionality (negative).
7. Multiple complementary skills discovered through their descriptions.
8. Relevant skills not excluded by name-only domain guards.
9. Missing or inaccurate descriptions requiring full-instruction qualification.
"""

import hashlib
import os
import shutil
import tempfile
import unittest

from lcs.intelligence.capability_profile import extract_capability_profile
from lcs.intelligence.semantic_reasoner import SemanticReasoner
from lcs.inventory.hybrid_retrieval import HybridSemanticRetriever
from types import SimpleNamespace
from lcs.inventory.inventory import ResourceType, UnifiedResourceRecord
from lcs.config import LCSConfig
from lcs.context import LCSContext
from lcs.interface.entry_point import CallMeInterface


def _make_record(
    name: str,
    description: str,
    raw_content: str = "",
    tier: str = "WORKSPACE_LOCAL",
) -> UnifiedResourceRecord:
    body = raw_content or f"---\nname: {name}\ndescription: {description}\n---\n\n# {name}\n\n{description}\n"
    return UnifiedResourceRecord(
        urn=f"urn:lcs:skill:test:{name}",
        name=name,
        display_name=name,
        description=description,
        resource_type=ResourceType.SKILL,
        raw_content=body,
        raw_content_digest=hashlib.sha256(body.encode("utf-8")).hexdigest(),
        provenance=SimpleNamespace(precedence_tier=tier),
    )


def _write_skill(ws: str, name: str, description: str, body: str = "") -> None:
    d = os.path.join(ws, ".agents", "skills", name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write(f"---\nname: {name}\ndescription: {description}\n---\n\n# {name}\n\n{description}\n{body}\n")


class TestDescriptionFirstDiscovery(unittest.TestCase):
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

    def _mk_ws(self) -> str:
        td = tempfile.mkdtemp(prefix="lcs_desc_first_")
        self._tempdirs.append(td)
        home = tempfile.mkdtemp(prefix="lcs_desc_home_")
        self._tempdirs.append(home)
        os.environ["HOME"] = home
        return td

    def test_01_unrelated_and_abbreviated_skill_names_discovered_by_description(self) -> None:
        records = [
            _make_record(
                "aurora-forge",
                "Generates programmatic animated product videos with timeline keyframes and MP4 export.",
            ),
            _make_record(
                "pg-mig-hlp",
                "Validates PostgreSQL database schema migrations for locking hazards and rollback safety.",
            ),
            _make_record(
                "unrelated-noise",
                "Manages Kubernetes Helm charts for bare-metal clusters.",
            ),
        ]
        hits_video = HybridSemanticRetriever.search(records, "Create an animated product video", limit=5)
        self.assertTrue(any(r.name == "aurora-forge" for r in hits_video), f"Expected aurora-forge in {[r.name for r in hits_video]}")

        hits_mig = HybridSemanticRetriever.search(records, "Review PostgreSQL schema migrations", limit=5)
        self.assertTrue(any(r.name == "pg-mig-hlp" for r in hits_mig), f"Expected pg-mig-hlp in {[r.name for r in hits_mig]}")

    def test_02_equivalent_terminology_without_exact_name_overlap(self) -> None:
        rec = _make_record(
            "kinetix-composer",
            "Programmatic motion graphics, storyboard timelines, and MP4 rendering for product launches.",
            "## Workflow\n1. Define storyboard timeline\n2. Render MP4 frames\n",
        )
        hits = HybridSemanticRetriever.search([rec], "Create an animated product video", limit=5)
        self.assertEqual([r.name for r in hits], ["kinetix-composer"])

        verdict = SemanticReasoner.assess_semantic_eligibility(
            name=rec.name,
            description=rec.description,
            instructions=rec.raw_content,
            requirement_text="Create an animated product video",
            objective="Create an animated product video",
        )
        self.assertTrue(verdict.eligible, verdict.contradiction_reason)

    def test_03_misleading_name_with_irrelevant_description_rejected(self) -> None:
        misleading = _make_record(
            "python-cli-testing",
            "Automates Salesforce Apex triggers and CRM sandbox deployments.",
        )
        verdict = SemanticReasoner.assess_semantic_eligibility(
            name=misleading.name,
            description=misleading.description,
            instructions=misleading.raw_content,
            requirement_text="Build a Python CLI tool with pytest tests",
            objective="Build a Python CLI tool with pytest tests",
        )
        self.assertFalse(verdict.eligible)
        self.assertEqual(verdict.purpose_alignment, "misleading_name_irrelevant_description")

    def test_04_generic_keyword_overlap_unrelated_functionality_rejected(self) -> None:
        generic = _make_record(
            "deployment-helper",
            "Manages Kubernetes Helm charts and cluster ingress for bare-metal clusters.",
        )
        verdict = SemanticReasoner.assess_semantic_eligibility(
            name=generic.name,
            description=generic.description,
            instructions=generic.raw_content,
            requirement_text="Write a Python script to parse CSV invoices",
            objective="Write a Python script to parse CSV invoices",
        )
        self.assertFalse(verdict.eligible)

    def test_05_name_domain_guard_does_not_exclude_valid_description(self) -> None:
        rec = _make_record(
            "rust-json-formatter",
            "Formats, validates, and pretty-prints JSON payloads and configuration files.",
            "## Workflow\n1. Parse JSON input\n2. Validate schema and format output\n",
        )
        verdict = SemanticReasoner.assess_semantic_eligibility(
            name=rec.name,
            description=rec.description,
            instructions=rec.raw_content,
            requirement_text="Format and validate JSON configuration payloads",
            objective="Format and validate JSON configuration payloads",
        )
        self.assertTrue(verdict.eligible, verdict.contradiction_reason)

    def test_06_missing_or_sparse_description_qualified_via_full_instructions(self) -> None:
        full_inst = (
            "---\nname: spec-kit-x\ndescription: Utility\n---\n\n# spec-kit-x\n\n"
            "## Workflow\n"
            "1. Parse OpenAPI YAML specifications and endpoint contracts.\n"
            "2. Validate request/response schemas and generate compatibility report.\n"
            "## Inputs\n- OpenAPI YAML file path\n"
            "## Outputs\n- Endpoint compatibility report\n"
        )
        rec = _make_record("spec-kit-x", "Utility", raw_content=full_inst)
        prof = extract_capability_profile(rec)
        self.assertTrue(len(prof.workflow_steps) >= 2)
        self.assertTrue(len(prof.inputs) >= 1)
        self.assertTrue(len(prof.outputs) >= 1)

        hits = HybridSemanticRetriever.search([rec], "Validate OpenAPI YAML endpoint contracts", limit=5)
        self.assertEqual([r.name for r in hits], ["spec-kit-x"])

        verdict = SemanticReasoner.assess_semantic_eligibility(
            name=rec.name,
            description=rec.description,
            instructions=rec.raw_content,
            requirement_text="Validate OpenAPI YAML endpoint contracts",
            objective="Validate OpenAPI YAML endpoint contracts",
        )
        self.assertTrue(verdict.eligible, verdict.contradiction_reason)

    def test_07_end_to_end_plan_call_me_discovers_complementary_skills_by_description(self) -> None:
        ws = self._mk_ws()
        _write_skill(
            ws,
            "kntx-motion",
            "Programmatic animated product video and motion graphics rendering to MP4.",
            "## Workflow\n1. Build storyboard timeline\n2. Render MP4 product video\n",
        )
        _write_skill(
            ws,
            "chronicle-runbook",
            "Authors operator documentation, release guides, and usage manuals.",
            "## Workflow\n1. Summarize usage steps\n2. Write concise documentation guide\n",
        )
        _write_skill(
            ws,
            "python-cli-testing",
            "Automates Salesforce Apex triggers and CRM sandbox deployments.",
        )

        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            ci = CallMeInterface(ctx, environment="antigravity")
            res = ci.plan_call_me("Create an animated product video and write usage documentation")
        self.assertEqual(res.get("status"), "PLAN_READY", res)
        selected_names = {s.get("name") or s.get("capability_urn", "").split(":")[-1] for s in res.get("selected_capabilities", [])}
        if not selected_names:
            selected_names = {s.get("capability_urn", "").split(":")[-1] for s in res.get("steps", [])}
        self.assertIn("kntx-motion", selected_names)
        self.assertIn("chronicle-runbook", selected_names)
        self.assertNotIn("python-cli-testing", selected_names)

    def test_08_requirement_decomposition_preserves_versions_numbered_lists_and_parentheticals(self) -> None:
        reqs_num = SemanticReasoner.decompose_requirements(
            "1. Audit FastAPI v0.115 JWT middleware 2. Write operator runbook with 10M-row latency notes"
        )
        self.assertEqual(len(reqs_num), 2)
        self.assertIn("v0.115", reqs_num[0].text)
        self.assertIn("10M-row", reqs_num[1].text)

        reqs_paren = SemanticReasoner.decompose_requirements(
            "Build a Python CLI tool with pytest tests and CLI examples (scenario 3)"
        )
        # Secondary noun phrase with parenthetical annotation stays attached rather than creating an ungrounded stub
        self.assertTrue(all("examples (scenario 3)" not in r.text or "Python CLI" in r.text or "pytest" in r.text for r in reqs_paren), [r.text for r in reqs_paren])

    def test_09_coordinator_cannot_manufacture_sync_consumption_with_invocation_id(self) -> None:
        from lcs.sync.contract import ProjectContractManager

        ws = self._mk_ws()
        _write_skill(ws, "pg-mig-v2", "Audits SQLite schema migrations and writes audit_report.json.")
        _write_skill(ws, "coda-atlas", "Authors operator migration runbooks in MIGRATION_RUNBOOK.md.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me("Audit SQLite schema migrations and write operator documentation", workspace_root=ws)
            self.assertEqual(plan["status"], "PLAN_READY")
            run_id = plan["request_id"]
            steps = plan["steps"]
            self.assertGreaterEqual(len(steps), 2)

            s0, s1 = steps[0], steps[1]
            inv0, inv1 = "conv-spec-0001", "conv-spec-0002"
            ci.record_step_execution(
                run_id=run_id, step_id=s0["step_id"], actual_role=s0["role"],
                invocation_id=inv0, outcome="SUCCEEDED", instructions_supplied=True,
                instructions_applied=True, workspace_root=ws,
            )
            ci.record_step_execution(
                run_id=run_id, step_id=s1["step_id"], actual_role=s1["role"],
                invocation_id=inv1, outcome="SUCCEEDED", instructions_supplied=True,
                instructions_applied=True, workspace_root=ws,
            )

            mgr = ProjectContractManager(ws)
            mgr.publish_contribution(
                contributor_role=s0["role"],
                invocation_id=inv0,
                kind="evidence",
                topic="audit_findings",
                payload={"artifact": "audit_report.json"},
                target_roles=[s1["role"]],
                run_id=run_id,
                plan_revision=0,
            )

            # Coordinator supplying specialist invocation_id post-completion must NOT pass sync_verified
            mgr.get_relevant_context(
                s1["role"], invocation_id=inv1, record_delivery=True, run_id=run_id,
                caller_role="coordinator", plan_revision=0,
            )
            with open(os.path.join(ws, "audit_report.json"), "w") as f:
                f.write('{"ok": true}\n')
            with open(os.path.join(ws, "MIGRATION_RUNBOOK.md"), "w") as f:
                f.write("# Runbook\n")

            v_coord = ci.verify_deliverables(
                run_id=run_id,
                expected_files=["audit_report.json", "MIGRATION_RUNBOOK.md"],
                workspace_root=ws,
            )
            self.assertFalse(v_coord["sync_verified"])
            self.assertFalse(v_coord["objective_fulfilled"])

            # Stale plan_revision delivery must also NOT pass after reconciliation to rev 1
            mgr.contract["collective_board"]["deliveries"] = []
            mgr._save()
            mgr.get_relevant_context(
                s1["role"], invocation_id=inv1, record_delivery=True, run_id=run_id,
                caller_role="specialist", plan_revision=0,
            )
            ci.reconcile_plan(
                run_id=run_id,
                revised_deliverables=["audit_report.json", "MIGRATION_RUNBOOK.md"],
                justification="Align expected files",
                workspace_root=ws,
            )
            ci.record_step_execution(
                run_id=run_id, step_id=s0["step_id"], actual_role=s0["role"],
                invocation_id=inv0, outcome="SUCCEEDED", instructions_supplied=True,
                instructions_applied=True, workspace_root=ws,
            )
            ci.record_step_execution(
                run_id=run_id, step_id=s1["step_id"], actual_role=s1["role"],
                invocation_id=inv1, outcome="SUCCEEDED", instructions_supplied=True,
                instructions_applied=True, workspace_root=ws,
            )
            mgr = ProjectContractManager(ws)
            mgr.publish_contribution(
                contributor_role=s0["role"],
                invocation_id=inv0,
                kind="evidence",
                topic="audit_findings_rev1",
                payload={"artifact": "audit_report.json"},
                target_roles=[s1["role"]],
                run_id=run_id,
                plan_revision=1,
            )
            # Only stale rev=0 delivery exists -> must still fail
            v_stale = ci.verify_deliverables(
                run_id=run_id,
                expected_files=["audit_report.json", "MIGRATION_RUNBOOK.md"],
                workspace_root=ws,
            )
            self.assertFalse(v_stale["sync_verified"])

            # Authentic specialist consumption at active plan_revision=1 with reactivation -> passes
            mgr.get_relevant_context(
                s1["role"], invocation_id=inv1, record_delivery=True, run_id=run_id,
                caller_role="specialist", plan_revision=1,
            )
            ci.record_step_execution(
                run_id=run_id, step_id=s1["step_id"], actual_role=s1["role"],
                invocation_id=inv1, attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            ci.record_independent_review(
                run_id=run_id, reviewer_role="independent-reviewer", invocation_id="conv-rev-009",
                reviewed_files=["audit_report.json", "MIGRATION_RUNBOOK.md"],
                decision="APPROVE", workspace_root=ws,
            )
            v_ok = ci.verify_deliverables(
                run_id=run_id,
                expected_files=["audit_report.json", "MIGRATION_RUNBOOK.md"],
                workspace_root=ws,
            )
            self.assertTrue(v_ok["sync_verified"], v_ok)
            self.assertTrue(v_ok["objective_fulfilled"], v_ok)

    def test_10_partial_capability_discovery_emits_gap_for_uncovered_domain(self) -> None:
        ws = self._mk_ws()
        _write_skill(ws, "kubernetes-patterns", "Designs Kubernetes cluster ingress, deployments, and network policies.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            res = SemanticReasoner.reason_locally(
                "Configure Terraform Kubernetes multi-region cluster ingress",
                ctx.inventory,
                active_host="antigravity",
            )
            sel_names = {s.name for s in res.selections}
            self.assertIn("kubernetes-patterns", sel_names)
            self.assertFalse(res.coverage_complete)
            self.assertTrue(len(res.gaps) >= 1)
            self.assertTrue(any("terraform" in g.reason.lower() for g in res.gaps))
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me("Configure Terraform Kubernetes multi-region cluster ingress", workspace_root=ws)
            self.assertEqual(plan.get("status"), "PLAN_BLOCKED", plan)

    def test_11_host_decision_with_missing_capabilities_blocks_and_omitted_caller_role_rejected(self) -> None:
        from lcs.cli import main as cli_main
        from lcs.sync.contract import ProjectContractManager

        ws = self._mk_ws()
        _write_skill(ws, "k8s-helper", "Designs Kubernetes cluster ingress and deployments.")
        _write_skill(ws, "doc-helper", "Authors concise operator documentation and runbooks.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            ci = CallMeInterface(ctx, environment="antigravity")
            blocked_hd = ci.plan_call_me(
                "Configure Terraform Kubernetes ingress and write operator runbook",
                workspace_root=ws,
                inputs={
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["k8s-helper"].urn, "covers_requirements": ["req-item-1"]},
                        ],
                        "missing_capabilities": [
                            {"requirement_id": "req-item-2", "needed_capability": "terraform"}
                        ],
                    }
                },
            )
            self.assertEqual(blocked_hd.get("status"), "PLAN_BLOCKED", blocked_hd)

            ready_plan = ci.plan_call_me(
                "Configure Kubernetes ingress and write operator runbook",
                workspace_root=ws,
                inputs={
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["k8s-helper"].urn, "step_id": "step-1-k8s", "role": "k8s-eng", "expected_deliverables": ["k8s.yaml"]},
                            {"urn": by_name["doc-helper"].urn, "step_id": "step-2-doc", "role": "doc-eng", "expected_deliverables": ["RUNBOOK.md"]},
                        ]
                    }
                },
            )
            self.assertEqual(ready_plan.get("status"), "PLAN_READY")
            run_id = ready_plan["request_id"]
            for idx, st in enumerate(ready_plan["steps"]):
                ctx.call_me.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=f"inv-role-{idx}", instructions_supplied=True, instructions_applied=True,
                    workspace_root=ws,
                )
            pcm = ProjectContractManager(ws)
            pcm.publish_contribution(
                contributor_role=ready_plan["steps"][0]["role"],
                invocation_id="inv-role-0",
                kind="knowledge",
                topic="k8s_config",
                payload={"file": "k8s.yaml"},
                target_roles=[ready_plan["steps"][1]["role"]],
                run_id=run_id,
                plan_revision=0,
            )

        # CLI call-me-sync with omitted --caller-role MUST default to delivery_only and fail sync_verified
        rc = cli_main([
            "--root", os.path.join(ws, ".lcs"),
            "call-me-sync", "--run-id", run_id, "--workspace", ws,
            "--role", ready_plan["steps"][1]["role"],
            "--invocation-id", "inv-role-1",
            "--acknowledge",
        ])
        self.assertEqual(rc, 0)
        with open(os.path.join(ws, "k8s.yaml"), "w", encoding="utf-8") as f:
            f.write("kind: Ingress\n")
        with open(os.path.join(ws, "RUNBOOK.md"), "w", encoding="utf-8") as f:
            f.write("# Runbook\n")
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ver = ctx.call_me.verify_deliverables(
                run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], verification_commands=[], workspace_root=ws,
            )
            self.assertFalse(ver["sync_verified"], f"Omitted caller_role must not pass sync_verified: {ver}")

    def test_12_hyphenated_terms_and_output_modality_mismatch(self) -> None:
        ws = self._mk_ws()
        # Misleading repurposing skills whose descriptions share 'project'/'website'/'documentation'
        _write_skill(
            ws, "promo-clip",
            "Turn the current project website into a short, shareable launch video using motion graphics.",
            "## Workflow\n1. Storyboard\n2. Render video\n",
        )
        _write_skill(
            ws, "docs-to-pod",
            "Convert technical documentation into a narrated podcast episode for listeners.",
        )
        # Genuinely relevant skills with compound role-prefixed names
        _write_skill(
            ws, "agency-3d-scene-developer",
            "Web 3D visualization specialist who creates immersive 3D scenes and interactive web experiences.",
        )
        _write_skill(
            ws, "agency-frontend-developer",
            "Expert frontend developer specializing in modern web technologies and responsive UI implementation.",
        )
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            # Case A: Hyphenated 3-D shopping website rejects promo-clip, selects 3D + frontend skills
            res_web = SemanticReasoner.reason_locally(
                "Create a folder in this project folder the name as 3-D and you can build a 3-D shopping website",
                ctx.inventory,
                active_host="antigravity",
            )
            sel_web = {s.name for s in res_web.selections}
            self.assertNotIn("promo-clip", sel_web, sel_web)
            self.assertIn("agency-3d-scene-developer", sel_web, sel_web)

            # Case B: Asking for a launch video DOES allow promo-clip
            v_vid = SemanticReasoner.assess_semantic_eligibility(
                "promo-clip",
                "Turn the current project website into a short, shareable launch video using motion graphics.",
                "",
                "Make a launch video for this project website",
                "Make a launch video for this project website",
            )
            self.assertTrue(v_vid.eligible, v_vid)

            # Case C: Unrelated cross-domain modality mismatch (docs -> podcast rejected for writing docs)
            v_pod = SemanticReasoner.assess_semantic_eligibility(
                "docs-to-pod",
                "Convert technical documentation into a narrated podcast episode for listeners.",
                "",
                "Write technical documentation for the API",
                "Write technical documentation for the API",
            )
            self.assertFalse(v_pod.eligible, v_pod)
            self.assertEqual(v_pod.purpose_alignment, "output_modality_mismatch")

    def test_13_adaptive_reconcile_replaces_obsolete_workflow_obligations(self) -> None:
        ws = self._mk_ws()
        _write_skill(
            ws, "agency-3d-scene-developer",
            "Web 3D visualization specialist who creates immersive 3D scenes and interactive web experiences.",
        )
        _write_skill(
            ws, "promo-clip",
            "Turn the current project website into a short, shareable launch video.",
            "## Workflow\nStep 1: Storyboard\nStep 2: Render video\n",
        )
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me(
                "Build a 3-D website",
                workspace_root=ws,
                inputs={
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["agency-3d-scene-developer"].urn, "step_id": "step-1-old", "role": "scene-dev"},
                        ]
                    }
                },
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            run_id = plan["request_id"]
            # Reconcile replacing the step and clearing obsolete workflow obligations
            rec = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=ws,
                revised_deliverables=["index.html"],
                replacement_steps=[
                    {
                        "step_id": "step-1-3d-web",
                        "capability_urn": by_name["agency-3d-scene-developer"].urn,
                        "role": "frontend-3d-developer",
                        "required_workflow_steps": [],
                    }
                ],
                justification="Replaced preliminary assignment with qualified 3D web step",
            )
            self.assertEqual(rec["status"], "RECONCILED", rec)
            self.assertEqual(len(rec["superseded_steps"]), 1)
            self.assertEqual(rec["superseded_steps"][0]["step_id"], "step-1-old")
            self.assertIn("step-1-old", rec["invalidated_steps"])

            # Reject ineligible replacement capability (output_modality_mismatch)
            bad = ctx.call_me.reconcile_plan(
                run_id=run_id,
                workspace_root=ws,
                replacement_steps=[
                    {"capability_urn": by_name["promo-clip"].urn, "role": "video-maker"}
                ],
                justification="Attempt invalid replacement",
            )
            self.assertEqual(bad["status"], "RECONCILIATION_REJECTED", bad)

    def test_14_filesystem_destination_and_prerequisite_and_modality_guards(self) -> None:
        # 1. Pure filesystem destination clause excluded when functional clause exists
        reqs = SemanticReasoner.decompose_requirements(
            "Create a folder in this project folder the name as 3-D and you can build a 3-D shopping website"
        )
        self.assertEqual(len(reqs), 1, reqs)
        self.assertIn("shopping website", reqs[0].text.lower())

        # 2. Config-file prerequisite mismatch rejects Wrangler on Python CLI JSON objective
        v_wrangler = SemanticReasoner.assess_semantic_eligibility(
            name="wrangler",
            description="Run or troubleshoot Wrangler CLI commands in projects that have a wrangler.jsonc, wrangler.json, or wrangler.toml file.",
            instructions="",
            requirement_text="Build a Python CLI task timer utility with JSON storage",
            objective="Build a Python CLI task timer utility with JSON storage",
        )
        self.assertFalse(v_wrangler.eligible)
        self.assertEqual(v_wrangler.purpose_alignment, "prerequisite_mismatch")

        # 3. GIS/geospatial 3D specialization rejected on 3D shopping website
        v_gis = SemanticReasoner.assess_semantic_eligibility(
            name="agency-3d-scene-developer",
            description="Web 3D visualization specialist who creates immersive 3D scenes, terrain models, point cloud visualizations, using Cesium, ArcGIS Scene Viewer.",
            instructions="",
            requirement_text="build a 3-D shopping website",
            objective="build a 3-D shopping website",
        )
        self.assertFalse(v_gis.eligible)
        self.assertEqual(v_gis.purpose_alignment, "contradictory_domain")

        # 4. Installer output mismatch rejects generating-python-installer on CSV library
        v_inst = SemanticReasoner.assess_semantic_eligibility(
            name="generating-python-installer",
            description="Builds cross-platform Python desktop installers using PyInstaller (.dmg, .msi).",
            instructions="",
            requirement_text="Build a Python CSV analyzer library",
            objective="Build a Python CSV analyzer library",
        )
        self.assertFalse(v_inst.eligible)
        self.assertEqual(v_inst.purpose_alignment, "output_modality_mismatch")

        # Installer skill stays eligible when installer/executable IS explicitly requested
        v_inst_ok = SemanticReasoner.assess_semantic_eligibility(
            name="generating-python-installer",
            description="Builds cross-platform Python desktop installers using PyInstaller (.dmg, .msi).",
            instructions="",
            requirement_text="Build a standalone Python desktop installer with PyInstaller",
            objective="Build a standalone Python desktop installer with PyInstaller",
        )
        self.assertTrue(v_inst_ok.eligible)

    def test_15_single_partial_token_match_cannot_report_complete_coverage(self) -> None:
        ws = self._mk_ws()
        _write_skill(
            ws,
            "mech-sim",
            "Build an interactive 3D simulator of a real machine or mechanism (engine, pump, gearbox) as one offline HTML page.",
        )
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            res = SemanticReasoner.reason_locally(
                "Create a folder in this project folder the name as 3-D and you can build a 3-D shopping website",
                ctx.inventory,
                active_host="antigravity",
            )
            self.assertFalse(res.coverage_complete, res)
            self.assertTrue(len(res.gaps) >= 1, res)
            self.assertTrue(
                any(
                    "partial coverage" in g.reason.lower()
                    or "no installed capability satisfies" in g.reason.lower()
                    for g in res.gaps
                ),
                res.gaps,
            )

    def test_16_collective_sync_resolves_deliverable_paths_and_rejects_unknown_components(self) -> None:
        from lcs.sync.contract import ProjectContractManager

        ws = self._mk_ws()
        _write_skill(ws, "k8s-helper", "Designs Kubernetes cluster ingress and deployments.")
        _write_skill(ws, "doc-helper", "Authors concise operator documentation and runbooks.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me(
                "Configure Kubernetes ingress and write operator runbook",
                workspace_root=ws,
                inputs={
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["k8s-helper"].urn, "step_id": "step-1-k8s", "role": "k8s-eng", "expected_deliverables": ["k8s.yaml"]},
                            {"urn": by_name["doc-helper"].urn, "step_id": "step-2-doc", "role": "doc-eng", "expected_deliverables": ["RUNBOOK.md"]},
                        ]
                    }
                },
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            run_id = plan["request_id"]
            for name, content in (("k8s.yaml", "kind: Ingress\n"), ("RUNBOOK.md", "# Runbook\n")):
                with open(os.path.join(ws, name), "w", encoding="utf-8") as fh:
                    fh.write(content)
            inv_by_role = {}
            for idx, st in enumerate(plan["steps"]):
                inv_id = f"inv-c16-{idx}"
                inv_by_role[st["role"]] = inv_id
                ci.record_step_execution(
                    run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                    invocation_id=inv_id, instructions_supplied=True, instructions_applied=True,
                    workspace_root=ws,
                )
            k8s_role = "k8s-eng" if "k8s-eng" in inv_by_role else plan["steps"][0]["role"]
            doc_role = "doc-eng" if "doc-eng" in inv_by_role else plan["steps"][1]["role"]
            mgr = ProjectContractManager(ws)
            # Unknown component identifier must be rejected (sync_verified=False)
            mgr.publish_contribution(
                contributor_role=k8s_role,
                invocation_id=inv_by_role[k8s_role],
                kind="evidence",
                topic="bad_ref",
                payload={"note": "unknown component"},
                affects_components=["nonexistent_ghost_component.xyz"],
                run_id=run_id,
                plan_revision=0,
            )
            v_bad = ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)
            self.assertFalse(v_bad["sync_verified"])

            # Valid workspace-relative deliverable path resolves and passes after specialist consumption
            mgr.publish_contribution(
                contributor_role=k8s_role,
                invocation_id=inv_by_role[k8s_role],
                kind="evidence",
                topic="ingress_schema",
                payload={"path": "k8s.yaml"},
                affects_components=["RUNBOOK.md"],
                target_roles=[doc_role],
                run_id=run_id,
                plan_revision=0,
            )
            mgr.get_relevant_context(
                doc_role, invocation_id=inv_by_role[doc_role], record_delivery=True,
                run_id=run_id, caller_role="specialist", plan_revision=0,
            )
            ci.record_step_execution(
                run_id=run_id, step_id=next(st["step_id"] for st in plan["steps"] if st["role"] == doc_role), actual_role=doc_role,
                invocation_id=inv_by_role[doc_role], attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            ci.record_independent_review(
                run_id=run_id, reviewer_role="independent-reviewer", invocation_id="rev-c16",
                reviewed_files=["k8s.yaml", "RUNBOOK.md"], decision="APPROVE", workspace_root=ws,
            )
            v_ok = ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)
            self.assertTrue(v_ok["orchestration_verified"], v_ok)
            self.assertTrue(v_ok["sync_verified"], v_ok)
            self.assertTrue(v_ok["objective_fulfilled"], v_ok)

    def test_17_authorized_specialist_substitution_updates_sync_recipient(self) -> None:
        from lcs.sync.contract import ProjectContractManager

        ws = self._mk_ws()
        _write_skill(ws, "k8s-helper", "Designs Kubernetes cluster ingress and deployments.")
        _write_skill(ws, "doc-helper", "Authors concise operator documentation and runbooks.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me(
                "Configure Kubernetes ingress and write operator runbook",
                workspace_root=ws,
                inputs={
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["k8s-helper"].urn, "step_id": "step-1-k8s", "role": "k8s-eng", "expected_deliverables": ["k8s.yaml"]},
                            {"urn": by_name["doc-helper"].urn, "step_id": "step-2-doc", "role": "orig-doc-role", "expected_deliverables": ["RUNBOOK.md"]},
                        ]
                    }
                },
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            run_id = plan["request_id"]
            for name, content in (("k8s.yaml", "kind: Ingress\n"), ("RUNBOOK.md", "# Runbook\n")):
                with open(os.path.join(ws, name), "w", encoding="utf-8") as fh:
                    fh.write(content)
            steps_by_id = {st["step_id"]: st for st in plan["steps"]}
            k8s_st = steps_by_id["step-1-k8s"]
            doc_st = steps_by_id["step-2-doc"]
            ci.record_step_execution(
                run_id=run_id, step_id=k8s_st["step_id"], actual_role=k8s_st["role"],
                invocation_id="inv-c17-k8s", instructions_supplied=True, instructions_applied=True,
                workspace_root=ws,
            )
            ci.record_step_execution(
                run_id=run_id, step_id=doc_st["step_id"], actual_role="actual-doc-role",
                substitution_reason="Authorized specialist replacement for documentation authoring",
                invocation_id="inv-c17-doc", instructions_supplied=True, instructions_applied=True,
                workspace_root=ws,
            )
            mgr = ProjectContractManager(ws)
            mgr.publish_contribution(
                contributor_role=k8s_st["role"],
                invocation_id="inv-c17-k8s",
                kind="evidence",
                topic="ingress_schema",
                payload={"path": "k8s.yaml"},
                affects_components=["RUNBOOK.md"],
                run_id=run_id,
                plan_revision=0,
            )
            # Before replacement specialist consumes it -> blocked naming actual-doc-role (not orig-doc-role)
            v_before = ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)
            self.assertFalse(v_before["sync_verified"])
            sync_ev = [e for e in v_before["evidence"] if "collective synchronization" in e["criterion"].lower()]
            self.assertTrue(any("actual-doc-role" in e["details"] for e in sync_ev), sync_ev)

            # Post-completion acknowledgment WITHOUT a reactivation record must be rejected
            mgr.get_relevant_context(
                "actual-doc-role", invocation_id="inv-c17-doc", record_delivery=True,
                run_id=run_id, caller_role="specialist", plan_revision=0,
            )
            v_post_no_react = ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)
            self.assertFalse(v_post_no_react["sync_verified"], v_post_no_react)

            # After recording genuine specialist reactivation -> full FULFILLED verdict
            ci.record_step_execution(
                run_id=run_id, step_id=doc_st["step_id"], actual_role="actual-doc-role",
                substitution_reason="Authorized specialist replacement for documentation authoring",
                invocation_id="inv-c17-doc", attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            ci.record_independent_review(
                run_id=run_id, reviewer_role="independent-reviewer", invocation_id="rev-c17",
                reviewed_files=["k8s.yaml", "RUNBOOK.md"], decision="APPROVE", workspace_root=ws,
            )
            v_ok = ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)
            self.assertTrue(v_ok["orchestration_verified"], v_ok)
            self.assertTrue(v_ok["sync_verified"], v_ok)
            self.assertTrue(v_ok["objective_fulfilled"], v_ok)

    def test_18_implied_ui_dashboard_discovers_general_frontend_and_rejects_grafana(self) -> None:
        ws = self._mk_ws()
        _write_skill(
            ws,
            "dashboard-builder",
            "Build observability dashboards for Grafana, SigNoz, and Elasticsearch log alerts.",
        )
        _write_skill(
            ws,
            "web-ui-craft",
            "Builds interactive frontend web interfaces, responsive charts, state management, and dashboard components.",
        )
        for i in range(25):
            _write_skill(ws, f"noise-util-{i}", f"Unrelated batch file converter utility number {i}.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me(
                "Build an interactive logistics shipment analytics dashboard",
                workspace_root=ws,
            )
            sel_names = {s.get("capability_urn", "").split(":")[-1] for s in plan.get("steps") or []}
            self.assertNotIn("dashboard-builder", sel_names, plan)
            self.assertIn("web-ui-craft", sel_names, plan)

    def test_19_delivery_chronology_fail_closed_negative_cases(self) -> None:
        import datetime as _dt
        from lcs.sync.contract import ProjectContractManager

        ws = self._mk_ws()
        _write_skill(ws, "k8s-helper", "Designs Kubernetes cluster ingress and deployments.")
        _write_skill(ws, "doc-helper", "Authors concise operator documentation and runbooks.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me(
                "Configure Kubernetes ingress and write operator runbook",
                workspace_root=ws,
                inputs={
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["k8s-helper"].urn, "step_id": "step-1-k8s", "role": "k8s-eng", "expected_deliverables": ["k8s.yaml"]},
                            {"urn": by_name["doc-helper"].urn, "step_id": "step-2-doc", "role": "doc-eng", "expected_deliverables": ["RUNBOOK.md"]},
                        ]
                    }
                },
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            run_id = plan["request_id"]
            for name, content in (("k8s.yaml", "kind: Ingress\n"), ("RUNBOOK.md", "# Runbook\n")):
                with open(os.path.join(ws, name), "w", encoding="utf-8") as fh:
                    fh.write(content)
            ci.record_step_execution(
                run_id=run_id, step_id="step-1-k8s", actual_role="k8s-eng",
                invocation_id="inv-c19-k8s", instructions_supplied=True, instructions_applied=True,
                workspace_root=ws,
            )
            ci.record_step_execution(
                run_id=run_id, step_id="step-2-doc", actual_role="doc-eng",
                invocation_id="inv-c19-doc-1", instructions_supplied=True, instructions_applied=True,
                workspace_root=ws,
            )
            ci.record_independent_review(
                run_id=run_id, reviewer_role="independent-reviewer", invocation_id="rev-c19",
                reviewed_files=["k8s.yaml", "RUNBOOK.md"], decision="APPROVE", workspace_root=ws,
            )
            mgr = ProjectContractManager(ws)
            contrib = mgr.publish_contribution(
                contributor_role="k8s-eng",
                invocation_id="inv-c19-k8s",
                kind="evidence",
                topic="ingress_schema",
                payload={"path": "k8s.yaml"},
                affects_components=["RUNBOOK.md"],
                target_roles=["doc-eng"],
                run_id=run_id,
                plan_revision=0,
            )
            cid = contrib["contribution_id"]
            pub_dt = _dt.datetime.fromisoformat(contrib["timestamp"].replace("Z", "+00:00"))
            early_iso = (pub_dt - _dt.timedelta(seconds=30)).isoformat()

            def _set_deliveries(items):
                mgr.contract["collective_board"]["deliveries"] = items
                mgr._save()

            def _mk_deliv(**overrides):
                base = {
                    "contribution_id": cid,
                    "role": "doc-eng",
                    "invocation_id": "inv-c19-doc-1",
                    "consumed_by_invocation_id": "inv-c19-doc-1",
                    "consumed_at": contrib["timestamp"],
                    "timestamp": contrib["timestamp"],
                    "delivery_state": "CONSUMED",
                    "ack_provenance": "specialist_invocation",
                    "caller_role": "specialist",
                    "plan_revision": 0,
                    "run_id": run_id,
                    "acknowledged": True,
                }
                base.update(overrides)
                return base

            # 1. Missing acknowledgment timestamp -> fail closed
            _set_deliveries([_mk_deliv(consumed_at=None, timestamp=None)])
            self.assertFalse(ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)["sync_verified"])

            # 2. Malformed acknowledgment timestamp -> fail closed
            _set_deliveries([_mk_deliv(consumed_at="not-a-timestamp", timestamp="not-a-timestamp")])
            self.assertFalse(ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)["sync_verified"])

            # 3. Acknowledgment strictly before contribution publication -> fail closed
            _set_deliveries([_mk_deliv(consumed_at=early_iso, timestamp=early_iso)])
            self.assertFalse(ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)["sync_verified"])

            # 4. Wrong invocation / stale plan revision / cross-run -> fail closed
            _set_deliveries([_mk_deliv(invocation_id="inv-wrong", consumed_by_invocation_id="inv-wrong")])
            self.assertFalse(ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)["sync_verified"])
            _set_deliveries([_mk_deliv(plan_revision=99)])
            self.assertFalse(ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)["sync_verified"])
            _set_deliveries([_mk_deliv(run_id="req-other-run")])
            self.assertFalse(ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)["sync_verified"])

            # 5. Unrelated later execution by same role (different invocation_id) must NOT validate earlier post-completion ack
            _set_deliveries([])
            mgr.get_relevant_context(
                "doc-eng", invocation_id="inv-c19-doc-1", record_delivery=True,
                run_id=run_id, caller_role="specialist", plan_revision=0,
            )
            ci.record_step_execution(
                run_id=run_id, step_id="step-2-doc", actual_role="doc-eng",
                invocation_id="inv-c19-doc-2-unrelated", attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            self.assertFalse(ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)["sync_verified"])

            # 6. Genuine active/reactivated execution on the same invocation_id -> PASS
            ci.record_step_execution(
                run_id=run_id, step_id="step-2-doc", actual_role="doc-eng",
                invocation_id="inv-c19-doc-1", attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True, workspace_root=ws,
            )
            v_ok = ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)
            self.assertTrue(v_ok["sync_verified"], v_ok)
            self.assertTrue(v_ok["orchestration_verified"], v_ok)
            self.assertTrue(v_ok["objective_fulfilled"], v_ok)

    def test_20_execution_attempt_active_interval_and_mandatory_fields(self) -> None:
        import datetime as _dt
        from lcs.sync.contract import ProjectContractManager

        ws = self._mk_ws()
        _write_skill(ws, "k8s-helper", "Designs Kubernetes cluster ingress and deployments.")
        _write_skill(ws, "doc-helper", "Authors concise operator documentation and runbooks.")
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            by_name = {c.name: c for c in ctx.inventory.list_all()}
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me(
                "Configure Kubernetes ingress and write operator runbook",
                workspace_root=ws,
                inputs={
                    "host_decision": {
                        "selected_capabilities": [
                            {"urn": by_name["k8s-helper"].urn, "step_id": "step-1-k8s", "role": "k8s-eng", "expected_deliverables": ["k8s.yaml"]},
                            {"urn": by_name["doc-helper"].urn, "step_id": "step-2-doc", "role": "doc-eng", "expected_deliverables": ["RUNBOOK.md"]},
                        ]
                    }
                },
            )
            run_id = plan["request_id"]
            for name, content in (("k8s.yaml", "kind: Ingress\n"), ("RUNBOOK.md", "# Runbook\n")):
                with open(os.path.join(ws, name), "w", encoding="utf-8") as fh:
                    fh.write(content)

            t0 = _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(seconds=1)
            iso = lambda s: (t0 + _dt.timedelta(seconds=s)).isoformat()

            # Inverted interval (started_at > completed_at) must be rejected
            bad_inv = ci.record_step_execution(
                run_id=run_id, step_id="step-1-k8s", actual_role="k8s-eng",
                invocation_id="inv-c20-k8s", instructions_supplied=True, instructions_applied=True,
                started_at=iso(20), completed_at=iso(10), workspace_root=ws,
            )
            self.assertEqual(bad_inv["status"], "EXECUTION_RECORD_REJECTED")

            ci.record_step_execution(
                run_id=run_id, step_id="step-1-k8s", actual_role="k8s-eng",
                invocation_id="inv-c20-k8s", instructions_supplied=True, instructions_applied=True,
                started_at=iso(0), completed_at=iso(30), workspace_root=ws,
            )
            # Attempt 1: [0, 30], Attempt 2 (reactivation): [60, 90]
            ci.record_step_execution(
                run_id=run_id, step_id="step-2-doc", actual_role="doc-eng",
                invocation_id="inv-c20-doc", instructions_supplied=True, instructions_applied=True,
                started_at=iso(0), completed_at=iso(30), workspace_root=ws,
            )
            ci.record_step_execution(
                run_id=run_id, step_id="step-2-doc", actual_role="doc-eng",
                invocation_id="inv-c20-doc", attempt_phase="adaptation", outcome="ADAPTED",
                instructions_supplied=True, instructions_applied=True,
                started_at=iso(60), completed_at=iso(90), workspace_root=ws,
            )
            ci.record_independent_review(
                run_id=run_id, reviewer_role="independent-reviewer", invocation_id="rev-c20",
                reviewed_files=["k8s.yaml", "RUNBOOK.md"], decision="APPROVE", workspace_root=ws,
            )

            mgr = ProjectContractManager(ws)
            base_contrib = {
                "contribution_id": "ctb-c20-1",
                "contributor_role": "k8s-eng",
                "invocation_id": "inv-c20-k8s",
                "kind": "evidence",
                "topic": "ingress_schema",
                "payload": {"path": "k8s.yaml"},
                "affects_components": ["RUNBOOK.md"],
                "target_roles": ["doc-eng"],
                "run_id": run_id,
                "plan_revision": 0,
                "contract_version": mgr.version,
                "timestamp": iso(20),
            }
            base_deliv = {
                "contribution_id": "ctb-c20-1",
                "role": "doc-eng",
                "invocation_id": "inv-c20-doc",
                "consumed_by_invocation_id": "inv-c20-doc",
                "step_id": "step-2-doc",
                "attempt_index": 2,
                "consumed_at": iso(75),
                "timestamp": iso(75),
                "delivery_state": "CONSUMED",
                "ack_provenance": "specialist_invocation",
                "caller_role": "specialist",
                "plan_revision": 0,
                "run_id": run_id,
                "acknowledged": True,
            }

            def _verify_with(c_over=None, d_over=None):
                c_obj = dict(base_contrib)
                d_obj = dict(base_deliv)
                if c_over:
                    c_obj.update(c_over)
                if d_over:
                    d_obj.update(d_over)
                mgr.contract["collective_board"] = {
                    "contributions": [c_obj],
                    "deliveries": [d_obj],
                    "replans": [],
                }
                mgr._save()
                return ci.verify_deliverables(run_id=run_id, expected_files=["k8s.yaml", "RUNBOOK.md"], workspace_root=ws)

            # Missing mandatory contribution fields -> fail closed
            self.assertFalse(_verify_with(c_over={"run_id": None})["sync_verified"])
            self.assertFalse(_verify_with(c_over={"plan_revision": None})["sync_verified"])
            self.assertFalse(_verify_with(c_over={"timestamp": None})["sync_verified"])
            # Missing mandatory delivery fields -> fail closed
            self.assertFalse(_verify_with(d_over={"run_id": None})["sync_verified"])
            self.assertFalse(_verify_with(d_over={"plan_revision": None})["sync_verified"])
            # Gap between attempt 1 [0,30] and attempt 2 [60,90] -> fail closed
            self.assertFalse(_verify_with(d_over={"consumed_at": iso(45), "timestamp": iso(45)})["sync_verified"])
            # Wrong step_id / attempt_index -> fail closed
            self.assertFalse(_verify_with(d_over={"step_id": "step-1-k8s"})["sync_verified"])
            self.assertFalse(_verify_with(d_over={"attempt_index": 1})["sync_verified"])
            # Valid inside attempt 2 [60,90] matching all identities -> PASS
            v_ok = _verify_with()
            self.assertTrue(v_ok["sync_verified"], v_ok)
            self.assertTrue(v_ok["objective_fulfilled"], v_ok)

    def test_21_substantive_non_software_requires_independent_review(self) -> None:
        ws = self._mk_ws()
        _write_skill(
            ws,
            "virtual-economy-designer",
            "Designs and balances virtual game economies, currency faucets, sinks, inflation controls, and progression pacing.",
        )
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me(
                "Balance a free-to-play RPG virtual economy with currency sources, sinks, inflation controls, and progression pacing",
                workspace_root=ws,
                inputs={"acquisition_policy": "offline"},
            )
            self.assertEqual(plan["status"], "PLAN_READY")
            self.assertTrue(plan["independent_review"]["required"], plan["independent_review"])
            run_id = plan["request_id"]
            st = plan["steps"][0]
            expected = plan["verification_criteria"]["expected_files"]
            self.assertTrue(expected)
            for ef in expected:
                with open(os.path.join(ws, ef), "w", encoding="utf-8") as fh:
                    fh.write("# Economy Balance v1\n")
            ci.record_step_execution(
                run_id=run_id, step_id=st["step_id"], actual_role=st["role"],
                invocation_id="inv-econ-21", instructions_supplied=True, instructions_applied=True,
                workspace_root=ws,
            )
            # Without independent review, file existence alone MUST NOT reach FULFILLED
            v_no_rev = ci.verify_deliverables(run_id=run_id, expected_files=expected, workspace_root=ws)
            self.assertFalse(v_no_rev["is_verified"], v_no_rev)
            self.assertFalse(v_no_rev["objective_fulfilled"], v_no_rev)

            # With independent review approval on current digest -> FULFILLED
            ci.record_independent_review(
                run_id=run_id, reviewer_role="independent-reviewer", invocation_id="rev-econ-21",
                reviewed_files=expected, decision="APPROVE", workspace_root=ws,
            )
            v_ok = ci.verify_deliverables(run_id=run_id, expected_files=expected, workspace_root=ws)
            self.assertTrue(v_ok["is_verified"], v_ok)
            self.assertTrue(v_ok["objective_fulfilled"], v_ok)

            # Mutating deliverable invalidates prior approval -> UNFULFILLED again
            for ef in expected:
                with open(os.path.join(ws, ef), "w", encoding="utf-8") as fh:
                    fh.write("# Economy Balance v2 mutated\n")
            v_stale = ci.verify_deliverables(run_id=run_id, expected_files=expected, workspace_root=ws)
            self.assertFalse(v_stale["is_verified"], v_stale)
            self.assertFalse(v_stale["objective_fulfilled"], v_stale)

    def test_22_autonomous_1n_shared_capability_distinct_responsibilities(self) -> None:
        ws = self._mk_ws()
        _write_skill(
            ws,
            "openapi-spec-guide",
            "Author, validate, and document OpenAPI REST API specifications and endpoint schemas.",
        )
        cfg = LCSConfig.resolve(root_override=os.path.join(ws, ".lcs"), workspace_root=ws)
        with LCSContext(config=cfg, auto_migrate=True) as ctx:
            ctx.inventory.refresh_discovery(adapters=ctx.adapter_registry.list_all())
            ci = CallMeInterface(ctx, environment="antigravity")
            plan = ci.plan_call_me(
                "Create OpenAPI REST API specification schemas and write documentation for the OpenAPI endpoints",
                workspace_root=ws,
                inputs={"acquisition_policy": "offline"},
            )
            self.assertEqual(plan["status"], "PLAN_READY", plan)
            comp = plan["composition"]
            self.assertEqual(comp["skill_count"], 1, comp)
            self.assertGreaterEqual(comp["team_size"], 2, comp)
            self.assertIn("1:N", comp["topologies"], comp)
            self.assertTrue(comp["requires_collective_sync"], comp)


if __name__ == "__main__":
    unittest.main()
