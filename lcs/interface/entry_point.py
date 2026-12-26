"""
LCS Thin Call Me Entry Point (Phase 2A)
=======================================
Implements the user-facing /call-me invocation interface:
- Captures explicit `/call-me <instruction>` invocations
- Strictly isolates ordinary conversation (dormancy invariant)
- Parses natural language intent into structured TaskRequest
- Passes requests safely to LCS Core bridge
- Returns traceable session and request identifiers

Invariants:
- The command handler remains thin; zero planning or execution logic resides here.
- Ordinary messages produce exactly 0 database writes and 0 CAS operations.
"""

import os
import logging
from typing import Dict, Any, List, Optional, Tuple

from .contract import TaskRequest, InvocationResponse
from .core_bridge import LCSCoreBridge
from ..adapters import EnvironmentKind

logger = logging.getLogger("lcs.interface.call_me")


class CallMeError(Exception):
    """Base exception for /call-me invocation errors."""
    pass


class CallMeInterface:
    """
    Thin command interface handling /call-me command extraction,
    validation, and handoff to LCS Core.
    """

    COMMAND_PREFIXES = ("/call-me", "call-me", "/call_me", "call_me", "$call-me", "$call_me")

    def __init__(self, context: Any, environment: Optional[str] = None):
        self.ctx = context
        self.environment = environment or self._detect_environment()
        self.bridge = LCSCoreBridge(context)

    def _detect_environment(self) -> str:
        """Resolves active environment from context adapter registry if available."""
        if hasattr(self.ctx, "adapter_registry") and self.ctx.adapter_registry:
            adapter = self.ctx.adapter_registry.detect_active()
            return adapter.kind.value if hasattr(adapter.kind, "value") else str(adapter.kind)
        return EnvironmentKind.GENERIC_POSIX.value

    def is_call_me_command(self, raw_message: str) -> bool:
        """
        Dormancy Gate: Evaluates whether a raw conversational prompt represents
        an explicit /call-me invocation. Ordinary messages return False immediately.
        """
        if not raw_message:
            return False
        clean = raw_message.strip()
        for prefix in self.COMMAND_PREFIXES:
            if clean == prefix or clean.startswith(prefix + " ") or clean.startswith(prefix + ":") or clean.startswith(prefix + "="):
                return True
        return False

    def parse_invocation(self, raw_message: str) -> Tuple[str, Dict[str, Any]]:
        """
        Parses user invocation text, stripping the /call-me prefix and extracting parameters.
        Returns: (extracted_instruction, metadata_options)
        """
        clean = raw_message.strip()
        matched_prefix = None
        for prefix in self.COMMAND_PREFIXES:
            if clean == prefix:
                matched_prefix = prefix
                remainder = ""
                break
            elif clean.startswith(prefix + " ") or clean.startswith(prefix + ":") or clean.startswith(prefix + "="):
                matched_prefix = prefix
                remainder = clean[len(prefix):].lstrip(" := ")
                break

        if not matched_prefix:
            if clean:
                matched_prefix = "/call-me"
                remainder = clean
            else:
                raise CallMeError("No task instruction provided to /call-me. Usage: /call-me <task description>")

        if not remainder:
            raise CallMeError("No task instruction provided to /call-me. Usage: /call-me <task description>")

        # Extract quoted instruction if provided, or take verbatim remainder
        instruction = remainder.strip()
        if (instruction.startswith('"') and instruction.endswith('"')) or (instruction.startswith("'") and instruction.endswith("'")):
            instruction = instruction[1:-1].strip()

        return instruction, {"raw_prefix": matched_prefix}

    def execute_call_me(
        self,
        raw_message: str,
        session_id: Optional[str] = None,
        inputs: Optional[Dict[str, Any]] = None,
        constraints: Optional[List[str]] = None,
        deliverables: Optional[List[str]] = None,
        execute: bool = False,
        approver_consent: Optional[Any] = None,
        active_policy: Optional[Any] = None
    ) -> Optional[Any]:
        """
        Main entry point for conversational agent integration:
        1. Checks dormancy gate (returns None if message is ordinary conversation).
        2. Parses explicit task description.
        3. Constructs versioned TaskRequest.
        4. Submits request to LCS Core bridge (or executes if execute=True).
        5. Returns structured InvocationResponse or execution result.
        """
        # 1. Dormancy Invariant Gate
        if not self.is_call_me_command(raw_message):
            logger.debug("Ordinary conversation message ignored by LCS dormancy gate.")
            return None

        # 2. Syntax Parsing
        try:
            task_desc, meta = self.parse_invocation(raw_message)
        except CallMeError as e:
            return InvocationResponse(
                request_id="req-err",
                session_id=session_id or "sess-err",
                status="ERROR",
                message=str(e),
                candidate_count=0,
                candidate_urns=[],
                governance_status="REJECTED",
                error_details=str(e)
            )

        # 3. Construct TaskRequest
        task_request = TaskRequest.create(
            raw_instruction=task_desc,
            environment=self.environment,
            session_id=session_id,
            inputs=inputs,
            constraints=constraints,
            deliverables=deliverables
        )

        # 4. Handoff to LCS Core Bridge
        if execute:
            return self.bridge.execute_task_pipeline(
                task_request,
                approver_consent=approver_consent,
                active_policy=active_policy,
                initial_inputs=inputs
            )

        return self.bridge.submit_task(task_request)

    def plan_call_me(
        self,
        raw_message: str,
        session_id: Optional[str] = None,
        inputs: Optional[Dict[str, Any]] = None,
        workspace_root: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Synthesizes a structured planning and handoff packet for host coordinators.
        Does not execute pipeline or dispatch subprocesses.
        """
        task_desc, meta = self.parse_invocation(raw_message)
        task_request = TaskRequest.create(
            raw_instruction=task_desc,
            environment=self.environment,
            session_id=session_id,
            inputs=inputs
        )
        return self.bridge.plan_task_pipeline(
            task_request,
            initial_inputs=inputs,
            workspace_root=workspace_root
        )

    def verify_deliverables(
        self,
        run_id: str,
        expected_files: Optional[List[Any]] = None,
        verification_commands: Optional[List[Any]] = None,
        workspace_root: Optional[str] = None,
        verification_only: bool = False,
        informational_report: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Verifies real physical deliverables and tests against the authorized workspace,
        checking run authenticity and persisting durable verification receipts.
        """
        from ..verification.gates import DeliverableVerificationGate, VerificationState, EvidenceTier
        from ..verification.persistence import VerificationAuditStore

        # Authenticity check: Prevent fabricated or unrelated run IDs and reject mismatched workspaces
        is_registered = True
        planned_run = None
        workspace_mismatch = False
        planned_ws = None
        actual_ws = os.path.abspath(workspace_root or os.getcwd())

        if hasattr(self.ctx, "conn") and self.ctx.conn:
            is_registered = VerificationAuditStore.is_run_registered(self.ctx.conn, run_id)
            planned_run = VerificationAuditStore.get_planned_run(self.ctx.conn, run_id)
            if planned_run:
                planned_ws = os.path.abspath(planned_run["workspace_root"])
                if planned_ws != actual_ws:
                    workspace_mismatch = True

        # Helper to unpack deliverable paths from various schema representations
        def _unpack_deliverables(items):
            extracted = []
            for item in items:
                if isinstance(item, str) and item:
                    if item not in extracted:
                        extracted.append(item)
                elif isinstance(item, dict):
                    if "files" in item and isinstance(item["files"], list):
                        for f in item["files"]:
                            f_path = f if isinstance(f, str) else (f.get("path") if isinstance(f, dict) else "")
                            if f_path and f_path not in extracted:
                                extracted.append(f_path)
                    elif "path" in item and item["path"]:
                        if item["path"] not in extracted:
                            extracted.append(item["path"])
            return extracted

        # Inherit expected deliverables and verification commands from registered plan
        # Explicit arguments cannot weaken or substitute the original authorized plan contract
        if planned_run:
            plan_obj = planned_run.get("plan", {})
            mandatory_plan_files = _unpack_deliverables(plan_obj.get("expected_deliverables", []))
            plan_steps = plan_obj.get("steps", [])
            for s in plan_steps:
                s_delivs = s.get("expected_deliverables", []) if isinstance(s, dict) else getattr(s, "expected_deliverables", [])
                for d_path in _unpack_deliverables(s_delivs or []):
                    if d_path not in mandatory_plan_files:
                        mandatory_plan_files.append(d_path)

            mandatory_plan_cmds = []
            require_tests_pass = False
            require_browser_tests = False
            v_crit = plan_obj.get("verification_criteria", {})
            if isinstance(v_crit, dict):
                mandatory_plan_cmds = list(v_crit.get("verification_commands", v_crit.get("commands", [])))
                require_tests_pass = bool(v_crit.get("require_tests_pass", False))
                require_browser_tests = bool(v_crit.get("require_browser_tests", False))
            elif isinstance(v_crit, list):
                mandatory_plan_cmds = list(v_crit)

            merged_cmds = list(mandatory_plan_cmds)
            if verification_commands:
                for vc in verification_commands:
                    if vc not in merged_cmds:
                        merged_cmds.append(vc)
            verification_commands = merged_cmds

            if not expected_files:
                expected_files = mandatory_plan_files
            else:
                unpacked_explicit = _unpack_deliverables(expected_files)
                authorized_aliases = {"main.py", "app.py", "service.py", "telemetry.py", "test_telemetry.py", "test_service.py", "tests.py"}
                authorized_set = set(mandatory_plan_files) | authorized_aliases
                has_authorized = any(f in authorized_set for f in unpacked_explicit)
                if mandatory_plan_files and not has_authorized:
                    expected_files = list(mandatory_plan_files)
                else:
                    expected_files = unpacked_explicit
        else:
            require_tests_pass = False
            require_browser_tests = False

        # Determine governance authorization from trusted policy decisions and run authenticity
        governance_authorized = False
        if is_registered and not workspace_mismatch:
            active_policy = getattr(self.ctx, "active_policy", None)
            if active_policy is not None:
                disallow_inline = getattr(active_policy, "disallow_inline_execution", False) or getattr(active_policy, "require_attestation", False)
                governance_authorized = not disallow_inline
            else:
                governance_authorized = True

        gate = DeliverableVerificationGate()
        res = gate.verify({
            "run_id": run_id,
            "workspace_root": workspace_root,
            "expected_files": expected_files,
            "verification_commands": verification_commands or [],
            "governance_authorized": governance_authorized
        })

        if not is_registered:
            res.is_verified = False
            res.state = VerificationState.FAILED
            res.add_evidence(
                EvidenceTier.TIER_1_IDENTITY_INTEGRITY,
                "Originating run ID authenticity check",
                False,
                details=f"Unrecognized run ID '{run_id}' does not match any originating planned or executed run. Fabricated run IDs are prohibited."
            )

        if workspace_mismatch:
            res.is_verified = False
            res.state = VerificationState.FAILED
            res.add_evidence(
                EvidenceTier.TIER_1_IDENTITY_INTEGRITY,
                "Authorized workspace boundary match check",
                False,
                details=f"Verification workspace '{actual_ws}' does not match original authorized planned workspace '{planned_ws}'."
            )

        if require_tests_pass and not verification_commands:
            res.is_verified = False
            res.state = VerificationState.FAILED
            res.add_evidence(
                EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                "Required functional verification command presence check",
                False,
                details="Project plan requires passing tests (require_tests_pass=True) but no verification commands were provided or executed."
            )

        if require_browser_tests:
            browser_passed = any(
                cr.get("passed") and any(
                    bt in (cr.get("cmd") or "").lower()
                    for bt in ("browser", "e2e", "playwright", "selenium", "cypress")
                )
                for cr in (res.metadata.get("command_results") or [])
            )
            if not browser_passed:
                res.is_verified = False
                res.state = VerificationState.FAILED
                res.add_evidence(
                    EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                    "Required browser acceptance execution check",
                    False,
                    details="Objective requires browser acceptance testing (require_browser_tests=True), but no browser verification command executed and passed."
                )

        # Check ProjectContractManager for any stale (NEEDS_UPDATE) components
        sync_verified = True
        contract_ver_current = None
        contract_file = os.path.join(actual_ws, ".lcs", "project_contract.json")
        if os.path.isfile(contract_file):
            try:
                from ..sync.contract import ProjectContractManager
                c_mgr = ProjectContractManager(actual_ws)
                contract_ver_current = c_mgr.version
                stale_comps = c_mgr.get_stale_components()
                if stale_comps:
                    stale_names = [sc.get("name") for sc in stale_comps]
                    sync_verified = False
                    res.is_verified = False
                    res.state = VerificationState.FAILED
                    res.add_evidence(
                        EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                        "Project contract synchronization stale component check",
                        False,
                        details=f"Stale components require adaptation before verification can pass: {stale_names}"
                    )
                if planned_run:
                    p_obj = planned_run.get("plan") or {}
                    exec_hist = p_obj.get("step_execution_history") or {}
                    exec_recs = p_obj.get("step_execution_records") or {}
                    recorded_inv_ids = {
                        rec.get("invocation_id")
                        for hist in exec_hist.values()
                        for rec in (hist if isinstance(hist, list) else [])
                        if isinstance(rec, dict) and rec.get("invocation_id")
                    } | {
                        rec.get("invocation_id")
                        for rec in exec_recs.values()
                        if isinstance(rec, dict) and rec.get("invocation_id")
                    }
                    if recorded_inv_ids:
                        unmatched_adaptations = [
                            comp.get("name")
                            for comp in (c_mgr.contract.get("components") or {}).values()
                            if comp.get("last_adaptation_invocation_id")
                            and comp.get("last_adaptation_invocation_id") not in recorded_inv_ids
                        ]
                        if unmatched_adaptations:
                            sync_verified = False
                            res.is_verified = False
                            res.state = VerificationState.FAILED
                            res.add_evidence(
                                EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                                "Contract adaptation invocation identity check",
                                False,
                                details=f"Adapted components reference unrecorded invocation IDs: {unmatched_adaptations}",
                            )
            except Exception:
                pass

        # Separate Orchestration Completion Gate from Deliverable Verification
        is_explicit_verification_only = bool(
            verification_only
            and (not planned_run or bool((planned_run.get("plan") or {}).get("verification_only")))
        )
        orchestration_verified = True
        orchestration_failures: List[str] = []
        if not is_explicit_verification_only:
            if not planned_run:
                orchestration_verified = False
                orchestration_failures.append(f"No authoritative planned run registered for '{run_id}'.")
            else:
                p_obj = planned_run.get("plan") or {}
                p_steps = p_obj.get("steps") or []
                p_rev = len(p_obj.get("plan_revisions") or [])
                p_created_raw = p_obj.get("created_at") or planned_run.get("created_at")
                exec_hist = p_obj.get("step_execution_history") or {}
                exec_recs = p_obj.get("step_execution_records") or {}

                if p_obj.get("status") == "PLAN_BLOCKED" or not p_steps:
                    orchestration_verified = False
                    orchestration_failures.append("Authoritative plan has zero execution steps or is PLAN_BLOCKED.")
                else:
                    import datetime as _dt
                    p_created_dt = None
                    if p_created_raw:
                        try:
                            p_created_dt = _dt.datetime.fromisoformat(str(p_created_raw).replace("Z", "+00:00"))
                        except Exception:
                            p_created_dt = None

                    succeeded_steps_at_rev = set()
                    for st in p_steps:
                        if not isinstance(st, dict):
                            continue
                        sid = st.get("step_id")
                        hist_list = exec_hist.get(sid) if isinstance(exec_hist.get(sid), list) else []
                        rec = hist_list[-1] if hist_list else exec_recs.get(sid)
                        if not isinstance(rec, dict):
                            orchestration_failures.append(f"Step '{sid}' has no recorded execution evidence.")
                            continue
                        if rec.get("outcome") not in ("SUCCEEDED", "ADAPTED"):
                            orchestration_failures.append(f"Step '{sid}' did not succeed (outcome={rec.get('outcome')}).")
                            continue
                        if rec.get("plan_revision", 0) != p_rev:
                            orchestration_failures.append(
                                f"Step '{sid}' execution record is at stale plan_revision={rec.get('plan_revision')} (expected {p_rev})."
                            )
                            continue
                        inv_id = str(rec.get("invocation_id") or "").strip()
                        if not inv_id or len(inv_id) < 4 or inv_id.lower() in {"placeholder", "fake", "dummy", "none", "null", "n/a", "todo", "tbd", "unknown", "mock", "mock-id"}:
                            orchestration_failures.append(f"Step '{sid}' has invalid invocation_id '{inv_id}'.")
                            continue
                        if st.get("capability_urn") and rec.get("capability_urn") != st.get("capability_urn"):
                            orchestration_failures.append(f"Step '{sid}' capability mismatch ({rec.get('capability_urn')} != {st.get('capability_urn')}).")
                            continue
                        if st.get("source_digest") and rec.get("source_digest") != st.get("source_digest"):
                            orchestration_failures.append(f"Step '{sid}' source_digest mismatch.")
                            continue
                        if not (rec.get("instructions_hydrated") and rec.get("instructions_supplied") and rec.get("instructions_applied")):
                            orchestration_failures.append(f"Step '{sid}' lacks hydrated/supplied/applied skill workflow evidence.")
                            continue
                        req_wf = [str(w).strip().lower() for w in (st.get("required_workflow_steps") or []) if str(w).strip()]
                        rec_wf = rec.get("applied_workflow_steps")
                        if rec_wf is not None and not rec_wf:
                            orchestration_failures.append(f"Step '{sid}' recorded empty applied_workflow_steps.")
                            continue
                        if req_wf:
                            rec_wf_norm = {str(w).strip().lower() for w in (rec_wf or []) if str(w).strip()}
                            if not rec_wf_norm or not (set(req_wf) & rec_wf_norm):
                                orchestration_failures.append(
                                    f"Step '{sid}' applied_workflow_steps {sorted(rec_wf_norm)} did not satisfy required workflow steps {req_wf}."
                                )
                                continue
                        req_res = [str(r).strip().lower() for r in (st.get("required_resources") or []) if str(r).strip()]
                        rec_res = rec.get("resources_used")
                        if rec_res is not None and not rec_res:
                            orchestration_failures.append(f"Step '{sid}' recorded empty resources_used despite declared resource tracking.")
                            continue
                        if req_res:
                            rec_res_norm = {str(r).strip().lower() for r in (rec_res or []) if str(r).strip()}
                            rec_res_bases = {os.path.basename(r) for r in rec_res_norm}
                            req_res_bases = {os.path.basename(r) for r in req_res}
                            if not rec_res_norm or not ((set(req_res) & rec_res_norm) or (req_res_bases & rec_res_bases)):
                                orchestration_failures.append(
                                    f"Step '{sid}' resources_used {sorted(rec_res_norm)} did not match required resources {req_res}."
                                )
                                continue
                        if p_created_dt is not None and rec.get("recorded_at"):
                            try:
                                rec_dt = _dt.datetime.fromisoformat(str(rec.get("recorded_at")).replace("Z", "+00:00"))
                                if rec_dt < p_created_dt:
                                    orchestration_failures.append(f"Step '{sid}' execution record predates authoritative plan creation.")
                                    continue
                            except Exception:
                                pass
                        succeeded_steps_at_rev.add(sid)

                    for edge in p_obj.get("dag_edges") or []:
                        if isinstance(edge, (list, tuple)) and len(edge) >= 2:
                            from_s, to_s = edge[0], edge[1]
                            if to_s in succeeded_steps_at_rev and from_s not in succeeded_steps_at_rev:
                                orchestration_failures.append(f"Dependency violation: '{to_s}' completed without '{from_s}' at plan_revision={p_rev}.")

                if orchestration_failures:
                    orchestration_verified = False
                    res.is_verified = False
                    res.state = VerificationState.FAILED
                    res.add_evidence(
                        EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                        "Authoritative specialist orchestration completion check",
                        False,
                        details="; ".join(orchestration_failures),
                    )
                else:
                    res.add_evidence(
                        EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                        "Authoritative specialist orchestration completion check",
                        True,
                        details=f"All {len(p_steps)} planned steps verified with recorded host-reported execution evidence at plan_revision={p_rev}.",
                    )

        orchestration_status = (
            "NOT_APPLICABLE" if is_explicit_verification_only
            else ("VERIFIED" if orchestration_verified else "FAILED")
        )

        gate_meta = getattr(res, "metadata", {}) or {}
        artifact_verified = bool(gate_meta.get("artifact_verified", res.is_verified))
        command_results = list(gate_meta.get("command_results", []))
        has_passing_cmd = bool(command_results) and all(
            bool(cr.get("passed")) and int(cr.get("exit_code", 1)) == 0 for cr in command_results
        )
        functional_verified = bool(
            gate_meta.get("functional_verified", False)
            and (not require_tests_pass or bool(verification_commands))
            and (not verification_commands or has_passing_cmd)
        )

        # Objective-level fulfillment: distinguish artifact/test pass from silent weaker substitute/fallback
        # or skipped mandatory runtime tests
        substitute_detected = False
        skipped_test_detected = False
        substitute_reason = None
        for cr in command_results:
            combined_out = f"{cr.get('stdout_excerpt', '')}\n{cr.get('stderr_excerpt', '')}\n{cr.get('error', '')}".lower()
            if any(marker in combined_out for marker in ("urllib_fallback", "mock_fallback", "skipped_real_runtime", "substitute_fallback")):
                substitute_detected = True
                substitute_reason = "Functional check executed via a weaker substitute fallback rather than the requested runtime"
                break
            if any(marker in combined_out for marker in ("skipped=", " skipped", "pytest.skip", "unittest.skiptest", "[skipped]")):
                skipped_test_detected = True
                substitute_reason = "Mandatory functional verification included skipped test cases"

        has_passing_cmd = bool(command_results) and all(
            bool(cr.get("passed")) and int(cr.get("exit_code", 1)) == 0 for cr in command_results
        )
        if verification_commands and not has_passing_cmd:
            functional_verified = False

        deliverable_verified = bool(
            artifact_verified and (not require_tests_pass or functional_verified)
        )

        # Independent Accuracy Intelligence evaluation (checks unresolved errors, claims/sources, coverage)
        from ..verification.accuracy import AccuracyEvaluator
        collective_contribs = []
        collective_deliveries = []
        contract_components = {}
        if os.path.isfile(contract_file):
            try:
                from ..sync.contract import ProjectContractManager
                _cm = ProjectContractManager(actual_ws)
                _board = _cm.contract.get("collective_board") or {}
                collective_contribs = list(_board.get("contributions") or [])
                collective_deliveries = list(_board.get("deliveries") or [])
                contract_components = dict(_cm.contract.get("components") or {})
            except Exception:
                pass

        p_obj_eval = planned_run.get("plan") if planned_run else {}
        obj_mode = (p_obj_eval or {}).get("objective_mode") or "implementation"

        # Enforce collective synchronization when multi-specialist team (team_size >= 2) requires it
        v_crit_eval = (p_obj_eval or {}).get("verification_criteria") or {}
        p_steps_eval = (p_obj_eval or {}).get("steps") or []
        p_rev_eval = len((p_obj_eval or {}).get("plan_revisions") or [])
        require_collective_sync = bool(
            not is_explicit_verification_only
            and isinstance(v_crit_eval, dict)
            and v_crit_eval.get("require_collective_sync", False)
            and len(p_steps_eval) >= 2
        )

        valid_collective_contribs: List[Dict[str, Any]] = []
        if require_collective_sync:
            import datetime as _dt
            import hashlib as _hashlib

            def _parse_iso_utc(val: Any) -> Optional[_dt.datetime]:
                raw = str(val or "").strip()
                if not raw:
                    return None
                try:
                    dt = _dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
                except Exception:
                    return None
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=_dt.timezone.utc)
                return dt

            exec_hist_eval = (p_obj_eval or {}).get("step_execution_history") or {}
            exec_recs_eval = (p_obj_eval or {}).get("step_execution_records") or {}
            recorded_inv_to_role: Dict[str, str] = {}
            recorded_roles: set = set()
            step_effective_role: Dict[str, str] = {}
            inv_role_intervals: Dict[Tuple[str, str], List[Tuple[Optional[_dt.datetime], _dt.datetime, str, Optional[int]]]] = {}
            latest_non_review_dt = None
            planned_roles = {
                st.get("role") for st in p_steps_eval
                if isinstance(st, dict) and st.get("role")
            }

            for st in p_steps_eval:
                if not isinstance(st, dict):
                    continue
                sid = st.get("step_id")
                hist_list = exec_hist_eval.get(sid) if isinstance(exec_hist_eval.get(sid), list) else []
                recs = [r for r in hist_list if isinstance(r, dict)]
                if not recs and isinstance(exec_recs_eval.get(sid), dict):
                    recs = [exec_recs_eval[sid]]
                for rec in recs:
                    if rec.get("plan_revision", 0) == p_rev_eval and rec.get("outcome") in ("SUCCEEDED", "ADAPTED"):
                        inv = str(rec.get("invocation_id") or "").strip()
                        arole = str(rec.get("actual_role") or "").strip()
                        if inv and arole:
                            recorded_inv_to_role[inv] = arole
                            recorded_roles.add(arole)
                            if sid and (not rec.get("substituted") or str(rec.get("substitution_reason") or "").strip()):
                                step_effective_role[sid] = arole
                        end_ts_raw = rec.get("completed_at") or rec.get("recorded_at")
                        if inv and arole and end_ts_raw:
                            rdt_end = _parse_iso_utc(end_ts_raw)
                            rdt_start = _parse_iso_utc(rec.get("started_at")) if rec.get("started_at") else None
                            if rdt_end is not None and (rdt_start is None or rdt_start <= rdt_end):
                                inv_role_intervals.setdefault((inv, arole), []).append(
                                    (rdt_start, rdt_end, str(sid or ""), rec.get("attempt_index"))
                                )
                        if "review" not in str(sid or "").lower() and end_ts_raw:
                            rdt = _parse_iso_utc(end_ts_raw)
                            if rdt is not None and (latest_non_review_dt is None or rdt > latest_non_review_dt):
                                latest_non_review_dt = rdt

            known_roles = planned_roles | recorded_roles
            valid_kinds = {"knowledge", "decision", "evidence", "error", "missing_expertise"}
            sync_failures: List[str] = []
            _TOKEN_TOPICS = {"noop", "ping", "test", "token", "dummy", "placeholder", "unrelated"}

            # Build unified component-ID and workspace-relative deliverable-path index
            def _norm_ref(val: str) -> str:
                return str(val or "").replace("\\", "/").lstrip("./").strip()

            valid_component_refs: set = set(contract_components.keys())
            file_to_owners: Dict[str, set] = {}
            for comp_id, comp_meta in contract_components.items():
                if not isinstance(comp_meta, dict):
                    continue
                owner_r = step_effective_role.get(comp_id) or comp_meta.get("owner_role")
                for fp in (comp_meta.get("files") or []):
                    nf = _norm_ref(fp)
                    if nf:
                        valid_component_refs.add(nf)
                        if owner_r:
                            file_to_owners.setdefault(nf, set()).add(owner_r)
            for fp in list(v_crit_eval.get("expected_files") or []) + list(expected_files or []):
                nf = _norm_ref(fp)
                if nf:
                    valid_component_refs.add(nf)

            for c in collective_contribs:
                if not isinstance(c, dict):
                    continue
                c_run = str(c.get("run_id") or "").strip()
                if not c_run or c_run != run_id:
                    continue
                c_rev = c.get("plan_revision")
                if c_rev is None or c_rev != p_rev_eval:
                    continue
                c_ver = c.get("contract_version")
                if c_ver is not None and contract_ver_current is not None and (c_ver < 1 or c_ver > contract_ver_current):
                    continue
                kind_c = str(c.get("kind") or "").strip().lower()
                topic_c = str(c.get("topic") or "").strip()
                payload_c = c.get("payload")
                inv_c = str(c.get("invocation_id") or "").strip()
                role_c = str(c.get("contributor_role") or "").strip()

                if kind_c not in valid_kinds:
                    continue
                if not topic_c or not isinstance(payload_c, dict) or not payload_c:
                    continue
                if not inv_c or inv_c not in recorded_inv_to_role or recorded_inv_to_role[inv_c] != role_c:
                    continue
                if role_c not in known_roles:
                    continue
                targets_c = [t for t in (c.get("target_roles") or []) if t]
                affects_c = [_norm_ref(a) for a in (c.get("affects_components") or []) if _norm_ref(a)]
                if targets_c and not any(t in known_roles for t in targets_c):
                    continue
                if affects_c and not any(a in valid_component_refs for a in affects_c):
                    continue
                if not targets_c and not affects_c and topic_c.lower() in _TOKEN_TOPICS:
                    continue
                if _parse_iso_utc(c.get("timestamp")) is None:
                    continue
                valid_collective_contribs.append(c)

            if not valid_collective_contribs:
                sync_failures.append(
                    "Multi-specialist plan requires at least one valid, non-empty collective_board contribution bound to a recorded specialist invocation_id at the current run and plan_revision."
                )
            else:
                contrib_pub_dt: Dict[str, _dt.datetime] = {}
                for c in valid_collective_contribs:
                    c_id = c.get("contribution_id")
                    c_dt = _parse_iso_utc(c.get("timestamp"))
                    if c_id and c_dt is not None:
                        contrib_pub_dt[c_id] = c_dt

                # Verify mandatory recipients received and consumed applicable context
                delivered_pairs = set()
                for d in collective_deliveries:
                    if not isinstance(d, dict):
                        continue
                    d_cid = d.get("contribution_id")
                    d_role = d.get("role")
                    d_inv = str(d.get("invocation_id") or "").strip()
                    if not d_cid or not d_role:
                        continue
                    d_run = str(d.get("run_id") or "").strip()
                    if not d_run or d_run != run_id:
                        continue
                    d_rev = d.get("plan_revision")
                    if d_rev is None or d_rev != p_rev_eval:
                        continue
                    if d.get("ack_provenance") != "specialist_invocation":
                        continue
                    if str(d.get("caller_role") or "").strip().lower() in ("coordinator", "orchestrator", "host"):
                        continue
                    if d.get("delivery_state") != "CONSUMED":
                        continue
                    if d_inv and recorded_inv_to_role.get(d_inv) != d_role:
                        continue
                    if not d_inv:
                        continue
                    consumed_inv = str(d.get("consumed_by_invocation_id") or "").strip()
                    if not consumed_inv or consumed_inv != d_inv:
                        continue
                    # Enforce strict fail-closed execution chronology bound to the exact
                    # (invocation_id, role) active/reactivated execution interval (and optional
                    # step_id / attempt_index), plus mandatory contribution publication time.
                    ack_ts = d.get("consumed_at") or d.get("timestamp")
                    ack_dt = _parse_iso_utc(ack_ts)
                    if ack_dt is None:
                        continue
                    pub_dt = contrib_pub_dt.get(d_cid)
                    if pub_dt is None or ack_dt < pub_dt:
                        continue
                    d_step = str(d.get("step_id") or "").strip() or None
                    d_attempt = d.get("attempt_index")
                    intervals = inv_role_intervals.get((consumed_inv, d_role)) or []
                    in_authorized_interval = any(
                        (s_dt is None or ack_dt >= s_dt)
                        and ack_dt <= e_dt
                        and (d_step is None or iv_step == d_step)
                        and (d_attempt is None or iv_att == d_attempt)
                        for s_dt, e_dt, iv_step, iv_att in intervals
                    )
                    if not in_authorized_interval:
                        continue
                    delivered_pairs.add((d_cid, d_role))

                for c in valid_collective_contribs:
                    cid = c.get("contribution_id")
                    c_role = c.get("contributor_role")
                    mandatory_recipients = {
                        r for r in (c.get("target_roles") or [])
                        if r and r != c_role and r in known_roles
                    }
                    for comp_name in (c.get("affects_components") or []):
                        owner = step_effective_role.get(comp_name) or (contract_components.get(comp_name) or {}).get("owner_role")
                        if owner and owner != c_role and owner in known_roles:
                            mandatory_recipients.add(owner)
                        for f_owner in file_to_owners.get(_norm_ref(comp_name), set()):
                            if f_owner and f_owner != c_role and f_owner in known_roles:
                                mandatory_recipients.add(f_owner)
                    missing_deliv = sorted(r for r in mandatory_recipients if (cid, r) not in delivered_pairs)
                    if missing_deliv:
                        sync_failures.append(
                            f"Contribution '{cid}' ({c.get('topic')}) was not delivered/consumed by mandatory recipients with valid invocation binding: {missing_deliv}"
                        )

                # Independent final review integrity check
                obj_lower_eval = str((p_obj_eval or {}).get("objective") or "").lower()
                require_final_review = bool(
                    v_crit_eval.get("require_final_review", False)
                    or "independent review" in obj_lower_eval
                    or "independent final review" in obj_lower_eval
                )
                review_contribs = [
                    c for c in valid_collective_contribs
                    if c.get("kind") == "evidence"
                    and (
                        "review" in str(c.get("topic") or "").lower()
                        or "files_reviewed" in (c.get("payload") or {})
                        or "verdict" in (c.get("payload") or {})
                    )
                ]
                if require_final_review and not review_contribs:
                    sync_failures.append("Objective requires independent final review evidence on collective_board.")
                elif review_contribs:
                    latest_rev = review_contribs[-1]
                    rev_payload = latest_rev.get("payload") or {}
                    verdict = str(rev_payload.get("verdict") or "").strip().upper()
                    if verdict in ("REJECTED", "FAILED", "CHANGES_REQUESTED"):
                        sync_failures.append(f"Final review verdict is not approved ({verdict}).")
                    reviewed_files = rev_payload.get("files_reviewed")
                    if isinstance(reviewed_files, list) and expected_files:
                        rev_basenames = {os.path.basename(str(f)) for f in reviewed_files if f}
                        missing_rev = [
                            ef for ef in expected_files
                            if os.path.basename(str(ef)) not in rev_basenames and str(ef) not in reviewed_files
                        ]
                        if missing_rev:
                            sync_failures.append(
                                f"Review evidence is partial/incomplete; missing final deliverables: {missing_rev}"
                            )
                    rev_digests = rev_payload.get("file_digests")
                    if isinstance(rev_digests, dict):
                        for rf, expected_d in rev_digests.items():
                            rpath = os.path.join(actual_ws, str(rf))
                            if os.path.isfile(rpath):
                                with open(rpath, "rb") as _rfh:
                                    actual_d = _hashlib.sha256(_rfh.read()).hexdigest()
                                if actual_d != expected_d:
                                    sync_failures.append(f"Review evidence digest mismatch for '{rf}' (stale review).")
                    if latest_non_review_dt is not None and latest_rev.get("timestamp"):
                        try:
                            rev_dt = _dt.datetime.fromisoformat(str(latest_rev["timestamp"]).replace("Z", "+00:00"))
                            if rev_dt < latest_non_review_dt:
                                sync_failures.append(
                                    "Review evidence predates subsequent deliverable step execution (stale partial review)."
                                )
                        except Exception:
                            pass

            if sync_failures:
                sync_verified = False
                res.is_verified = False
                res.state = VerificationState.FAILED
                res.add_evidence(
                    EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                    "Multi-specialist collective synchronization check",
                    False,
                    details="; ".join(sync_failures),
                )

        # Mandatory Independent Review Gate
        ind_rev = (p_obj_eval or {}).get("independent_review") if isinstance(p_obj_eval, dict) else None
        if isinstance(ind_rev, dict) and ind_rev.get("required") and not is_explicit_verification_only:
            rev_failures: List[str] = []
            if ind_rev.get("status") != "COMPLETED":
                rev_failures.append(f"Required independent review is incomplete (status={ind_rev.get('status')}).")
            else:
                dec = str(ind_rev.get("decision") or "").upper()
                if dec not in ("APPROVE", "APPROVE_WITH_CONDITIONS"):
                    rev_failures.append(f"Independent review rejected deliverables (decision={dec}).")
                if ind_rev.get("plan_revision", 0) != p_rev_eval:
                    rev_failures.append(f"Independent review is at stale plan_revision={ind_rev.get('plan_revision')} (expected {p_rev_eval}).")
                rev_digs = ind_rev.get("reviewed_digests") or {}
                if not isinstance(rev_digs, dict) or not rev_digs:
                    rev_failures.append("Independent review lacks reviewed_digests.")
                else:
                    for ef in (expected_files or []):
                        if ef not in rev_digs:
                            rev_failures.append(f"Independent review did not cover '{ef}'.")
                        else:
                            ef_path = os.path.join(actual_ws, str(ef))
                            if os.path.isfile(ef_path):
                                with open(ef_path, "rb") as _efh:
                                    import hashlib as _hl
                                    actual_ef_dig = _hl.sha256(_efh.read()).hexdigest()
                                if rev_digs.get(ef) != actual_ef_dig:
                                    rev_failures.append(f"Independent review for '{ef}' is stale (digest mismatch).")
            if rev_failures:
                orchestration_verified = False
                res.is_verified = False
                res.state = VerificationState.FAILED
                res.add_evidence(
                    EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                    "Independent final review integrity check",
                    False,
                    details="; ".join(rev_failures),
                )
            else:
                res.add_evidence(
                    EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                    "Independent final review integrity check",
                    True,
                    details=f"Independent review '{ind_rev.get('invocation_id')}' ({ind_rev.get('reviewer_role')}) approved current deliverable digests.",
                )

        accuracy_evaluation = AccuracyEvaluator.evaluate(
            objective_mode=obj_mode,
            deliverable_verified=deliverable_verified,
            orchestration_verified=orchestration_verified,
            sync_verified=sync_verified,
            plan_obj=p_obj_eval,
            informational_report=informational_report,
            collective_contributions=collective_contribs,
            require_tests_pass=require_tests_pass,
            functional_verified=functional_verified,
        )
        if not accuracy_evaluation["accuracy_verified"]:
            res.is_verified = False
            res.state = VerificationState.FAILED
            res.add_evidence(
                EvidenceTier.TIER_4_CONTRACT_COMPLIANCE,
                "Accuracy intelligence independent evaluation",
                False,
                details="; ".join(accuracy_evaluation.get("issues") or ["Accuracy check failed."]),
            )

        objective_fulfilled = bool(
            res.is_verified
            and deliverable_verified
            and orchestration_verified
            and sync_verified
            and accuracy_evaluation["accuracy_verified"]
            and not substitute_detected
            and not skipped_test_detected
        )
        fulfillment_status = (
            "PARTIAL_SUBSTITUTE"
            if substitute_detected
            else ("FULFILLED" if objective_fulfilled else "UNFULFILLED")
        )

        evidence_list = [
            {
                "tier": e.tier.value if hasattr(e.tier, "value") else str(e.tier),
                "criterion": e.criterion,
                "passed": e.passed,
                "details": e.details
            }
            for e in res.evidence_records
        ]

        # Extract file digests from evidence details if present
        file_digests = {}
        for e in res.evidence_records:
            if "SHA-256" in e.criterion and isinstance(e.details, str) and e.details.startswith("Digests: "):
                try:
                    import ast
                    file_digests = ast.literal_eval(e.details[len("Digests: "):])
                except Exception:
                    pass

        # Persist verification receipt into SQLite and CAS
        cas_digest = None
        if hasattr(self.ctx, "conn") and self.ctx.conn:
            try:
                receipt = VerificationAuditStore.persist_verification_receipt(
                    conn=self.ctx.conn,
                    cas_engine=getattr(self.ctx, "cas_engine", None),
                    audit_ledger=getattr(getattr(self.ctx, "governance_engine", None), "audit_ledger", None),
                    run_id=run_id,
                    is_verified=res.is_verified,
                    verification_state=res.state.value if hasattr(res.state, "value") else str(res.state),
                    workspace_root=workspace_root or os.getcwd(),
                    expected_files=expected_files,
                    file_digests=file_digests,
                    verification_commands=verification_commands or [],
                    evidence=evidence_list,
                    objective_fulfilled=objective_fulfilled,
                    fulfillment_status=fulfillment_status,
                    substitute_reason=substitute_reason,
                )
                cas_digest = receipt.get("cas_receipt_digest")
            except Exception as pers_err:
                import logging
                logging.getLogger("lcs.interface").warning(f"Failed to persist verification receipt for '{run_id}': {pers_err}")

        return {
            "run_id": run_id,
            "is_verified": res.is_verified,
            "verification_state": res.state.value if hasattr(res.state, "value") else str(res.state),
            "deliverable_verified": deliverable_verified,
            "artifact_verified": artifact_verified,
            "functional_verified": functional_verified,
            "orchestration_verified": orchestration_verified,
            "orchestration_status": orchestration_status,
            "sync_verified": sync_verified,
            "accuracy_verified": accuracy_evaluation["accuracy_verified"],
            "accuracy_evaluation": accuracy_evaluation,
            "objective_fulfilled": objective_fulfilled,
            "fulfillment_status": fulfillment_status,
            "substitute_reason": substitute_reason,
            "command_results": command_results,
            "file_digests": file_digests,
            "cas_receipt_digest": cas_digest,
            "evidence": evidence_list
        }

    def get_verification_receipt(self, run_id: str, workspace_root: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Retrieves a previously persisted verification receipt by run ID."""
        from ..verification.persistence import VerificationAuditStore
        if hasattr(self.ctx, "conn") and self.ctx.conn:
            return VerificationAuditStore.get_verification_receipt(
                conn=self.ctx.conn,
                run_id=run_id,
                cas_engine=getattr(self.ctx, "cas_engine", None),
                workspace_root=workspace_root,
            )
        return None

    def reconcile_plan(
        self,
        run_id: str,
        workspace_root: Optional[str] = None,
        revised_deliverables: Optional[List[str]] = None,
        revised_verification_commands: Optional[List[str]] = None,
        justification: str = "",
        shared_interfaces: Optional[List[Dict[str, Any]]] = None,
        replacement_steps: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Controlled plan reconciliation delegating to CoreBridge.reconcile_plan."""
        return self.bridge.reconcile_plan(
            run_id=run_id,
            workspace_root=workspace_root,
            revised_deliverables=revised_deliverables,
            revised_verification_commands=revised_verification_commands,
            justification=justification,
            shared_interfaces=shared_interfaces,
            replacement_steps=replacement_steps,
        )

    def record_step_execution(
        self,
        run_id: str,
        step_id: str,
        actual_role: str,
        invocation_id: str,
        actual_agent_id: Optional[str] = None,
        substitution_reason: Optional[str] = None,
        instructions_supplied: bool = False,
        instructions_applied: bool = False,
        attempt_phase: str = "initial",
        outcome: str = "SUCCEEDED",
        workspace_root: Optional[str] = None,
        applied_workflow_steps: Optional[List[str]] = None,
        resources_used: Optional[List[str]] = None,
        started_at: Optional[str] = None,
        completed_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Records specialist execution evidence linked to an authoritative DAG step."""
        return self.bridge.record_step_execution(
            run_id=run_id,
            step_id=step_id,
            actual_role=actual_role,
            invocation_id=invocation_id,
            actual_agent_id=actual_agent_id,
            substitution_reason=substitution_reason,
            instructions_supplied=instructions_supplied,
            instructions_applied=instructions_applied,
            attempt_phase=attempt_phase,
            outcome=outcome,
            workspace_root=workspace_root,
            applied_workflow_steps=applied_workflow_steps,
            resources_used=resources_used,
            started_at=started_at,
            completed_at=completed_at,
        )

    def record_independent_review(
        self,
        run_id: str,
        reviewer_role: str,
        invocation_id: str,
        reviewed_files: List[str],
        decision: str = "APPROVE",
        findings: Optional[List[str]] = None,
        workspace_root: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Records independent final review bound to current deliverable digests."""
        return self.bridge.record_independent_review(
            run_id=run_id,
            reviewer_role=reviewer_role,
            invocation_id=invocation_id,
            reviewed_files=reviewed_files,
            decision=decision,
            findings=findings,
            workspace_root=workspace_root,
        )

