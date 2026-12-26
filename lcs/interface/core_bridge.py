"""
LCS Core Handoff Bridge (Phase 2A)
==================================
Routes validated TaskRequests into the LCS Core retrieval, planning, and
governance pre-flight subsystems.

Invariants:
- Zero automatic execution of un-governed or destructive actions.
- Preserves Governance Gate 1 and Gate 2.
- Maintains strict session isolation.
"""

import os
import time
import re
import hashlib
import logging
from typing import Dict, Any, List, Optional, Tuple

from .contract import TaskRequest, InvocationResponse
from ..hydration.models import HydratedCapability, ResourceUtilizationState
from ..inventory.models import ResourceType
from ..dependencies.graph import DependencyGraph
from ..subagents.models import SubagentTask, SubagentExecutionResult
from ..planning import (
    ExecutionPlan,
    PlanStep,
    StepInputBinding,
    StepOutputDefinition,
    BindingSourceType,
)
from ..governance import (
    ApproverConsent,
    ApproverRole,
    GovernanceStatus,
)
from ..policy import InterfaceTrustPolicy
from ..execution import ExecutionLifecycleState

logger = logging.getLogger("lcs.interface.bridge")


def _semantic_phase_rank(urn: str, cap: Any = None) -> int:
    """
    Ranks capabilities into architectural execution phases:
      Phase 0: Components, Models, Scaffolding, Workers, Services (independent / fan-out)
      Phase 1: Assembly, Integration, Pipeline, Composition, Runner (fan-in / aggregator)
      Phase 2: Verification, Testing, QA, Audit, Linter, Security (validation gate)
    """
    ident = urn.split(":")[-1].lower() if ":" in urn else urn.lower()
    text = (
        ident + " " +
        (getattr(cap, "name", "") or "") + " " +
        (getattr(cap, "display_name", "") or "") + " " +
        (getattr(cap, "description", "") or "")
    ).lower()

    if any(k in text for k in ("verify", "verification", "audit", "qa", "lint", "benchmark", "validate", "eval", "test-runner", "tests", "test_")):
        return 2
    if re.search(r'\btest\b', text) and not any(k in text for k in ("telemetry", "health", "scaffold", "service", "worker", "build", "create")):
        return 2
    if any(k in text for k in ("assemble", "assembly", "integrate", "integration", "gateway", "orchestrat", "compose", "join", "aggregate")):
        return 1
    return 0


class LCSCoreBridge:
    """
    Coordinates the handoff of a TaskRequest into LCS Core intelligence subsystems.
    """

    def __init__(self, context: Any):
        self.ctx = context

    def _is_capability_compatible_with_host(self, urn: str, active_host: Optional[str]) -> bool:
        """
        Enforces that host-specific capabilities cannot be executed on incompatible hosts.
        Generic, shared, or host-agnostic capabilities remain executable everywhere.
        """
        if not active_host or active_host.lower() in ("generic_posix", "generic"):
            return True
        active = active_host.lower()
        parts = urn.split(":")
        if len(parts) >= 4:
            origin = parts[3].lower()
            primary_origin = origin.split(".")[0]
            if primary_origin in ("codex", "claude_code", "opencode", "antigravity"):
                if primary_origin != active:
                    return False
        return True

    def submit_task(self, request: TaskRequest) -> InvocationResponse:
        """
        Receives a validated TaskRequest, searches matching capabilities from
        the unified inventory and local cache, and prepares initial candidate proposals.
        Guarantees that a weak cached match cannot hide a better installed skill,
        disallows self-referential call-me selection, and produces actionable
        clarifications or limitation responses for ambiguous/unmatched tasks.
        """
        try:
            query = request.normalized_task_description
            clean_q = query.strip().lower()

            # Check for genuinely ambiguous queries upfront
            ambiguous_keywords = {"help", "hi", "hello", "do it", "run", "execute", "start", "test", "please", "ok", "update", "fix", "what can you do"}
            clean_tokens = [w for w in re.split(r'\W+', clean_q) if w]
            is_ambiguous = (
                clean_q in ambiguous_keywords
                or len(clean_tokens) <= 1
                or (len(clean_tokens) == 2 and clean_tokens[0] in ("do", "run", "make", "fix", "please") and clean_tokens[1] in ("it", "this", "that", "help", "me"))
            )
            if is_ambiguous:
                msg = f"Task is ambiguous ('{query}'). Please specify what outcome, tool, or capability is desired."
                return InvocationResponse(
                    request_id=request.request_id,
                    session_id=request.session_id,
                    status="ACCEPTED",
                    message=msg,
                    candidate_count=0,
                    candidate_urns=[],
                    governance_status="PENDING_CAPABILITIES"
                )

            # 1. Search candidate capabilities using Unified Inventory & local cache
            candidate_scores: Dict[str, float] = {}

            # Primary source: Unified Capability Inventory (live cross-host catalog)
            if hasattr(self.ctx, "inventory") and self.ctx.inventory:
                try:
                    if hasattr(self.ctx, "adapter_registry") and self.ctx.adapter_registry:
                        adapters = self.ctx.adapter_registry.list_all()
                        self.ctx.inventory.refresh_discovery(adapters=adapters)
                    matches = self.ctx.inventory.search(query, limit=10)
                    for idx, m in enumerate(matches):
                        score = 100.0 - (idx * 5.0)
                        candidate_scores[m.urn] = max(candidate_scores.get(m.urn, 0.0), score)
                except Exception as e:
                    logger.debug(f"Inventory search error: {e}")

            # Secondary source: local cache (warm cache hits)
            if hasattr(self.ctx, "cache") and self.ctx.cache:
                try:
                    cached_candidates = self.ctx.cache.search_candidates(query, limit=10)
                    for idx, c in enumerate(cached_candidates):
                        score = getattr(c, "relevance_score", 60.0 - (idx * 5.0))
                        candidate_scores[c.urn] = max(candidate_scores.get(c.urn, 0.0), score)
                except Exception as e:
                    logger.debug(f"Cache search error: {e}")

            # Fallback source: skill service
            if not candidate_scores and hasattr(self.ctx, "skill_service") and self.ctx.skill_service:
                try:
                    results = self.ctx.skill_service.search(query, limit=10)
                    for idx, c in enumerate(results):
                        candidate_scores[c.capability_urn] = 50.0 - (idx * 5.0)
                except Exception as e:
                    logger.debug(f"Skill service search error: {e}")

            # Active caller environment for host compatibility check
            active_host = (
                getattr(request, "invocation_environment", None)
                or getattr(request, "caller_environment", None)
                or (request.provenance.get("env") if hasattr(request, "provenance") and isinstance(request.provenance, dict) else "")
                or ""
            ).lower()
            if not active_host and hasattr(self.ctx, "adapter_registry") and self.ctx.adapter_registry:
                try:
                    active_host = self.ctx.adapter_registry.detect_active().kind.value.lower()
                except Exception:
                    pass

            # Disallow self-referential call-me, filter by host compatibility, and rank candidates
            candidates = [
                urn for urn, _ in sorted(candidate_scores.items(), key=lambda x: x[1], reverse=True)
                if not (urn.lower().endswith((":call-me", ":call_me")) or "/call-me" in urn.lower())
                and self._is_capability_compatible_with_host(urn, active_host)
            ]

            # 2. Construct response
            if not candidates:
                ambiguous_keywords = {"help", "hi", "hello", "do it", "run", "execute", "start", "test", "please", "ok", "update", "fix", "what can you do"}
                clean_tokens = [w for w in re.split(r'\W+', clean_q) if w]
                is_ambiguous = (
                    clean_q in ambiguous_keywords
                    or len(clean_tokens) <= 1
                    or (len(clean_tokens) == 2 and clean_tokens[0] in ("do", "run", "make", "fix") and clean_tokens[1] in ("it", "this", "that"))
                )

                if is_ambiguous:
                    msg = f"Task is ambiguous ('{query}'). Please specify what outcome, tool, or capability is desired."
                else:
                    msg = f"Task received. Zero registered capabilities matched query: '{query}'."

                return InvocationResponse(
                    request_id=request.request_id,
                    session_id=request.session_id,
                    status="ACCEPTED",
                    message=msg,
                    candidate_count=0,
                    candidate_urns=[],
                    governance_status="PENDING_CAPABILITIES"
                )

            msg = f"Task accepted. Matched {len(candidates)} candidate capability URN(s)."
            return InvocationResponse(
                request_id=request.request_id,
                session_id=request.session_id,
                status="ACCEPTED",
                message=msg,
                candidate_count=len(candidates),
                candidate_urns=candidates,
                governance_status="PENDING_APPROVAL"
            )

        except Exception as e:
            logger.error(f"LCS Core handoff failure: {e}", exc_info=True)
            return InvocationResponse(
                request_id=request.request_id,
                session_id=request.session_id,
                status="ERROR",
                message=f"Failed to hand off task to LCS Core: {e}",
                candidate_count=0,
                candidate_urns=[],
                governance_status="REJECTED",
                error_details=str(e)
            )

    def hydrate_candidates(self, candidate_urns: List[str]) -> List[HydratedCapability]:
        """
        Deep-hydrates a list of candidate capability URNs with complete instructions
        and auxiliary assets without replacing with AI summaries.
        """
        if not hasattr(self.ctx, "hydration_engine") or not self.ctx.hydration_engine:
            raise RuntimeError("HydrationEngine not initialized on LCSContext.")

        hydrated = []
        for urn in candidate_urns:
            cap = self.ctx.hydration_engine.hydrate_capability(urn)
            hydrated.append(cap)
        return hydrated

    def resolve_dependencies(self, capabilities: List[HydratedCapability]) -> Tuple[List[str], DependencyGraph]:
        """
        Builds a multi-resource dependency graph and computes deterministic topological
        execution sequence. Fails closed on cycles or missing mandatory dependencies.
        """
        if not hasattr(self.ctx, "dependency_resolver") or not self.ctx.dependency_resolver:
            raise RuntimeError("DependencyResolver not initialized on LCSContext.")

        graph = self.ctx.dependency_resolver.build_graph_for_capabilities(capabilities)
        order = graph.resolve_order()
        return order, graph

    def prepare_execution_plan(
        self,
        request: TaskRequest,
        candidate_urns: List[str]
    ) -> Dict[str, Any]:
        """
        Prepares a validated, dependency-ordered, integrity-verified execution plan.
        Invariants:
        - Does NOT execute without explicit Governance Gate 2 authorization.
        - Verifies Hash-On-Activation for all root and auxiliary files.
        - Verifies resource gates before and after staging.
        """
        # 1. Hydrate candidates
        hydrated_caps = self.hydrate_candidates(candidate_urns)

        # 2. Resolve dependencies
        exec_order, graph = self.resolve_dependencies(hydrated_caps)

        # 3. Hash-On-Activation Pre-Flight Check
        verified_capabilities = []
        if hasattr(self.ctx, "activation_verifier") and self.ctx.activation_verifier:
            for cap in hydrated_caps:
                rec = self.ctx.activation_verifier.verify_capability_activation(cap.capability_urn)
                verified_capabilities.append(rec.capability_urn)
                cap.state = ResourceUtilizationState.PREPARED

        return {
            "request_id": request.request_id,
            "session_id": request.session_id,
            "execution_order": exec_order,
            "hydrated_count": len(hydrated_caps),
            "verified_integrity_count": len(verified_capabilities),
            "governance_status": "PREPARED_PENDING_GATE_2",
            "capabilities": [c.to_dict() for c in hydrated_caps]
        }

    def delegate_subagent(
        self,
        task: SubagentTask,
        executor_fn: Optional[Any] = None
    ) -> SubagentExecutionResult:
        """
        Delegates structured subtask to AntigravitySubagentBridge if supported.
        Fails safely and honestly if delegation is unsupported in current environment.
        """
        if not hasattr(self.ctx, "subagent_bridge") or not self.ctx.subagent_bridge:
            raise RuntimeError("SubagentBridge not initialized on LCSContext.")

        return self.ctx.subagent_bridge.dispatch_task(task, executor_fn=executor_fn)

    def execute_task_pipeline(
        self,
        request: TaskRequest,
        candidate_urns: Optional[List[str]] = None,
        approver_consent: Optional[ApproverConsent] = None,
        active_policy: Optional[InterfaceTrustPolicy] = None,
        initial_inputs: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Milestone 2: Orchestrates real multi-capability execution:
        1. Discovers and matches candidate capabilities if not explicitly supplied.
        2. Deeply hydrates instructions from CAS/disk without summarization.
        3. Resolves dependency graph into deterministic topological execution order.
        4. Synthesizes an ExecutionPlan with dynamic input/output bindings.
        5. Obtains Dual-Gate Governance authorization and single-use EAT token.
        6. Dispatches to Runtime Execution Engine with process supervision and compensation.
        7. Audits deliverables and records cryptographic trace receipts.
        """
        if approver_consent is None:
            return {"status": "REJECTED", "request_id": request.request_id,
                    "completed_steps": 0, "total_steps": 0,
                    "message": "Explicit operator consent is required."}

        active_host = (
            (initial_inputs or {}).get("active_host")
            or getattr(request, "invocation_environment", None)
            or getattr(request, "caller_environment", None)
            or (request.provenance.get("env") if hasattr(request, "provenance") and isinstance(request.provenance, dict) else "")
            or ""
        ).lower()
        if not active_host and hasattr(self.ctx, "adapter_registry") and self.ctx.adapter_registry:
            try:
                active_host = self.ctx.adapter_registry.detect_active().kind.value.lower()
            except Exception:
                pass

        # 1. Candidate Capability Resolution
        if not candidate_urns:
            query = request.normalized_task_description
            clean_q = query.strip().lower()

            # Multi-intent decomposition:
            # 1. Split on explicit sequencing boundaries (e.g. 'and then', 'then', 'followed by', ';')
            seq_splits = [p.strip() for p in re.split(r'\b(?:and\s+then|then|followed\s+by|afterwards|and\s+finally)\b|[;]', clean_q) if len(p.strip()) > 2]

            action_verbs = {
                'build', 'create', 'scaffold', 'setup', 'test', 'verify', 'fix', 'repair',
                'lint', 'audit', 'deploy', 'run', 'execute', 'inspect', 'check', 'generate',
                'compile', 'analyze', 'review', 'format', 'ship', 'benchmark', 'diagnose',
                'validate', 'document', 'publish', 'resolve', 'clean', 'refactor'
            }

            sub_queries = []
            for chunk in seq_splits:
                comma_parts = [p.strip() for p in re.split(r',\s*(?:and\s+)?', chunk) if len(p.strip()) > 2]
                if len(comma_parts) > 1:
                    # Distinguish action clauses from noun lists like 'React, Vite, and Tailwind'
                    action_parts = []
                    for part in comma_parts:
                        words = part.lower().split()
                        has_action = any(w in action_verbs for w in words[:3])
                        action_parts.append((part, has_action))
                    if sum(1 for _, has in action_parts if has) >= 2:
                        sub_queries.extend([p for p, _ in action_parts])
                    else:
                        sub_queries.append(chunk)
                else:
                    sub_queries.append(chunk)

            if hasattr(self.ctx, "inventory") and self.ctx.inventory:
                adapters = self.ctx.adapter_registry.list_all() if hasattr(self.ctx, "adapter_registry") else None
                try:
                    self.ctx.inventory.refresh_discovery(adapters=adapters)
                except Exception as e:
                    logger.debug(f"Discovery refresh error: {e}")

                if len(sub_queries) > 1:
                    # Multi-intent decomposition: select top candidate for each distinct sub-query
                    selected = []
                    for sq in sub_queries:
                        sq_matches = self.ctx.inventory.search(sq, limit=5)
                        for m in sq_matches:
                            if m.urn not in selected and not m.urn.endswith(":call-me") and self._is_capability_compatible_with_host(m.urn, active_host):
                                selected.append(m.urn)
                                break
                    candidate_urns = selected

                if not candidate_urns:
                    # Single intent or fallback: select the top matching capability
                    matches = self.ctx.inventory.search(query, limit=10)
                    filtered = [m.urn for m in matches if not m.urn.endswith(":call-me") and self._is_capability_compatible_with_host(m.urn, active_host)]
                    candidate_urns = filtered[:1] if filtered else []

            if not candidate_urns and hasattr(self.ctx, "skill_service") and self.ctx.skill_service:
                results = self.ctx.skill_service.search(query, limit=5)
                filtered = [c.capability_urn for c in results if self._is_capability_compatible_with_host(c.capability_urn, active_host)]
                candidate_urns = filtered[:1] if filtered else []

        if not candidate_urns:
            return {
                "status": "FAILED",
                "request_id": request.request_id,
                "completed_steps": 0,
                "total_steps": 0,
                "message": f"Zero registered capabilities matched task query: '{request.original_instruction}'"
            }

        candidate_urns = candidate_urns[:5]

        # 2. Deep Instruction Hydration & Hash-On-Activation Check
        hydrated_caps = self.hydrate_candidates(candidate_urns)
        if hasattr(self.ctx, "activation_verifier") and self.ctx.activation_verifier:
            for cap in hydrated_caps:
                self.ctx.activation_verifier.verify_capability_activation(cap.capability_urn)
                cap.state = ResourceUtilizationState.PREPARED

        # 3. Dependency Resolution & Topological Ordering
        exec_order, dep_graph = self.resolve_dependencies(hydrated_caps)
        # Filter execution order to only include executable capabilities (not static documentation/reference files)
        hydrated_urn_set = {c.capability_urn for c in hydrated_caps}
        executable_order = []
        for urn in exec_order:
            if not urn or urn not in hydrated_urn_set:
                continue
            if any(urn.startswith(f"{c.capability_urn}:") for c in hydrated_caps):
                continue
            node = dep_graph.nodes.get(urn) if dep_graph else None
            if node and node.resource_type in (ResourceType.DOCUMENTATION, ResourceType.TEMPLATE):
                continue
            if any(urn.endswith(ext) for ext in (".md", ".txt", ".yaml", ".yml", ".json", ".csv")):
                continue
            executable_order.append(urn)

        if not executable_order and candidate_urns:
            executable_order = [candidate_urns[0]]

        # Check if dep_graph contains any explicit dependencies between executable capabilities
        has_cross_cap_deps = any(
            any(dep in executable_order for dep in deps)
            for urn, deps in dep_graph.adjacency.items()
            if urn in executable_order
        ) if dep_graph else False

        # Ensure semantic phase ordering when no explicit cross-capability graph dependencies are declared
        if not has_cross_cap_deps:
            executable_order.sort(key=lambda u: _semantic_phase_rank(u, next((c for c in hydrated_caps if c.capability_urn == u), None)))

        # Preserve all qualified capabilities required by the objective; apply an explicit
        # cap only when the caller/governance policy specifies max_steps.
        _explicit_max = (initial_inputs or {}).get("max_steps") if isinstance(initial_inputs, dict) else None
        if isinstance(_explicit_max, int) and _explicit_max > 0:
            exec_order = executable_order[:_explicit_max]
        else:
            exec_order = list(executable_order)

        # 4. Synthesize Multi-Step Execution Plan with Dynamic I/O Bindings
        steps: List[PlanStep] = []
        dag_edges: List[Tuple[str, str, str, str]] = []
        clean_desc = (request.normalized_task_description or request.original_instruction or "").strip().lower()
        is_explicitly_sequential = bool(re.search(r'\b(?:and\s+then|then|followed\s+by|afterwards|and\s+finally)\b|[;]', clean_desc))
        is_multi_branch = len(exec_order) >= 3 and (not is_explicitly_sequential) and (not has_cross_cap_deps)

        for idx, urn in enumerate(exec_order, start=1):
            cap = next((c for c in hydrated_caps if c.capability_urn == urn), None)
            step_id = f"step-{idx}-{cap.name if cap else 'task'}"

            input_bindings: Dict[str, StepInputBinding] = {}
            if initial_inputs:
                is_primary_or_final = (urn in candidate_urns) or (idx == len(exec_order))
                for k, v in initial_inputs.items():
                    if k in ("deliverable", "deliverable_path", "deliverable_file", "output_file", "target_file", "expected_deliverable", "expected_deliverables"):
                        if is_primary_or_final:
                            input_bindings[k] = StepInputBinding(param_name=k, param_type="string", required=False, bound_value=v)
                    elif idx == 1 or (is_multi_branch and idx == 2):
                        input_bindings[k] = StepInputBinding(param_name=k, param_type="string", required=False, bound_value=v)

            # Resolve prerequisites for step
            step_deps: List[str] = []
            if dep_graph and urn in dep_graph.adjacency:
                dep_urns = dep_graph.adjacency[urn]
                step_deps = [s.step_id for s in steps if s.capability_urn in dep_urns]

            if not step_deps:
                if is_multi_branch:
                    cur_rank = _semantic_phase_rank(urn, cap)
                    if cur_rank == 0 and idx <= 2:
                        step_deps = []
                    elif cur_rank == 1:
                        # Assembly step depends on all preceding phase 0 steps
                        phase0_steps = [s.step_id for s in steps if _semantic_phase_rank(s.capability_urn, next((c for c in hydrated_caps if c.capability_urn == s.capability_urn), None)) == 0]
                        step_deps = phase0_steps if phase0_steps else [steps[-1].step_id]
                    elif cur_rank == 2:
                        # Verification step depends on preceding step (e.g. assembly or join node)
                        phase1_steps = [s.step_id for s in steps if _semantic_phase_rank(s.capability_urn, next((c for c in hydrated_caps if c.capability_urn == s.capability_urn), None)) == 1]
                        if phase1_steps:
                            step_deps = [phase1_steps[-1]]
                        elif len(steps) > 0:
                            step_deps = [s.step_id for s in steps]
                    elif idx == 1:
                        step_deps = []
                    elif idx == 2:
                        step_deps = []
                    elif idx == 3:
                        if len(exec_order) == 3:
                            step_deps = [steps[0].step_id, steps[1].step_id]
                        else:
                            step_deps = [steps[0].step_id]
                    elif idx == 4:
                        step_deps = [steps[1].step_id, steps[2].step_id]
                    else:
                        step_deps = [steps[-1].step_id]
                elif idx > 1:
                    step_deps = [steps[-1].step_id]

            if step_deps:
                for dep_id in step_deps:
                    dag_edges.append((dep_id, step_id, "OUTPUT_TO_INPUT", f"Prerequisite {dep_id}"))

                primary_dep = step_deps[0]
                input_bindings["input_data"] = StepInputBinding(
                    param_name="input_data",
                    param_type="string",
                    required=False,
                    source_type=BindingSourceType.STEP_OUTPUT,
                    source_step_id=primary_dep,
                    source_output_field="result"
                )
                input_bindings["previous_result"] = StepInputBinding(
                    param_name="previous_result",
                    param_type="string",
                    required=False,
                    source_type=BindingSourceType.STEP_OUTPUT,
                    source_step_id=primary_dep,
                    source_output_field="result"
                )
                if len(step_deps) > 1:
                    secondary_dep = step_deps[1]
                    input_bindings["secondary_input_data"] = StepInputBinding(
                        param_name="secondary_input_data",
                        param_type="string",
                        required=False,
                        source_type=BindingSourceType.STEP_OUTPUT,
                        source_step_id=secondary_dep,
                        source_output_field="result"
                    )
                    input_bindings["branch_b_result"] = StepInputBinding(
                        param_name="branch_b_result",
                        param_type="string",
                        required=False,
                        source_type=BindingSourceType.STEP_OUTPUT,
                        source_step_id=secondary_dep,
                        source_output_field="result"
                    )

            step = PlanStep(
                step_id=step_id,
                step_index=idx,
                capability_urn=urn,
                display_name=cap.name if cap else urn,
                sub_goal=f"Execute {cap.name if cap else urn}",
                selection_reason="Selected via topological dependency resolution",
                input_bindings=input_bindings,
                output_definitions={
                    "result": StepOutputDefinition(field_name="result", field_type="string"),
                    "status": StepOutputDefinition(field_name="status", field_type="string")
                },
                dependencies=step_deps
            )
            steps.append(step)

        plan_id = f"plan-{hashlib.sha256(request.original_instruction.encode()).hexdigest()[:8]}-{int(time.time())}"
        plan = ExecutionPlan(
            plan_id=plan_id,
            request_query=request.original_instruction,
            plan_type="MULTI_CAPABILITY" if len(steps) > 1 else "SINGLE_CAPABILITY",
            status="PLAN_READY",
            steps=steps,
            dag_edges=dag_edges,
            execution_order=[s.step_id for s in steps],
            missing_inputs=[],
            clarifying_questions=[],
            explanation=f"Autonomous plan for '{request.original_instruction}'"
        )

        # 5. Dual-Gate Governance Authorization
        policy = active_policy or InterfaceTrustPolicy(
            policy_name="call-me-verified-interfaces",
            min_interface_version=1,
            require_attestation=False,
            require_all_capabilities_verified=False
        )

        token, eval_result = self.ctx.governance_engine.approve_plan(
            plan=plan,
            approver=approver_consent,
            active_policy=policy
        )

        if eval_result.status != GovernanceStatus.APPROVED or not token:
            return {
                "status": "REJECTED",
                "request_id": request.request_id,
                "plan_id": plan.plan_id,
                "governance_status": str(eval_result.status),
                "message": f"Plan authorization rejected: {eval_result.reason_summary}",
                "completed_steps": 0,
                "total_steps": len(steps)
            }

        # 6. Real Execution via Execution Engine
        exec_result = self.ctx.execution_engine.execute_plan(plan=plan, token=token)

        # 7. Collect Auditable Results
        step_summary = []
        total_steps = exec_result.total_steps
        completed_steps = exec_result.completed_steps
        has_failed = (exec_result.lifecycle_state == ExecutionLifecycleState.FAILED)
        script_steps = 0
        instruction_steps = 0
        has_real_deliverable = False

        for r in exec_result.step_records:
            step_summary.append({
                "step_id": r.step_id,
                "capability_urn": r.capability_urn,
                "status": r.status.value if hasattr(r.status, "value") else str(r.status),
                "duration_ms": r.duration_ms,
                "error_details": r.error_details,
                "input_cas_digest": r.input_arguments_cas_digest,
                "output_cas_digest": r.output_result_cas_digest
            })

        # Check execution modes from execution trace outputs
        if hasattr(exec_result, "outputs") and isinstance(exec_result.outputs, dict):
            for out in exec_result.outputs.values():
                if isinstance(out, dict):
                    mode = out.get("execution_mode")
                    status = out.get("status")
                    if mode == "SCRIPT_EXECUTION":
                        if status == "SUCCESS":
                            script_steps += 1
                        else:
                            has_failed = True
                    elif mode == "INSTRUCTION_HANDOFF":
                        instruction_steps += 1
                    if out.get("deliverable_path") and os.path.exists(out.get("deliverable_path")):
                        has_real_deliverable = True
                    if out.get("stdout"):
                        try:
                            parsed_out = json.loads(out["stdout"])
                            if isinstance(parsed_out, dict):
                                f = parsed_out.get("file") or parsed_out.get("deliverable") or parsed_out.get("deliverable_path")
                                if f and os.path.exists(f) and os.path.getsize(f) > 0:
                                    has_real_deliverable = True
                        except Exception:
                            pass

        # Check if caller requested physical output file
        expected_output_file = initial_inputs.get("output_file") or initial_inputs.get("deliverable") if initial_inputs else None
        if expected_output_file and os.path.exists(expected_output_file):
            has_real_deliverable = True

        # Determine truthful final status:
        # 1. Any failed step -> FAILED
        # 2. Instruction-only execution awaiting specialists -> HANDOFF_READY
        # 3. Mixed execution with unfinished required specialist steps -> HANDOFF_READY
        # 4. All required steps executed with scripts / deliverables -> SUCCEEDED
        if has_failed or exec_result.lifecycle_state == ExecutionLifecycleState.FAILED:
            final_status = "FAILED"
            lifecycle_str = ExecutionLifecycleState.FAILED.value
        elif instruction_steps > 0 and not has_real_deliverable:
            final_status = "HANDOFF_READY"
            lifecycle_str = "HANDOFF_READY"
        elif exec_result.lifecycle_state == ExecutionLifecycleState.SUCCEEDED and (script_steps == total_steps or has_real_deliverable):
            final_status = "SUCCEEDED"
            lifecycle_str = exec_result.lifecycle_state.value
        else:
            final_status = "HANDOFF_READY"
            lifecycle_str = "HANDOFF_READY"

        return {
            "status": final_status,
            "run_id": exec_result.run_id,
            "plan_id": plan.plan_id,
            "lifecycle_state": lifecycle_str,
            "total_steps": exec_result.total_steps,
            "completed_steps": exec_result.completed_steps,
            "trace_cas_digest": exec_result.trace_cas_digest,
            "capabilities_used": [s.capability_urn for s in steps[:exec_result.completed_steps]],
            "dag_edges": plan.dag_edges,
            "step_records": step_summary,
            "error_message": exec_result.error_message
        }

    def plan_task_pipeline(
        self,
        request: TaskRequest,
        candidate_urns: Optional[List[str]] = None,
        initial_inputs: Optional[Dict[str, Any]] = None,
        workspace_root: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Stage 1 Closed-Loop Protocol:
        Synthesizes a structured handoff packet for host coordinators:
        - Resolves dependencies and computes topological execution waves
        - Hydrates full specialist instructions for each step
        - Specifies expected deliverables and verification criteria
        """
        # Ensure live capability discovery (reuse recent validated snapshot within 5m unless forced)
        if hasattr(self.ctx, "inventory") and self.ctx.inventory:
            import time as _time
            force_refresh = bool((initial_inputs or {}).get("force_refresh", False))
            last_ts = getattr(self.ctx.inventory, "_last_refresh_ts", None)
            adapters = self.ctx.adapter_registry.list_all() if hasattr(self.ctx, "adapter_registry") else None
            has_snapshot = (
                self.ctx.inventory.total_count > 0
                and last_ts is not None
                and (_time.monotonic() - last_ts) < 300.0
                and (not adapters or self.ctx.inventory._try_reuse_cross_process_snapshot(adapters))
            )
            if force_refresh or not has_snapshot:
                try:
                    self.ctx.inventory.refresh_discovery(adapters=adapters)
                    self.ctx.inventory._last_refresh_ts = _time.monotonic()
                except Exception as e:
                    logger.debug(f"Discovery refresh error in plan: {e}")

        # Determine active caller environment
        active_host = (
            (initial_inputs or {}).get("active_host")
            or getattr(request, "invocation_environment", None)
            or getattr(request, "caller_environment", None)
            or (request.provenance.get("env") if hasattr(request, "provenance") and isinstance(request.provenance, dict) else "")
            or ""
        ).lower()
        if not active_host and hasattr(self.ctx, "adapter_registry") and self.ctx.adapter_registry:
            try:
                active_host = self.ctx.adapter_registry.detect_active().kind.value.lower()
            except Exception:
                pass

        # Resolve capabilities via SemanticReasoner (host-assisted decision or local fallback)
        reasoning_res = None
        host_decision = (initial_inputs or {}).get("host_decision")
        host_model = (initial_inputs or {}).get("host_model")

        if not candidate_urns:
            query = request.normalized_task_description or request.original_instruction
            if hasattr(self.ctx, "inventory") and self.ctx.inventory:
                from ..intelligence.semantic_reasoner import SemanticReasoner
                if host_decision:
                    reqs = SemanticReasoner.decompose_requirements(query)
                    reasoning_res = SemanticReasoner.validate_and_build_from_host_decision(
                        objective=query,
                        requirements=reqs,
                        host_decision=host_decision,
                        inventory=self.ctx.inventory,
                        active_host=active_host,
                        host_model=host_model,
                        is_compatible_fn=self._is_capability_compatible_with_host,
                    )
                else:
                    _req_max_steps = (initial_inputs or {}).get("max_steps") if isinstance(initial_inputs, dict) else None
                    _eff_max_steps = _req_max_steps if isinstance(_req_max_steps, int) and _req_max_steps > 0 else 100
                    reasoning_res = SemanticReasoner.reason_locally(
                        objective=query,
                        inventory=self.ctx.inventory,
                        active_host=active_host,
                        is_compatible_fn=self._is_capability_compatible_with_host,
                        max_steps=_eff_max_steps,
                    )
                acquisition_report = None
                skip_external_acq = bool(host_decision) and not (initial_inputs or {}).get("force_acquisition")
                if reasoning_res and getattr(reasoning_res, "gaps", None) and not skip_external_acq:
                    try:
                        from ..intelligence.find_skills_provider import (
                            AcquisitionPolicy,
                            FindSkillsAcquisitionCoordinator,
                        )
                        acq_policy = AcquisitionPolicy.resolve((initial_inputs or {}).get("acquisition_policy"))
                        if acq_policy != AcquisitionPolicy.OFFLINE:
                            coord = FindSkillsAcquisitionCoordinator(
                                policy=acq_policy,
                            )
                            ws_target = workspace_root or self.ctx.config.root_dir or os.getcwd()
                            app_cb = (initial_inputs or {}).get("acquisition_approval_cb")
                            if app_cb is None:
                                approved_specs_raw = os.environ.get("CALL_ME_ACQUISITION_APPROVED_SPECS", "")
                                approved_specs = {s.strip().lower() for s in approved_specs_raw.split(",") if s.strip()}
                                if approved_specs:
                                    app_cb = lambda cand: cand.package_spec.lower() in approved_specs
                            acquisition_report = coord.resolve_gaps(
                                objective=query,
                                gaps=reasoning_res.gaps,
                                inventory=self.ctx.inventory,
                                workspace_root=ws_target,
                                approval_callback=app_cb,
                            )
                            if acquisition_report.get("acquired_skills"):
                                for rec in acquisition_report.get("receipts", []):
                                    if rec.get("authorization_decision") == "AUTHORIZED":
                                        rec.setdefault("lifecycle_states", {})["activated"] = True
                                # Host-independent inventory refresh across registered adapters + workspace .agents/skills
                                try:
                                    from ..adapters.generic import GenericPOSIXAdapter
                                    refresh_adapters = list(self.ctx.adapter_registry.list_all()) if hasattr(self.ctx, "adapter_registry") and self.ctx.adapter_registry else []
                                    refresh_adapters.append(GenericPOSIXAdapter(workspace_root=ws_target))
                                    self.ctx.inventory.refresh_discovery(adapters=refresh_adapters)
                                except Exception as ref_err:
                                    logger.debug(f"Post-acquisition inventory refresh warning: {ref_err}")
                                acquisition_report["final_capability_count"] = self.ctx.inventory.total_count
                                if not host_decision:
                                    _req_max_steps = (initial_inputs or {}).get("max_steps") if isinstance(initial_inputs, dict) else None
                                    _eff_max_steps = _req_max_steps if isinstance(_req_max_steps, int) and _req_max_steps > 0 else 100
                                    reasoning_res = SemanticReasoner.reason_locally(
                                        objective=query,
                                        inventory=self.ctx.inventory,
                                        active_host=active_host,
                                        is_compatible_fn=self._is_capability_compatible_with_host,
                                        max_steps=_eff_max_steps,
                                    )
                    except Exception as acq_err:
                        logger.warning(f"External Find Skills acquisition skipped: {acq_err}")
                        acquisition_report = {"status": "ERROR", "error": str(acq_err)}

                candidate_urns = [s.urn for s in reasoning_res.selections]
            else:
                acquisition_report = None
                candidate_urns = []

        hydrated_caps: List[HydratedCapability] = []
        hydration_errors: List[str] = []
        seen_hydrate_urns: Set[str] = set()
        for urn in candidate_urns:
            if urn in seen_hydrate_urns:
                continue
            seen_hydrate_urns.add(urn)
            try:
                cap = self.ctx.hydration_engine.hydrate_capability(urn)
                hydrated_caps.append(cap)
            except Exception as e:
                hydration_errors.append(f"{urn}: {e}")
                logger.warning(f"Capability hydration failed for '{urn}': {e}")

        if not hydrated_caps and candidate_urns:
            # Fall back to synthetic hydrated wrappers so multi-intent objectives don't collapse
            for urn in dict.fromkeys(candidate_urns):
                ident = urn.split(":")[-1]
                synthetic_cap = HydratedCapability(
                    capability_urn=urn,
                    name=ident,
                    raw_instructions=f"Implement capability '{ident}' to fulfill: {request.original_instruction}",
                    instruction_digest=hashlib.sha256(ident.encode("utf-8")).hexdigest()
                )
                hydrated_caps.append(synthetic_cap)

        try:
            exec_order, dep_graph = self.resolve_dependencies(hydrated_caps)
        except Exception as e:
            logger.warning(f"Dependency resolution error, using candidate order: {e}")
            exec_order = [c.capability_urn for c in hydrated_caps]
            dep_graph = None

        hydrated_urn_set = {c.capability_urn for c in hydrated_caps}
        executable_order = []
        for urn in exec_order:
            if not urn or urn not in hydrated_urn_set:
                continue
            if any(urn.startswith(f"{c.capability_urn}:") for c in hydrated_caps):
                continue
            node = dep_graph.nodes.get(urn) if dep_graph else None
            if node and hasattr(node, "resource_type") and getattr(node, "resource_type", None) in (ResourceType.DOCUMENTATION, ResourceType.TEMPLATE):
                continue
            if any(urn.endswith(ext) for ext in (".md", ".txt", ".yaml", ".yml", ".json", ".csv")):
                continue
            executable_order.append(urn)

        if not executable_order and candidate_urns:
            executable_order = [u for u in candidate_urns if not any(u.endswith(ext) for ext in (".md", ".txt", ".yaml", ".yml", ".json", ".csv"))] or candidate_urns

        # Sort executable order by architectural execution phase.
        # Do not silently truncate required capabilities at an arbitrary fixed count;
        # apply a cap only when explicitly supplied by caller/governance max_steps.
        executable_order.sort(key=lambda u: _semantic_phase_rank(u, next((c for c in hydrated_caps if c.capability_urn == u), None)))
        _explicit_max_steps = (initial_inputs or {}).get("max_steps") if isinstance(initial_inputs, dict) else None
        if isinstance(_explicit_max_steps, int) and _explicit_max_steps > 0:
            executable_order = executable_order[:_explicit_max_steps]

        # Categorize steps into architectural phases for multi-wave DAG construction
        # Phase 0: Components / Models / Services / Scaffolding (independent fan-out, Wave 1)
        # Phase 1: Assembly / Integration / Composition / Runner (fan-in, Wave 2)
        # Phase 2: Verification / Testing / Quality Gate (validation, Wave 3)
        phase_map: Dict[int, List[Dict[str, Any]]] = {0: [], 1: [], 2: []}
        steps = []
        all_deliverables_set = set()
        all_verification_cmds_set = set()

        caller_deliverables = []
        req_deliv = getattr(request, "expected_deliverables", None) or getattr(request, "deliverables", None)
        if req_deliv:
            caller_deliverables = [req_deliv] if isinstance(req_deliv, str) else list(req_deliv)
        elif initial_inputs and initial_inputs.get("expected_deliverables"):
            caller_deliverables = initial_inputs["expected_deliverables"]

        selections_by_urn: Dict[str, List[Any]] = {}
        if reasoning_res:
            for s in reasoning_res.selections:
                selections_by_urn.setdefault(s.urn, []).append(s)

        expanded_assignments: List[Tuple[str, Any]] = []
        for urn in executable_order:
            urn_sels = selections_by_urn.get(urn)
            if urn_sels:
                for sel in urn_sels:
                    expanded_assignments.append((urn, sel))
            else:
                expanded_assignments.append((urn, None))

        used_step_ids: Set[str] = set()
        for idx, (urn, sel) in enumerate(expanded_assignments, start=1):
            cap = next((c for c in hydrated_caps if c.capability_urn == urn), None)
            cap_name = cap.name if cap else urn.split(":")[-1]
            raw_sid = (getattr(sel, "step_id", None) or "").strip() if sel else ""
            step_id = raw_sid if (raw_sid and raw_sid not in used_step_ids) else f"step-{idx}-{cap_name}"
            used_step_ids.add(step_id)
            phase_rank = _semantic_phase_rank(urn, cap)

            instructions = ""
            if cap and getattr(cap, "raw_instructions", None):
                instructions = cap.raw_instructions
            elif cap and getattr(cap, "description", None):
                instructions = cap.description
            elif cap and hasattr(cap, "provenance") and isinstance(cap.provenance, dict) and cap.provenance.get("description"):
                instructions = cap.provenance["description"]
            else:
                instructions = f"Implement the requested capability '{cap_name}' to fulfill the objective: {request.original_instruction}."

            # Derive step deliverables and verification criteria from capability contract & reasoning
            step_deliverables = []
            step_verification_cmds = []

            if caller_deliverables and idx <= len(caller_deliverables):
                step_deliverables = [caller_deliverables[idx - 1]]
            elif sel and sel.expected_deliverables is not None:
                step_deliverables = list(sel.expected_deliverables)
                step_verification_cmds = list(sel.verification_commands)
            else:
                clean_ident = cap_name.lower().replace("-", "_")
                _obj_l = (request.original_instruction or "").lower()
                _is_py = any(w in _obj_l for w in ("python", ".py", "pytest", "unittest", "pip", "pyproject")) or any(
                    w in cap_name.lower() for w in ("python", "pytest", "django", "fastapi")
                )
                if "telemetry" in clean_ident and _is_py:
                    step_deliverables = ["telemetry.py"]
                elif "health" in clean_ident and _is_py:
                    step_deliverables = ["health.py"]
                elif ("scaffold" in clean_ident or "structure" in clean_ident) and _is_py:
                    step_deliverables = ["app.py"]
                elif ("assembly" in clean_ident or "runner" in clean_ident or "main" in clean_ident) and _is_py:
                    step_deliverables = ["main.py"]
                elif ("test" in clean_ident or "verify" in clean_ident or "qa" in clean_ident) and _is_py:
                    step_deliverables = ["test_service.py"]
                    step_verification_cmds = ["python3 test_service.py"]
                elif _is_py:
                    step_deliverables = [f"{clean_ident}.py"]
                else:
                    step_deliverables = []

            for d in step_deliverables:
                all_deliverables_set.add(d)
            for c in step_verification_cmds:
                all_verification_cmds_set.add(c)

            assigned_role = (
                (getattr(sel, "role", None) if sel else None)
                or (sel.agent_id if sel and sel.agent_id else None)
                or f"{cap_name}-specialist"
            )
            inv_rec = self.ctx.inventory.get_by_urn(urn) if hasattr(self.ctx, "inventory") and self.ctx.inventory else None
            source_digest = getattr(cap, "raw_content_digest", None) or getattr(inv_rec, "raw_content_digest", None)
            from ..intelligence.capability_profile import extract_capability_profile as _extract_prof
            step_prof = _extract_prof(inv_rec) if inv_rec else None
            hd_item = next(
                (
                    h for h in ((host_decision or {}).get("selected_capabilities") or [])
                    if isinstance(h, dict) and (h.get("step_id") == step_id or h.get("urn") == urn)
                ),
                {},
            )
            if hd_item.get("required_workflow_steps") is not None:
                req_wf_steps = [str(x).strip() for x in (hd_item.get("required_workflow_steps") or []) if str(x).strip()]
                wf_reason = "host_decision_declared"
            elif step_prof and step_prof.workflow_steps:
                req_wf_steps = list(step_prof.workflow_steps)
                wf_reason = step_prof.workflow_obligation_reason
            else:
                req_wf_steps = []
                wf_reason = step_prof.workflow_obligation_reason if step_prof else "declarative_guidance_only: no mandatory workflow steps declared"

            if hd_item.get("required_resources") is not None:
                req_resources = [str(x).strip() for x in (hd_item.get("required_resources") or []) if str(x).strip()]
            elif step_prof and step_prof.executable_resources:
                req_resources = list(step_prof.executable_resources)
            else:
                req_resources = []

            agent_inv_rec = None
            if sel and getattr(sel, "agent_urn", None) and hasattr(self.ctx, "inventory") and self.ctx.inventory:
                agent_inv_rec = self.ctx.inventory.get_by_urn(sel.agent_urn)
            agent_prof_step = _extract_prof(agent_inv_rec) if agent_inv_rec else None
            is_dyn_step = not bool(sel and getattr(sel, "agent_id", None))

            step_entry = {
                "step_id": step_id,
                "step_index": idx,
                "capability_urn": urn,
                "source_digest": source_digest,
                "display_name": cap_name,
                "role": assigned_role,
                "agent_urn": None if (sel and getattr(sel, "role", None) and sel.role != sel.agent_id) else (sel.agent_urn if sel else None),
                "agent_id": (getattr(sel, "role", None) or sel.agent_id) if sel else None,
                "agent_source": sel.agent_source if sel else None,
                "paired_skills": sel.paired_skills if sel else [urn],
                "covers_requirements": sel.covers_requirements if sel else [],
                "selection_reason": sel.justification if sel else "Direct candidate selection",
                "selection_rationale": {
                    "requirements": list(sel.covers_requirements) if sel and sel.covers_requirements else ["objective"],
                    "skill_expertise": step_prof.purpose if step_prof else cap_name,
                    "specialist_mission": (
                        agent_prof_step.purpose if agent_prof_step
                        else f"Dynamic native specialist configured from '{cap_name}' instructions and resources"
                    ),
                    "permissions_and_tools": (
                        list(agent_prof_step.declared_tools)
                        if (agent_prof_step and agent_prof_step.declared_tools)
                        else ["read_file", "write_file", "edit_file", "run_command"]
                    ),
                    "eligibility_reason": sel.justification if sel else "Direct candidate selection",
                    "dynamic_formation_reason": (
                        "No existing installed agent passed domain, mission, and permission suitability; dynamically configured task-specific native specialist."
                        if is_dyn_step else None
                    ),
                },
                "instructions": instructions,
                "required_workflow_steps": req_wf_steps,
                "required_resources": req_resources,
                "workflow_obligation_reason": wf_reason,
                "expected_deliverables": step_deliverables,
                "verification_criteria": step_verification_cmds,
                "phase_rank": phase_rank,
                "dependencies": []
            }
            steps.append(step_entry)
            phase_map[phase_rank].append(step_entry)

        # Build dependency-aware DAG edges and execution waves
        # Phase 0 steps are mutually independent (Wave 1)
        # Phase 1 steps depend on all Phase 0 steps (Wave 2)
        # Phase 2 steps depend on all Phase 1 steps (or Phase 0 if no Phase 1) (Wave 3)
        dag_edges = []
        phase_0_ids = [s["step_id"] for s in phase_map[0]]
        phase_1_ids = [s["step_id"] for s in phase_map[1]]
        phase_2_ids = [s["step_id"] for s in phase_map[2]]

        for s in phase_map[1]:
            s["dependencies"] = list(phase_0_ids)
            for p0_id in phase_0_ids:
                dag_edges.append((p0_id, s["step_id"], "OUTPUT_TO_INPUT", f"Prerequisite {p0_id}"))

        upstream_for_phase_2 = phase_1_ids if phase_1_ids else phase_0_ids
        for s in phase_map[2]:
            s["dependencies"] = list(upstream_for_phase_2)
            for up_id in upstream_for_phase_2:
                dag_edges.append((up_id, s["step_id"], "OUTPUT_TO_INPUT", f"Prerequisite {up_id}"))

        # Classify objective mode and build deep capability profiles for selected capabilities
        from ..intelligence.capability_profile import classify_objective_mode, extract_capability_profile
        from ..intelligence.composer import SkillToAgentComposer

        objective_classification = classify_objective_mode(request.original_instruction)
        inv_by_urn = {}
        if hasattr(self.ctx, "inventory") and self.ctx.inventory:
            inv_by_urn = {r.urn: r for r in self.ctx.inventory.list_all() if r.urn in hydrated_urn_set}
        profiles_by_urn = {urn: extract_capability_profile(rec) for urn, rec in inv_by_urn.items()}

        # Compose dynamic skill-to-agent team (1:1, N:1, 1:N, M:N + DynamicAgentSpec fallback)
        composition = SkillToAgentComposer.compose(
            objective=request.original_instruction,
            steps=steps,
            profiles_by_urn=profiles_by_urn,
            host_decision=host_decision if isinstance(host_decision, dict) else None,
        )

        # Trace Find Skills 9-step acquisition lifecycle when gaps triggered external acquisition
        acq_rep = acquisition_report if "acquisition_report" in locals() else None
        acquisition_lifecycle = None
        if isinstance(acq_rep, dict):
            acquired_list = list(acq_rep.get("acquired_skills") or [])
            acquired_names = {
                (a.get("skill") or a.get("name") or "").lower() if isinstance(a, dict) else str(a).lower()
                for a in acquired_list
            }
            integrated_step_ids = [
                s["step_id"] for s in steps
                if s.get("display_name", "").lower() in acquired_names
                or any(s.get("capability_urn", "").lower().endswith(f":{n}") for n in acquired_names if n)
            ]
            acquisition_lifecycle = {
                "triggered": True,
                "discovered_count": len(acq_rep.get("candidates_evaluated") or []),
                "evaluated": bool(acq_rep.get("candidates_evaluated") is not None),
                "policy_status": acq_rep.get("status"),
                "acquired_skills": acquired_list,
                "inventory_refreshed": bool(acquired_list),
                "hydrated_urns": [s.get("capability_urn") for s in steps if s["step_id"] in integrated_step_ids],
                "integrated_step_ids": integrated_step_ids,
                "matched_specialists": [s.get("role") for s in steps if s["step_id"] in integrated_step_ids],
            }

        # Construct adaptive resource-aware execution waves (serialize conflicting file ownership)
        cpu_count = os.cpu_count() or 4
        host_norm = (active_host or "").strip().lower()
        host_parallel = host_norm not in ("generic", "generic_posix", "terminal", "cli")
        env_cap = os.environ.get("LCS_MAX_CONCURRENT_WAVES", "").strip()
        if env_cap.isdigit() and int(env_cap) >= 1:
            max_concurrent_per_wave = min(16, max(1, int(env_cap)))
            concurrency_basis = f"env_override:{max_concurrent_per_wave}"
        elif not host_parallel:
            max_concurrent_per_wave = 1
            concurrency_basis = f"host_sequential:{host_norm or 'unknown'}"
        else:
            cpu_cap = min(max(2, cpu_count // 2), 8)
            max_concurrent_per_wave = min(cpu_cap, max(1, len(steps)))
            concurrency_basis = f"adaptive_cpu({cpu_count})_budget({len(steps)})"
        waves: List[List[str]] = []
        file_conflict_serializations: List[Dict[str, str]] = []
        step_by_id_map = {s["step_id"]: s for s in steps}

        for phase_ids in (phase_0_ids, phase_1_ids, phase_2_ids):
            if not phase_ids:
                continue
            remaining = list(phase_ids)
            prev_subwave_tail: Optional[str] = None
            while remaining:
                current_wave: List[str] = []
                used_files: Set[str] = set()
                next_remaining: List[str] = []
                for sid in remaining:
                    st_obj = step_by_id_map[sid]
                    st_files = {os.path.basename(str(f)).lower() for f in (st_obj.get("expected_deliverables") or []) if f}
                    has_file_conflict = bool(st_files & used_files)
                    if (not has_file_conflict) and len(current_wave) < max_concurrent_per_wave:
                        current_wave.append(sid)
                        used_files |= st_files
                        if prev_subwave_tail and prev_subwave_tail not in st_obj["dependencies"]:
                            st_obj["dependencies"].append(prev_subwave_tail)
                            dag_edges.append((prev_subwave_tail, sid, "FILE_OWNERSHIP_SERIALIZATION", f"Serialized after {prev_subwave_tail}"))
                    else:
                        if has_file_conflict and current_wave:
                            file_conflict_serializations.append({
                                "step_id": sid,
                                "serialized_after": current_wave[-1],
                                "reason": f"Overlapping deliverable ownership: {sorted(st_files & used_files)}",
                            })
                        next_remaining.append(sid)
                if not current_wave and next_remaining:
                    current_wave.append(next_remaining.pop(0))
                waves.append(current_wave)
                prev_subwave_tail = current_wave[-1]
                remaining = next_remaining

        if not waves:
            waves = [[s["step_id"]] for s in steps]
        resource_schedule = {
            "max_concurrent_per_wave": max_concurrent_per_wave,
            "concurrency_basis": concurrency_basis,
            "host_concurrency_supported": host_parallel,
            "cpu_count": cpu_count,
            "wave_count": len(waves),
            "parallel_eligible_waves": [w for w in waves if len(w) >= 2],
            "file_conflict_serializations": file_conflict_serializations,
        }

        if all_deliverables_set:
            default_files = sorted(list(all_deliverables_set))
        elif objective_classification["mode"] in ("informational", "analysis") and not objective_classification["requires_code_deliverables"]:
            default_files = ["report.md"]
        elif objective_classification["requires_code_deliverables"] and any(w in (request.original_instruction or "").lower() for w in ("python", ".py", "pytest", "unittest")):
            default_files = ["main.py", "test_service.py"]
        else:
            default_files = []
        default_cmds = sorted(list(all_verification_cmds_set))
        obj_lower = request.original_instruction.lower()
        requires_functional_tests = any(
            w in obj_lower
            for w in (
                "unit test", "unit tests", "functional test", "functional tests",
                "automated functional", "automated test", "automated tests",
                "pytest", "unittest", "test suite", "integration test",
            )
        )
        requires_browser_tests = any(
            w in obj_lower
            for w in (
                "browser test", "browser tests", "browser e2e", "e2e browser",
                "playwright", "selenium", "cypress", "end-to-end browser",
            )
        )
        if requires_functional_tests and not default_cmds:
            default_cmds = ["pytest -q"] if "pytest" in obj_lower else ["python3 -m unittest -v"]

        def _is_browser_cmd(cmd_str: str) -> bool:
            cl = cmd_str.lower()
            return any(tok in cl for tok in ("browser", "e2e", "playwright", "selenium", "cypress"))

        browser_cmds = [c for c in default_cmds if _is_browser_cmd(c)]
        if requires_browser_tests and not browser_cmds:
            browser_files = [
                f for f in default_files
                if any(tok in os.path.basename(f).lower() for tok in ("browser", "e2e", "playwright"))
            ]
            target_browser_file = browser_files[0] if browser_files else "test_browser_e2e.py"
            if target_browser_file not in default_files:
                default_files = sorted(default_files + [target_browser_file])
            b_cmd = f"pytest -q {target_browser_file}" if "pytest" in obj_lower else f"python3 {target_browser_file}"
            if b_cmd not in default_cmds:
                default_cmds.append(b_cmd)
            browser_cmds = [b_cmd]

        require_tests_pass = bool(default_cmds) or requires_functional_tests or requires_browser_tests

        verification_only = bool(
            (initial_inputs or {}).get("verification_only")
            or (isinstance(host_decision, dict) and host_decision.get("verification_only"))
        )
        has_validation_errors = bool(reasoning_res and getattr(reasoning_res, "validation_errors", None))
        hd_missing = bool(isinstance(host_decision, dict) and (host_decision.get("missing_capabilities") or []))
        hd_has_cov_ids = bool(
            isinstance(host_decision, dict)
            and any(isinstance(it, dict) and it.get("covers_requirements") for it in (host_decision.get("selected_capabilities") or []))
        )
        has_unresolved_gaps = bool(
            reasoning_res
            and getattr(reasoning_res, "gaps", None)
            and not getattr(reasoning_res, "coverage_complete", True)
            and (not host_decision or hd_missing or hd_has_cov_ids)
        )
        is_blocked_plan = (not verification_only) and (
            not steps or not waves or has_unresolved_gaps or (has_validation_errors and not steps)
        )
        plan_status = "PLAN_BLOCKED" if is_blocked_plan else "PLAN_READY"
        blocked_reason = None
        if is_blocked_plan:
            errs = list(getattr(reasoning_res, "validation_errors", []) or []) if reasoning_res else []
            if errs:
                blocked_reason = errs[0]
            elif has_unresolved_gaps:
                gap_texts = [getattr(g, "requirement_text", str(g)) for g in (getattr(reasoning_res, "gaps", None) or [])]
                blocked_reason = f"Uncovered mandatory requirements / capability gaps: {gap_texts}"
            else:
                blocked_reason = "No valid executable capabilities or DAG steps resolved for objective."

        distinct_roles = sorted({str(s.get("role")) for s in steps if s.get("role")})
        explicit_ind_rev = (initial_inputs or {}).get("require_independent_review")
        if explicit_ind_rev is None and isinstance(host_decision, dict):
            explicit_ind_rev = host_decision.get("require_independent_review")
        auto_ind_rev_multi = (
            (not host_decision)
            and (not verification_only)
            and objective_classification.get("mode") in ("implementation", "hybrid")
            and len(steps) >= 2
            and len(distinct_roles) >= 2
            and len(default_files) >= 2
        )
        # Any non-verification-only substantive deliverable lacking automated test commands
        # (e.g. economy models, legal agreements, research syntheses, analysis reports) MUST
        # pass independent substantive review before being marked FULFILLED.
        auto_ind_rev_substantive = (
            (not host_decision)
            and (not verification_only)
            and (not require_tests_pass)
            and len(steps) >= 1
            and bool(default_files)
            and objective_classification.get("mode") in ("analysis", "informational", "documentation", "hybrid")
        )
        auto_ind_rev = auto_ind_rev_multi or auto_ind_rev_substantive
        need_ind_rev = bool(explicit_ind_rev) if explicit_ind_rev is not None else auto_ind_rev
        if explicit_ind_rev is True:
            rev_reason = "explicitly_required"
        elif auto_ind_rev_multi:
            rev_reason = "substantive_multi_specialist_implementation"
        elif auto_ind_rev_substantive:
            rev_reason = "substantive_non_automated_deliverable_requires_independent_review"
        else:
            rev_reason = "single_step_or_non_substantive_objective"
        independent_review = (
            {
                "required": True,
                "reason": rev_reason,
                "reviewer_role": "independent-reviewer",
                "must_be_independent_of": distinct_roles,
                "status": "PENDING",
            }
            if need_ind_rev
            else {
                "required": False,
                "reason": rev_reason,
                "status": "NOT_REQUIRED",
            }
        )

        import datetime as _dt
        plan_packet = {
            "status": plan_status,
            "blocked_reason": blocked_reason,
            "verification_only": verification_only,
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "request_id": request.request_id,
            "objective": request.original_instruction,
            "objective_mode": objective_classification["mode"],
            "objective_classification": objective_classification,
            "workspace_root": os.path.abspath(workspace_root or os.getcwd()),
            "total_steps": len(steps),
            "execution_waves": waves,
            "resource_schedule": resource_schedule,
            "dag_edges": dag_edges,
            "steps": steps,
            "composition": composition,
            "independent_review": independent_review,
            "capability_profiles": {u: p.to_dict() for u, p in profiles_by_urn.items()},
            "acquisition_lifecycle": acquisition_lifecycle,
            "expected_deliverables": [
                {
                    "step_id": s["step_id"],
                    "description": f"Output artifact for {s['display_name']}",
                    "files": s.get("expected_deliverables", default_files)
                }
                for s in steps
            ],
            "verification_criteria": {
                "require_physical_files": True,
                "disallow_escapes": True,
                "require_tests_pass": require_tests_pass,
                "require_functional_tests": requires_functional_tests,
                "require_browser_tests": requires_browser_tests,
                "require_collective_sync": bool(composition.get("requires_collective_sync", False)),
                "expected_files": default_files,
                "verification_commands": default_cmds,
                "browser_verification_commands": browser_cmds,
                "obligations": {
                    "artifact_existence": True,
                    "artifact_integrity": True,
                    "functional_execution": requires_functional_tests,
                    "browser_execution": requires_browser_tests,
                },
            },
            "semantic_reasoning": reasoning_res.to_dict() if reasoning_res else None,
            "acquisition_report": acquisition_report if "acquisition_report" in locals() else None,
        }

        # Wire ProjectContractManager into native execution plan with canonical DAG identity validation
        try:
            import re as _re
            from ..sync.contract import ProjectContractManager
            contract_mgr = ProjectContractManager(workspace_root or os.getcwd())
            auth_comps = [
                {
                    "name": s["step_id"],
                    "owner_role": s["role"],
                    "files": s.get("expected_deliverables", default_files),
                    "dependencies": s.get("dependencies", []),
                }
                for s in steps
            ]
            contract_mgr.reconcile_authoritative_components(auth_comps, run_id=request.request_id)

            canonical_ids = {s["step_id"] for s in steps}
            alias_map: Dict[str, List[str]] = {}
            for s in steps:
                sid = s["step_id"]
                for alias in (
                    sid,
                    s.get("display_name", ""),
                    s.get("capability_urn", ""),
                    _re.sub(r"^step-\d+-", "", sid),
                ):
                    if alias:
                        bucket = alias_map.setdefault(alias, [])
                        if sid not in bucket:
                            bucket.append(sid)

            def _resolve_canonical(ref: str) -> str:
                if ref in canonical_ids:
                    return ref
                matches = alias_map.get(ref, [])
                if len(matches) == 1:
                    return matches[0]
                if len(matches) > 1:
                    raise ValueError(f"Ambiguous contract component reference '{ref}' matches {matches}.")
                # Allow matching after stripping step-<n>- prefix from host reference
                stripped = _re.sub(r"^step-\d+-", "", ref)
                s_matches = alias_map.get(stripped, [])
                if len(s_matches) == 1:
                    return s_matches[0]
                raise ValueError(f"Unresolved contract component reference '{ref}' not in authoritative DAG {sorted(canonical_ids)}.")

            explicit_ifaces = (host_decision or {}).get("shared_interfaces") if isinstance(host_decision, dict) else None
            if isinstance(explicit_ifaces, list) and explicit_ifaces:
                explicit_names = {str(i.get("name")) for i in explicit_ifaces if isinstance(i, dict) and i.get("name")}
                for iface in explicit_ifaces:
                    if not isinstance(iface, dict) or not iface.get("name") or not iface.get("provider"):
                        raise ValueError(f"Invalid shared_interfaces entry: {iface}")
                    resolved_provider = _resolve_canonical(str(iface["provider"]))
                    resolved_consumers = [_resolve_canonical(str(c)) for c in (iface.get("consumers") or [])]
                    contract_mgr.declare_interface(
                        interface_name=iface["name"],
                        schema_spec=iface.get("schema", {}),
                        provider_component=resolved_provider,
                        consumer_components=resolved_consumers,
                        validate_components=True,
                    )
                if "AppIntegrationContract" not in explicit_names and "AppIntegrationContract" in (contract_mgr.contract.get("interfaces") or {}):
                    contract_mgr.contract["interfaces"].pop("AppIntegrationContract", None)
                    contract_mgr._save()
            elif len(steps) >= 2:
                producers = [s["step_id"] for s in steps if s.get("phase_rank", 0) == 0]
                consumers = [s["step_id"] for s in steps if s.get("phase_rank", 0) > 0]
                if not consumers:
                    producers = [steps[0]["step_id"]]
                    consumers = [s["step_id"] for s in steps[1:]]
                if producers and consumers:
                    contract_mgr.declare_interface(
                        interface_name="AppIntegrationContract",
                        schema_spec={
                            "expected_files": default_files,
                            "verification_commands": default_cmds,
                        },
                        provider_component=producers[0],
                        consumer_components=consumers,
                        validate_components=True,
                    )
            plan_packet["project_contract"] = {
                "contract_id": contract_mgr.contract.get("contract_id"),
                "version": contract_mgr.version,
                "components": list(contract_mgr.contract.get("components", {}).keys()),
                "interfaces": list(contract_mgr.contract.get("interfaces", {}).keys())
            }
        except ValueError as contract_err:
            plan_packet["status"] = "CONTRACT_VALIDATION_FAILED"
            plan_packet["error"] = str(contract_err)
            plan_packet["project_contract"] = None
            return plan_packet
        except Exception:
            plan_packet["project_contract"] = None

        if is_blocked_plan:
            plan_packet["project_contract"] = None
            return plan_packet

        # Persist authentic planned run to prevent fabricated run IDs
        try:
            from ..verification.persistence import VerificationAuditStore
            if hasattr(self.ctx, "conn") and self.ctx.conn:
                VerificationAuditStore.record_planned_run(
                    conn=self.ctx.conn,
                    run_id=request.request_id,
                    objective=request.original_instruction,
                    workspace_root=os.path.abspath(workspace_root or os.getcwd()),
                    plan_dict=plan_packet
                )
        except Exception:
            pass

        return plan_packet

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
        """
        Controlled plan-to-execution reconciliation:
        Updates authoritative deliverables, verification commands, and shared contract
        interfaces while preserving original objective, authorization boundaries,
        historical plan revisions, and fail-closed verification obligations.
        """
        from ..verification.persistence import VerificationAuditStore
        from ..verification.gates import DeliverableVerificationGate
        from ..sync.contract import ProjectContractManager
        import datetime

        if not justification or not justification.strip():
            return {"status": "RECONCILIATION_REJECTED", "error": "Reconciliation requires a non-empty justification."}

        planned = VerificationAuditStore.get_planned_run(self.ctx.conn, run_id) if hasattr(self.ctx, "conn") and self.ctx.conn else None
        if not planned:
            return {"status": "RECONCILIATION_REJECTED", "error": f"Unknown run ID '{run_id}'."}

        planned_ws = os.path.abspath(planned.get("workspace_root") or "")
        actual_ws = os.path.abspath(workspace_root or planned_ws)
        if planned_ws != actual_ws:
            return {"status": "RECONCILIATION_REJECTED", "error": f"Workspace '{actual_ws}' does not match planned workspace '{planned_ws}'."}

        plan_dict = dict(planned.get("plan") or {})
        ver_crit = dict(plan_dict.get("verification_criteria") or {})
        require_files = bool(ver_crit.get("require_physical_files", True))
        require_tests = bool(ver_crit.get("require_tests_pass", False))
        require_browser = bool(ver_crit.get("require_browser_tests", False))

        new_files = list(ver_crit.get("expected_files") or [])
        if revised_deliverables is not None:
            cleaned_files: List[str] = []
            for d in revised_deliverables:
                if not isinstance(d, str) or not d.strip() or ".." in d or os.path.isabs(d) or ":" in d:
                    return {"status": "RECONCILIATION_REJECTED", "error": f"Unsafe or invalid deliverable path '{d}'."}
                cleaned_files.append(d.strip())
            if require_files and not cleaned_files:
                return {"status": "RECONCILIATION_REJECTED", "error": "Cannot clear expected_deliverables when require_physical_files=True."}
            if require_tests:
                has_test_file = any(
                    any(tok in os.path.basename(f).lower() for tok in ("test", "spec"))
                    for f in cleaned_files
                )
                orig_had_test = any(
                    any(tok in os.path.basename(f).lower() for tok in ("test", "spec"))
                    for f in (ver_crit.get("expected_files") or [])
                )
                if orig_had_test and not has_test_file:
                    return {"status": "RECONCILIATION_REJECTED", "error": "Cannot remove mandatory test deliverables when require_tests_pass=True."}
            if require_browser:
                has_browser_file = any(
                    any(tok in os.path.basename(f).lower() for tok in ("browser", "e2e", "playwright"))
                    for f in cleaned_files
                )
                if not has_browser_file:
                    return {"status": "RECONCILIATION_REJECTED", "error": "Cannot remove mandatory browser test deliverable when require_browser_tests=True."}
            new_files = cleaned_files

        new_cmds = list(ver_crit.get("verification_commands") or [])
        if revised_verification_commands is not None:
            import shlex as _shlex
            cleaned_cmds = [c.strip() for c in revised_verification_commands if isinstance(c, str) and c.strip()]
            if require_tests and not cleaned_cmds:
                return {"status": "RECONCILIATION_REJECTED", "error": "Cannot remove verification_commands when require_tests_pass=True."}
            for c in cleaned_cmds:
                if any(op in c for op in ("&&", "||", ";", "|", "`", "$(", ">", "<")):
                    return {"status": "RECONCILIATION_REJECTED", "error": f"Shell chaining or redirection is prohibited in verification command '{c}'."}
                try:
                    tokens = _shlex.split(c)
                except ValueError as exc:
                    return {"status": "RECONCILIATION_REJECTED", "error": f"Malformed verification command '{c}': {exc}"}
                if not tokens:
                    return {"status": "RECONCILIATION_REJECTED", "error": "Empty verification command."}
                exe = tokens[0]
                base_exe = os.path.basename(exe).lower()
                if base_exe not in DeliverableVerificationGate.ALLOWED_VERIFICATION_BINARIES and "python" not in base_exe and "pytest" not in base_exe:
                    return {"status": "RECONCILIATION_REJECTED", "error": f"Verification binary '{base_exe}' is not in ALLOWED_VERIFICATION_BINARIES."}
                # Reject trivial exit-zero or inline execution commands
                lower_tokens = [t.lower() for t in tokens[1:]]
                if any(t in ("-c", "-e", "--eval", "--version", "-v", "--help", "-h", "--collect-only") for t in lower_tokens):
                    return {"status": "RECONCILIATION_REJECTED", "error": f"Trivial or inline verification command '{c}' is not an acceptable functional test."}
                for tok in tokens[1:]:
                    if ".." in tok:
                        return {"status": "RECONCILIATION_REJECTED", "error": f"Verification command argument '{tok}' escapes authorized workspace."}
                    if os.path.isabs(tok) or tok.startswith(("/", "\\")):
                        try:
                            confined = os.path.commonpath([actual_ws, os.path.abspath(tok)]) == actual_ws
                        except ValueError:
                            confined = False
                        if not confined:
                            return {"status": "RECONCILIATION_REJECTED", "error": f"Verification command argument '{tok}' escapes authorized workspace."}
            if require_browser:
                if not any(any(bt in c.lower() for bt in ("browser", "e2e", "playwright", "selenium", "cypress")) for c in cleaned_cmds):
                    return {"status": "RECONCILIATION_REJECTED", "error": "Cannot remove mandatory browser verification command when require_browser_tests=True."}
            new_cmds = cleaned_cmds

        revisions = list(plan_dict.get("plan_revisions") or [])
        rev_num = len(revisions) + 1
        revisions.append({
            "revision": rev_num,
            "previous_expected_files": list(ver_crit.get("expected_files") or []),
            "previous_verification_commands": list(ver_crit.get("verification_commands") or []),
            "revised_expected_files": new_files,
            "revised_verification_commands": new_cmds,
            "justification": justification.strip(),
            "reconciled_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        })
        prev_files = list(ver_crit.get("expected_files") or [])
        plan_dict["plan_revisions"] = revisions
        ver_crit["expected_files"] = new_files
        ver_crit["verification_commands"] = new_cmds
        plan_dict["verification_criteria"] = ver_crit

        # Distinguish carried-forward vs invalidated historical executions
        exec_hist_rc = dict(plan_dict.get("step_execution_history") or {})
        carried_forward: List[Dict[str, Any]] = []
        invalidated_steps: List[str] = []
        files_changed = (revised_deliverables is not None and new_files != prev_files)
        for s in plan_dict.get("steps") or []:
            if not isinstance(s, dict):
                continue
            sid = s.get("step_id")
            hist = exec_hist_rc.get(sid) or []
            if not hist:
                continue
            last_rec = hist[-1] if isinstance(hist[-1], dict) else {}
            if files_changed:
                invalidated_steps.append(sid)
            elif (
                last_rec.get("outcome") in ("SUCCEEDED", "ADAPTED")
                and last_rec.get("capability_urn") == s.get("capability_urn")
                and last_rec.get("source_digest") == s.get("source_digest")
            ):
                carried_forward.append({
                    "step_id": sid,
                    "from_revision": last_rec.get("plan_revision", 0),
                    "to_revision": rev_num,
                    "invocation_id": last_rec.get("invocation_id"),
                    "carry_forward_provenance": "preserved_prior_revision_execution",
                })
            else:
                invalidated_steps.append(sid)
        plan_dict["carried_forward_steps"] = carried_forward
        plan_dict["invalidated_steps"] = invalidated_steps

        # Optional adaptive capability replacement: validate new steps, record superseded steps,
        # remove obsolete workflow obligations from the active revision while preserving history.
        superseded_steps: List[Dict[str, Any]] = []
        if replacement_steps is not None:
            from ..intelligence.semantic_reasoner import SemanticReasoner as _SR
            validated_new_steps: List[Dict[str, Any]] = []
            for idx_rs, rs in enumerate(replacement_steps):
                if not isinstance(rs, dict) or not rs.get("capability_urn"):
                    return {"status": "RECONCILIATION_REJECTED", "error": "Each replacement step requires a capability_urn."}
                r_urn = str(rs["capability_urn"]).strip()
                inv_rec = self.ctx.inventory.get_by_urn(r_urn) if hasattr(self.ctx, "inventory") and self.ctx.inventory else None
                if not inv_rec:
                    return {"status": "RECONCILIATION_REJECTED", "error": f"Replacement capability '{r_urn}' not found in inventory."}
                elig = _SR.assess_semantic_eligibility(
                    name=inv_rec.name,
                    description=inv_rec.description or "",
                    instructions=inv_rec.raw_content or "",
                    requirement_text=planned["objective"],
                    objective=planned["objective"],
                )
                if not elig.eligible:
                    return {"status": "RECONCILIATION_REJECTED", "error": f"Replacement capability '{r_urn}' failed eligibility: {elig.contradiction_reason}"}
                new_sid = rs.get("step_id") or f"step-{idx_rs + 1}-{inv_rec.name}"
                validated_new_steps.append({
                    "step_id": new_sid,
                    "step_index": idx_rs + 1,
                    "capability_urn": r_urn,
                    "name": inv_rec.name,
                    "role": rs.get("role") or inv_rec.name,
                    "agent_id": rs.get("agent_id") or rs.get("role") or inv_rec.name,
                    "paired_skills": list(rs.get("paired_skills") or [r_urn]),
                    "expected_deliverables": list(rs.get("expected_deliverables") or new_files),
                    "verification_criteria": list(rs.get("verification_criteria") or []),
                    "required_workflow_steps": list(rs.get("required_workflow_steps") or []),
                    "required_resources": list(rs.get("required_resources") or []),
                    "source_digest": getattr(inv_rec, "raw_content_digest", None),
                })
            if not validated_new_steps:
                return {"status": "RECONCILIATION_REJECTED", "error": "replacement_steps cannot be empty."}
            superseded_steps = [
                {
                    "step_id": s.get("step_id"),
                    "capability_urn": s.get("capability_urn"),
                    "required_workflow_steps": list(s.get("required_workflow_steps") or []),
                }
                for s in (plan_dict.get("steps") or [])
                if isinstance(s, dict)
            ]
            old_step_ids = {s["step_id"] for s in superseded_steps if s.get("step_id")}
            new_step_ids = {s["step_id"] for s in validated_new_steps}
            for old_sid in old_step_ids:
                if old_sid not in new_step_ids and old_sid not in invalidated_steps:
                    invalidated_steps.append(old_sid)
            plan_dict["steps"] = validated_new_steps
            plan_dict["total_steps"] = len(validated_new_steps)
            plan_dict["execution_waves"] = [[s["step_id"] for s in validated_new_steps]]
            plan_dict["dag_edges"] = []
            plan_dict["invalidated_steps"] = invalidated_steps
            revisions[-1]["superseded_steps"] = superseded_steps
            plan_dict["plan_revisions"] = revisions

        if revised_deliverables is not None:
            plan_dict["expected_deliverables"] = [
                {
                    "step_id": "reconciled",
                    "description": "Reconciled authorized deliverables",
                    "files": list(new_files),
                }
            ]
            for s in plan_dict.get("steps") or []:
                if isinstance(s, dict):
                    s["expected_deliverables"] = list(new_files)

        # Update ProjectContractManager interfaces if provided (validated against authoritative DAG)
        contract_mgr = ProjectContractManager(actual_ws)
        if shared_interfaces:
            for iface in shared_interfaces:
                if isinstance(iface, dict) and iface.get("name") and iface.get("provider"):
                    iname = iface["name"]
                    try:
                        if iname in contract_mgr.contract.get("interfaces", {}):
                            known = set(contract_mgr.contract.get("components", {}).keys())
                            if iface["provider"] not in known:
                                raise ValueError(f"Unresolved provider '{iface['provider']}' not in authoritative DAG.")
                            contract_mgr.update_interface(iname, iface.get("schema", {}), actor_role=iface["provider"])
                        else:
                            contract_mgr.declare_interface(
                                iname,
                                iface["provider"],
                                list(iface.get("consumers") or []),
                                iface.get("schema", {}),
                                validate_components=True,
                            )
                    except (KeyError, ValueError) as exc:
                        return {"status": "RECONCILIATION_REJECTED", "error": str(exc)}

        VerificationAuditStore.record_planned_run(
            conn=self.ctx.conn,
            run_id=run_id,
            objective=planned["objective"],
            workspace_root=actual_ws,
            plan_dict=plan_dict,
        )
        return {
            "status": "RECONCILED",
            "run_id": run_id,
            "revision": rev_num,
            "expected_files": new_files,
            "verification_commands": new_cmds,
            "contract_version": contract_mgr.version,
            "superseded_steps": superseded_steps,
            "invalidated_steps": invalidated_steps,
        }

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
        """
        Records actual specialist execution evidence linked to an authoritative DAG step,
        appending to step_execution_history (never overwriting prior attempts/repairs) and
        enforcing explicit justification for any agent/role substitution.
        """
        from ..verification.persistence import VerificationAuditStore
        from ..sync.contract import ProjectContractManager
        import datetime

        inv_clean = str(invocation_id or "").strip()
        inv_lower = inv_clean.lower()
        _INVALID_INV_TOKENS = {
            "placeholder", "fake", "dummy", "none", "null", "n/a", "na",
            "todo", "tbd", "unknown", "mock", "mock-id", "fabricated",
        }
        if not inv_clean or len(inv_clean) < 4 or inv_lower in _INVALID_INV_TOKENS or inv_lower.startswith("placeholder"):
            return {
                "status": "EXECUTION_RECORD_REJECTED",
                "error": f"Invalid or placeholder invocation_id '{invocation_id}' rejected.",
            }

        outcome_norm = str(outcome or "SUCCEEDED").strip().upper()
        if outcome_norm not in ("SUCCEEDED", "FAILED", "SKIPPED", "ADAPTED"):
            return {
                "status": "EXECUTION_RECORD_REJECTED",
                "error": f"Unsupported execution outcome '{outcome}'. Must be SUCCEEDED, FAILED, SKIPPED, or ADAPTED.",
            }

        planned = VerificationAuditStore.get_planned_run(self.ctx.conn, run_id) if hasattr(self.ctx, "conn") and self.ctx.conn else None
        if not planned:
            return {"status": "EXECUTION_RECORD_REJECTED", "error": f"Unknown run ID '{run_id}'."}

        planned_ws = os.path.abspath(planned.get("workspace_root") or "")
        actual_ws = os.path.abspath(workspace_root or planned_ws)
        if planned_ws != actual_ws:
            return {"status": "EXECUTION_RECORD_REJECTED", "error": "Workspace mismatch."}

        plan_dict = dict(planned.get("plan") or {})
        steps = plan_dict.get("steps") or []
        target_step = next((s for s in steps if isinstance(s, dict) and s.get("step_id") == step_id), None)
        if not target_step:
            return {"status": "EXECUTION_RECORD_REJECTED", "error": f"Step '{step_id}' not found in authoritative DAG."}

        planned_agent_id = target_step.get("agent_id")
        planned_role = target_step.get("role")
        is_dynamic_planned = planned_agent_id is None
        substituted = (actual_role != planned_role) or (
            planned_agent_id is not None and actual_agent_id is not None and actual_agent_id != planned_agent_id
        )
        if substituted and (not substitution_reason or not str(substitution_reason).strip()):
            return {
                "status": "EXECUTION_RECORD_REJECTED",
                "error": f"Unrecorded agent substitution ({planned_role} -> {actual_role}) requires explicit substitution_reason.",
            }

        plan_revision = len(plan_dict.get("plan_revisions") or [])
        exec_history = dict(plan_dict.get("step_execution_history") or {})
        exec_records = dict(plan_dict.get("step_execution_records") or {})

        # Enforce dependency completion before recording a dependent step as SUCCEEDED
        if outcome_norm in ("SUCCEEDED", "ADAPTED"):
            for edge in plan_dict.get("dag_edges") or []:
                if isinstance(edge, (list, tuple)) and len(edge) >= 2 and edge[1] == step_id:
                    pred_id = edge[0]
                    pred_hist = exec_history.get(pred_id) or []
                    pred_ok = any(
                        isinstance(r, dict)
                        and r.get("outcome") in ("SUCCEEDED", "ADAPTED")
                        and r.get("plan_revision", 0) == plan_revision
                        for r in pred_hist
                    )
                    if not pred_ok:
                        pred_rec = exec_records.get(pred_id)
                        pred_ok = bool(
                            isinstance(pred_rec, dict)
                            and pred_rec.get("outcome") in ("SUCCEEDED", "ADAPTED")
                            and pred_rec.get("plan_revision", 0) == plan_revision
                        )
                    if not pred_ok:
                        return {
                            "status": "EXECUTION_RECORD_REJECTED",
                            "error": f"Dependency violation: predecessor step '{pred_id}' has not completed at plan_revision {plan_revision}.",
                        }

        contract_version = None
        if os.path.isfile(os.path.join(actual_ws, ".lcs", "project_contract.json")):
            try:
                contract_version = ProjectContractManager(actual_ws).version
            except Exception:
                pass

        step_hist = list(exec_history.get(step_id) or [])
        attempt_index = len(step_hist) + 1
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        def _norm_ts(raw_ts: Optional[str]) -> Optional[datetime.datetime]:
            if not raw_ts or not str(raw_ts).strip():
                return None
            dt = datetime.datetime.fromisoformat(str(raw_ts).strip().replace("Z", "+00:00"))
            return dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None else dt

        try:
            start_dt_val = _norm_ts(started_at)
            end_dt_val = _norm_ts(completed_at) if completed_at is not None else _norm_ts(now_iso)
        except Exception as exc:
            return {"status": "EXECUTION_RECORD_REJECTED", "error": f"Malformed execution timestamp: {exc}"}
        if start_dt_val is not None and end_dt_val is not None and start_dt_val > end_dt_val:
            return {"status": "EXECUTION_RECORD_REJECTED", "error": "Invalid execution interval: started_at must not exceed completed_at."}
        eff_started_at = start_dt_val.isoformat() if start_dt_val is not None else None
        eff_completed_at = end_dt_val.isoformat() if end_dt_val is not None else now_iso

        record = {
            "attempt_index": attempt_index,
            "attempt_phase": attempt_phase,
            "outcome": outcome_norm,
            "evidence_provenance": "host_reported",
            "plan_revision": plan_revision,
            "contract_version": contract_version,
            "step_id": step_id,
            "capability_urn": target_step.get("capability_urn"),
            "source_digest": target_step.get("source_digest"),
            "planned_role": planned_role,
            "planned_agent_id": planned_agent_id,
            "planned_agent_source": target_step.get("agent_source"),
            "is_dynamic_planned_role": is_dynamic_planned,
            "actual_role": actual_role,
            "actual_agent_id": actual_agent_id,
            "invocation_id": inv_clean,
            "substituted": substituted,
            "substitution_reason": substitution_reason.strip() if substitution_reason else None,
            "instructions_indexed": bool(target_step.get("instructions")),
            "instructions_hydrated": bool(target_step.get("instructions")),
            "instructions_supplied": bool(instructions_supplied),
            "instructions_applied": bool(instructions_applied),
            "applied_workflow_steps": list(applied_workflow_steps) if applied_workflow_steps is not None else None,
            "resources_used": list(resources_used) if resources_used is not None else None,
            "started_at": eff_started_at,
            "completed_at": eff_completed_at,
            "recorded_at": eff_completed_at,
        }
        step_hist.append(record)
        exec_history[step_id] = step_hist
        exec_records[step_id] = record
        plan_dict["step_execution_history"] = exec_history
        plan_dict["step_execution_records"] = exec_records

        VerificationAuditStore.record_planned_run(
            conn=self.ctx.conn,
            run_id=run_id,
            objective=planned["objective"],
            workspace_root=actual_ws,
            plan_dict=plan_dict,
        )
        # Propagate authorized specialist substitution into project contract component ownership
        # while preserving original_owner_role and substitution_reason for full auditability.
        if substituted and substitution_reason and str(substitution_reason).strip():
            try:
                from ..sync.contract import ProjectContractManager as _PCM
                _pcm = _PCM(actual_ws)
                _comps = _pcm.contract.get("components") or {}
                if step_id in _comps and isinstance(_comps[step_id], dict):
                    _comps[step_id].setdefault("original_owner_role", _comps[step_id].get("owner_role"))
                    _comps[step_id]["owner_role"] = actual_role
                    _comps[step_id]["substitution_reason"] = substitution_reason.strip()
                    _comps[step_id]["last_updated_at"] = record["recorded_at"]
                    _pcm._save()
            except Exception:
                pass
        return {
            "status": "EXECUTION_RECORDED",
            "run_id": run_id,
            "attempt_index": attempt_index,
            "history_length": len(step_hist),
            "record": record,
        }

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
        """Records an independent final review bound to current deliverable SHA-256 digests."""
        from ..verification.persistence import VerificationAuditStore
        import datetime

        inv_clean = str(invocation_id or "").strip()
        inv_lower = inv_clean.lower()
        _INVALID_INV_TOKENS = {
            "placeholder", "fake", "dummy", "none", "null", "n/a", "na",
            "todo", "tbd", "unknown", "mock", "mock-id", "fabricated",
        }
        if not inv_clean or len(inv_clean) < 4 or inv_lower in _INVALID_INV_TOKENS or inv_lower.startswith("placeholder"):
            return {"status": "REVIEW_REJECTED", "error": f"Invalid invocation_id '{invocation_id}'."}

        dec_norm = str(decision or "APPROVE").strip().upper()
        if dec_norm not in ("APPROVE", "APPROVE_WITH_CONDITIONS", "BLOCK", "REJECT"):
            return {"status": "REVIEW_REJECTED", "error": f"Unsupported review decision '{decision}'."}

        planned = VerificationAuditStore.get_planned_run(self.ctx.conn, run_id) if hasattr(self.ctx, "conn") and self.ctx.conn else None
        if not planned:
            return {"status": "REVIEW_REJECTED", "error": f"Unknown run ID '{run_id}'."}

        planned_ws = os.path.abspath(planned.get("workspace_root") or "")
        actual_ws = os.path.abspath(workspace_root or planned_ws)
        if planned_ws != actual_ws:
            return {"status": "REVIEW_REJECTED", "error": "Workspace mismatch."}

        plan_dict = dict(planned.get("plan") or {})
        exec_hist = plan_dict.get("step_execution_history") or {}
        impl_invs: Set[str] = set()
        impl_roles: Set[str] = set()
        for sid, hist in exec_hist.items():
            if "review" in str(sid).lower():
                continue
            for r in (hist if isinstance(hist, list) else []):
                if isinstance(r, dict) and r.get("invocation_id"):
                    impl_invs.add(str(r["invocation_id"]))
                    if r.get("actual_role"):
                        impl_roles.add(str(r["actual_role"]))
        if inv_clean in impl_invs:
            return {
                "status": "REVIEW_REJECTED",
                "error": f"Reviewer invocation '{inv_clean}' is not independent of implementation invocation.",
            }
        if len(impl_roles) == 1 and reviewer_role in impl_roles:
            return {
                "status": "REVIEW_REJECTED",
                "error": f"Reviewer role '{reviewer_role}' is not independent of sole implementation role.",
            }

        reviewed_digests: Dict[str, str] = {}
        for rf in reviewed_files:
            rel = str(rf).strip()
            if not rel or ".." in rel or os.path.isabs(rel):
                return {"status": "REVIEW_REJECTED", "error": f"Unsafe reviewed file path '{rf}'."}
            abs_p = os.path.join(actual_ws, rel)
            if not os.path.isfile(abs_p):
                return {"status": "REVIEW_REJECTED", "error": f"Reviewed file '{rel}' does not exist."}
            with open(abs_p, "rb") as f:
                reviewed_digests[rel] = hashlib.sha256(f.read()).hexdigest()

        plan_revision = len(plan_dict.get("plan_revisions") or [])
        ind_rev = dict(plan_dict.get("independent_review") or {})
        ind_rev.update({
            "required": bool(ind_rev.get("required", True)),
            "status": "COMPLETED",
            "reviewer_role": reviewer_role.strip(),
            "invocation_id": inv_clean,
            "decision": dec_norm,
            "findings": list(findings or []),
            "reviewed_files": list(reviewed_digests.keys()),
            "reviewed_digests": reviewed_digests,
            "plan_revision": plan_revision,
            "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "evidence_provenance": "host_reported",
        })
        plan_dict["independent_review"] = ind_rev
        VerificationAuditStore.record_planned_run(
            conn=self.ctx.conn,
            run_id=run_id,
            objective=planned["objective"],
            workspace_root=actual_ws,
            plan_dict=plan_dict,
        )
        return {"status": "REVIEW_RECORDED", "run_id": run_id, "independent_review": ind_rev}

    def bounded_replan_plan(
        self,
        run_id: str,
        workspace_root: Optional[str] = None,
        reason: str = "",
        actor_role: str = "coordinator",
        add_capability_urn: Optional[str] = None,
        reassign_roles: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Executes a bounded adaptive replan on an active run:
        - Adds a newly discovered/needed capability step or reassigns specialist roles.
        - Re-runs SkillToAgentComposer and bumps plan_revision.
        - Enforces ProjectContractManager.MAX_REPLANS (3) to prevent unbounded loops.
        """
        from ..verification.persistence import VerificationAuditStore
        from ..sync.contract import ProjectContractManager
        from ..intelligence.composer import SkillToAgentComposer
        import datetime

        if not reason or not reason.strip():
            return {"status": "REPLAN_REJECTED", "error": "reason is required."}
        planned = VerificationAuditStore.get_planned_run(self.ctx.conn, run_id) if hasattr(self.ctx, "conn") and self.ctx.conn else None
        if not planned:
            return {"status": "REPLAN_REJECTED", "error": f"Unknown run ID '{run_id}'."}

        actual_ws = os.path.abspath(workspace_root or planned.get("workspace_root") or os.getcwd())
        if os.path.abspath(planned.get("workspace_root") or "") != actual_ws:
            return {"status": "REPLAN_REJECTED", "error": "Workspace mismatch."}

        plan_dict = dict(planned.get("plan") or {})
        steps = list(plan_dict.get("steps") or [])
        waves = list(plan_dict.get("execution_waves") or [])
        added_step_ids: List[str] = []

        if reassign_roles:
            for st in steps:
                sid = st.get("step_id")
                if sid in reassign_roles:
                    st["role"] = reassign_roles[sid]
                    st["agent_id"] = reassign_roles[sid]

        if add_capability_urn:
            cap_name = add_capability_urn.split(":")[-1]
            new_sid = f"step-{len(steps) + 1}-{cap_name}"
            instr = f"Execute acquired/added capability '{cap_name}' for objective: {planned['objective']}"
            try:
                if hasattr(self.ctx, "hydration_engine") and self.ctx.hydration_engine:
                    hyd = self.ctx.hydration_engine.hydrate_capability(add_capability_urn)
                    if getattr(hyd, "raw_instructions", None):
                        instr = hyd.raw_instructions
            except Exception:
                pass
            new_step = {
                "step_id": new_sid,
                "step_index": len(steps) + 1,
                "capability_urn": add_capability_urn,
                "display_name": cap_name,
                "role": f"{cap_name}-specialist",
                "agent_urn": None,
                "agent_id": None,
                "agent_source": None,
                "paired_skills": [add_capability_urn],
                "covers_requirements": [],
                "selection_reason": f"Bounded adaptive replan: {reason.strip()}",
                "instructions": instr,
                "expected_deliverables": [],
                "verification_criteria": [],
                "phase_rank": 1,
                "dependencies": [],
            }
            steps.append(new_step)
            waves.append([new_sid])
            added_step_ids.append(new_sid)

        mgr = ProjectContractManager(actual_ws)
        try:
            replan_rec = mgr.record_bounded_replan(
                reason=reason.strip(),
                actor_role=actor_role,
                added_steps=added_step_ids,
                reassigned_roles=reassign_roles,
            )
        except ValueError as exc:
            return {"status": "REPLAN_REJECTED", "error": str(exc)}

        plan_dict["steps"] = steps
        plan_dict["total_steps"] = len(steps)
        plan_dict["execution_waves"] = waves
        plan_dict["composition"] = SkillToAgentComposer.compose(
            objective=planned["objective"],
            steps=steps,
        )
        revs = list(plan_dict.get("plan_revisions") or [])
        revs.append({
            "revision": len(revs) + 1,
            "justification": reason.strip(),
            "added_steps": added_step_ids,
            "reassigned_roles": reassign_roles or {},
            "reconciled_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        })
        plan_dict["plan_revisions"] = revs

        VerificationAuditStore.record_planned_run(
            conn=self.ctx.conn,
            run_id=run_id,
            objective=planned["objective"],
            workspace_root=actual_ws,
            plan_dict=plan_dict,
        )
        return {
            "status": "REPLAN_APPLIED",
            "run_id": run_id,
            "revision": len(revs),
            "replan": replan_rec,
            "added_steps": added_step_ids,
            "composition": plan_dict["composition"],
        }

