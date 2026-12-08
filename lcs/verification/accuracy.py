"""
Accuracy Intelligence — Independent Result & Evidence Evaluation
================================================================
Evaluates final outcomes independently of specialist consensus or team size:
- For informational/research objectives: evaluates factual claims, supporting
  evidence/source coverage, contradictions, uncertainty disclosure, and
  unresolved challenger objections.
- For implementation objectives: evaluates functional correctness, requirement
  coverage, integration consistency, and automated test results.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


class AccuracyEvaluator:
    """Independent quality and accuracy evaluator for Call Me outcomes."""

    @classmethod
    def evaluate(
        cls,
        objective_mode: str,
        deliverable_verified: bool,
        orchestration_verified: bool,
        sync_verified: bool,
        plan_obj: Optional[Dict[str, Any]] = None,
        informational_report: Optional[Dict[str, Any]] = None,
        collective_contributions: Optional[List[Dict[str, Any]]] = None,
        require_tests_pass: bool = False,
        functional_verified: bool = True,
    ) -> Dict[str, Any]:
        """
        Produces an independent accuracy verdict.
        Never equates specialist consensus or agent count with correctness.
        """
        plan_obj = plan_obj or {}
        collective_contributions = collective_contributions or []
        issues: List[str] = []

        # 1. Check unresolved challenger / error objections on collective board
        unresolved_errors = [
            c for c in collective_contributions
            if c.get("kind") == "error" and not (c.get("payload") or {}).get("resolved", False)
        ]
        if unresolved_errors:
            topics = [e.get("topic", "unnamed_error") for e in unresolved_errors]
            issues.append(f"Unresolved specialist/challenger error objections: {topics}")

        # 2. Check requirement coverage from semantic_reasoning if available
        sr = plan_obj.get("semantic_reasoning") or {}
        reqs = sr.get("requirements") or []
        sels = sr.get("selections") or []
        covered_ids = {
            rid for s in sels for rid in (s.get("covers_requirements") or [])
        }
        req_coverage_ratio = (len(covered_ids) / len(reqs)) if reqs else 1.0

        # 3. Mode-specific evaluation
        if objective_mode in ("informational", "analysis") and informational_report is not None:
            claims = informational_report.get("claims") or []
            sources = informational_report.get("sources") or []
            contradictions = informational_report.get("contradictions") or []
            uncertainty_disclosed = bool(informational_report.get("uncertainty_disclosed", False))

            if not claims:
                issues.append("Informational evaluation requires explicit factual claims.")
            unsupported = [
                c.get("claim", str(c))[:80]
                for c in claims
                if isinstance(c, dict) and not (c.get("sources") or c.get("evidence"))
            ]
            if unsupported:
                issues.append(f"Unsupported factual claims lacking source/evidence: {unsupported}")
            if not sources:
                issues.append("No reliable supporting sources recorded for informational objective.")
            if contradictions and not uncertainty_disclosed:
                issues.append("Contradictions detected without explicit uncertainty disclosure.")

            accuracy_verified = len(issues) == 0 and orchestration_verified and sync_verified
            return {
                "accuracy_verified": accuracy_verified,
                "evaluation_mode": objective_mode,
                "requirement_coverage_ratio": round(req_coverage_ratio, 3),
                "claim_count": len(claims),
                "source_count": len(sources),
                "contradiction_count": len(contradictions),
                "uncertainty_disclosed": uncertainty_disclosed,
                "issues": issues,
            }

        # Implementation / documentation / hybrid evaluation
        if not deliverable_verified:
            issues.append("Physical deliverable verification failed.")
        if require_tests_pass and not functional_verified:
            issues.append("Mandatory functional test suite did not pass.")
        if not orchestration_verified:
            issues.append("Mandatory specialist orchestration completion check failed.")
        if not sync_verified:
            issues.append("Shared-contract synchronization consistency check failed.")

        accuracy_verified = len(issues) == 0
        return {
            "accuracy_verified": accuracy_verified,
            "evaluation_mode": objective_mode,
            "requirement_coverage_ratio": round(req_coverage_ratio, 3),
            "unresolved_error_count": len(unresolved_errors),
            "issues": issues,
        }
