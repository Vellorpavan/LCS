"""
Call Me — Host-Assisted Semantic Reasoning & Requirement Coverage Validator
==========================================================================
Provides:
1. Generalized objective-to-requirement decomposition across arbitrary domains.
2. Compact candidate brief generation (skills + installed agents, scripts,
   references, prerequisites, and limitations) for host AI reasoning.
3. Deterministic validation & governance gating over host-assisted decisions
   (never blindly trusting host-generated capability IDs or instructions).
4. Deterministic local semantic reasoning fallback when host reasoning is
   unavailable, pairing existing installed agents with complementary skills.
5. Bidirectional coverage validation:
   - Every explicit requirement is covered by a capability or reported as a gap.
   - Every selected capability has a defensible relationship to the objective.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ..inventory.hybrid_retrieval import (
    HybridSemanticRetriever,
    STOPWORDS,
    TECH_SHORT_TOKENS,
    TECHNICAL_SYNONYMS,
    normalize_tech_hyphens,
    stem_token,
)
from ..inventory.models import ResourceType


@dataclass
class RequirementItem:
    id: str
    text: str
    kind: str = "explicit"  # "explicit" | "implicit"
    keywords: List[str] = field(default_factory=list)


@dataclass
class CapabilitySelection:
    urn: str
    name: str
    resource_type: str
    covers_requirements: List[str] = field(default_factory=list)
    agent_urn: Optional[str] = None
    agent_id: Optional[str] = None
    agent_source: Optional[str] = None
    paired_skills: List[str] = field(default_factory=list)
    justification: str = ""
    expected_deliverables: List[str] = field(default_factory=list)
    verification_commands: List[str] = field(default_factory=list)
    relevance_score: float = 0.0
    step_id: Optional[str] = None
    role: Optional[str] = None


@dataclass
class CapabilityGap:
    requirement_id: str
    requirement_text: str
    reason: str
    discovery_query: str
    suggested_discovery_urn: Optional[str] = None


@dataclass
class EligibilityVerdict:
    eligible: bool
    matched_requirement: str
    purpose_alignment: str
    deliverable_role: str
    contradiction_reason: Optional[str] = None
    relevance_score: float = 0.0


@dataclass
class SemanticReasoningResult:
    objective: str
    reasoning_mode: str  # "host_assisted" | "local_fallback"
    host_model: Optional[str]
    requirements: List[RequirementItem]
    selections: List[CapabilitySelection]
    rejected_candidates: List[Dict[str, str]]
    gaps: List[CapabilityGap]
    coverage_complete: bool
    validation_errors: List[str] = field(default_factory=list)
    needs_clarification: bool = False
    clarification_questions: List[str] = field(default_factory=list)
    abstention_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "objective": self.objective,
            "reasoning_mode": self.reasoning_mode,
            "host_model": self.host_model,
            "requirements": [asdict(r) for r in self.requirements],
            "selections": [asdict(s) for s in self.selections],
            "rejected_candidates": list(self.rejected_candidates),
            "gaps": [asdict(g) for g in self.gaps],
            "coverage_complete": self.coverage_complete,
            "validation_errors": list(self.validation_errors),
            "needs_clarification": self.needs_clarification,
            "clarification_questions": list(self.clarification_questions),
            "abstention_reason": self.abstention_reason,
        }


def _extract_keywords(text: str) -> List[str]:
    norm_text = normalize_tech_hyphens(text.lower())
    tokens = re.split(r"[^a-zA-Z0-9_\-]+", norm_text)
    out = []
    for t in tokens:
        if not t:
            continue
        if t in TECH_SHORT_TOKENS or (len(t) > 2 and t not in STOPWORDS):
            if t not in out:
                out.append(t)
    return out


class SemanticReasoner:
    """
    Combines fast local retrieval with structured host-assisted semantic reasoning
    and deterministic coverage/governance validation.
    """

    @staticmethod
    def decompose_requirements(objective: str) -> List[RequirementItem]:
        """
        Decomposes an arbitrary natural-language objective into explicit
        functional requirement items without domain-specific hardcoding.
        """
        clean = (objective or "").strip()
        if not clean:
            return []

        # 1. Split on explicit sequential, semicolon, or numbered-list boundaries
        primary_chunks = [
            c.strip()
            for c in re.split(
                r"\b(?:and\s+then|then|followed\s+by|afterwards|and\s+finally)\b|[;]|\n\s*\d+[.)]\s+|\s+(?=\d+[.)]\s+[A-Za-z])",
                clean,
                flags=re.IGNORECASE,
            )
            if len(c.strip()) > 2
        ]
        # Strip leading numbering prefix like "1. " or "2) "
        primary_chunks = [re.sub(r"^\d+[.)]\s+", "", c).strip() for c in primary_chunks if len(re.sub(r"^\d+[.)]\s+", "", c).strip()) > 2]

        clauses: List[str] = []
        for chunk in primary_chunks:
            # 2. Split on comma / ", and " lists, but preserve coordinate-adjective fragments
            raw_comma_parts = [
                p.strip()
                for p in re.split(r",\s*(?:and\s+)?|\s+and\s+(?=[a-z0-9])", chunk, flags=re.IGNORECASE)
                if len(p.strip()) > 2
            ]
            comma_parts: List[str] = []
            pending_prefix = ""
            _modifier_end_re = re.compile(r"\b(?:designed|styled|built|written|crafted|structured|formatted|responsive|clean|modern|fast|secure|clear|professional|professionally|visually|technically)$", re.IGNORECASE)
            for idx_cp, cp in enumerate(raw_comma_parts):
                combined = f"{pending_prefix}, {cp}".strip(", ") if pending_prefix else cp
                if idx_cp < len(raw_comma_parts) - 1 and _modifier_end_re.search(combined):
                    pending_prefix = combined
                    continue
                pending_prefix = ""
                comma_parts.append(combined)
            if pending_prefix:
                comma_parts.append(pending_prefix)
            _action_verbs = {
                "build", "create", "write", "design", "implement", "audit", "test", "verify",
                "research", "compare", "analyze", "configure", "document", "author", "optimize",
                "add", "run", "deploy", "scaffold", "setup", "install", "review", "check", "debug", "fix",
                "assemble", "package", "refactor", "migrate",
            }
            _distinct_noun_components = {
                "test", "tests", "pytest", "unittest", "readme", "documentation", "docs",
                "security", "audit", "ui", "frontend", "backend", "migration", "migrations",
                "ci", "benchmark",
            }
            def _core_clause_words(text: str) -> List[str]:
                # Exclude trailing/incidental parenthetical annotations when measuring clause weight,
                # while keeping meaningful version numbers, identifiers, and quantities intact.
                stripped = re.sub(r"\([^)]{1,40}\)", " ", text)
                return [w for w in re.split(r"[^a-z0-9_+#.-]+", stripped.lower()) if w]

            merged_comma: List[str] = []
            for cp in comma_parts:
                cp_words = _core_clause_words(cp)
                has_distinct_file = any(w.startswith(("test_", "spec_")) or w.endswith((".py", ".ts", ".js", ".md")) for w in cp_words)
                is_non_test_modifier = ("test" in cp_words and any(w in cp_words for w in ("matrices", "matrix", "cases", "fixtures", "data")) and not (set(cp_words) & _action_verbs - {"test"}))
                if merged_comma and len(cp_words) <= 2 and not has_distinct_file and (is_non_test_modifier or not (set(cp_words) & (_action_verbs | _distinct_noun_components))):
                    merged_comma[-1] = f"{merged_comma[-1]} and {cp}"
                elif len(cp_words) == 1 and not merged_comma:
                    pending_prefix = cp
                else:
                    merged_comma.append(cp)
            if pending_prefix and merged_comma:
                merged_comma[0] = f"{pending_prefix} and {merged_comma[0]}"
            elif pending_prefix:
                merged_comma.append(pending_prefix)

            for part in merged_comma:
                # 3. Split "Build X with Y" only when Y is a distinct functional component
                with_parts = [
                    wp.strip()
                    for wp in re.split(r"\b(?:with|plus|including)\b", part, flags=re.IGNORECASE)
                    if len(wp.strip()) > 2
                ]
                if len(with_parts) > 1:
                    kept_parts: List[str] = [with_parts[0]]
                    for wp in with_parts[1:]:
                        wp_words = _core_clause_words(wp)
                        if len(wp_words) <= 3 and not (set(wp_words) & (_action_verbs | _distinct_noun_components)):
                            kept_parts[-1] = f"{kept_parts[-1]} with {wp}"
                        elif len(_extract_keywords(re.sub(r"\([^)]{1,40}\)", " ", wp))) >= 1 and (set(wp_words) & (_action_verbs | _distinct_noun_components)):
                            kept_parts.append(wp)
                        else:
                            kept_parts[-1] = f"{kept_parts[-1]} with {wp}"
                    clauses.extend(kept_parts)
                else:
                    clauses.append(part)

        # Deduplicate while preserving order, excluding pure filesystem-destination clauses
        # when substantive functional clauses exist (preserving the path in the objective).
        _fs_dest_re = re.compile(
            r"^(?:create|make|put|place|save|store|output)\s+(?:a\s+|an\s+|the\s+)?(?:new\s+)?(?:folder|directory|dir|subdirectory|subdir)\b"
            r"(?=.*(?:\bnamed\b|\bname\s+(?:as|it)\b|\bcalled\b|\bin\s+this\s+project\b|\bunder\b|\bat\b))",
            re.IGNORECASE,
        )
        raw_reqs: List[Tuple[str, List[str]]] = []
        seen_texts: Set[str] = set()
        for c in clauses:
            norm = c.lower().strip(" .")
            if not norm or norm in seen_texts:
                continue
            kws = _extract_keywords(norm)
            if not kws:
                continue
            seen_texts.add(norm)
            raw_reqs.append((c.strip(" ."), kws))

        non_dest_reqs = [(txt, kws) for txt, kws in raw_reqs if not _fs_dest_re.search(txt)]
        selected_reqs = non_dest_reqs if non_dest_reqs else raw_reqs
        reqs: List[RequirementItem] = [
            RequirementItem(
                id=f"req-item-{idx + 1}",
                text=txt,
                kind="explicit",
                keywords=kws,
            )
            for idx, (txt, kws) in enumerate(selected_reqs)
        ]

        if not reqs:
            reqs.append(
                RequirementItem(
                    id="req-item-1",
                    text=clean,
                    kind="explicit",
                    keywords=_extract_keywords(clean),
                )
            )

        return reqs

    @classmethod
    def build_candidate_brief(
        cls,
        inventory: Any,
        hydration_engine: Optional[Any],
        objective: str,
        requirements: List[RequirementItem],
        max_skills: int = 15,
        max_agents: int = 10,
        max_total_budget: int = 24,
    ) -> Dict[str, Any]:
        """
        Builds a compact, token-efficient candidate brief using adaptive
        requirement-driven retrieval:
        - Retrieves initial candidates independently per requirement.
        - Selectively expands retrieval (up to limit=25) only for uncovered
          requirements while respecting max_total_budget.
        - Extracts deep skill/agent metadata (scripts, references, templates,
          prerequisites, languages/frameworks, permissions, and limitations).
        """
        skill_candidates: Dict[str, Any] = {}
        agent_candidates: Dict[str, Any] = {}

        all_records = inventory.list_all() if hasattr(inventory, "list_all") else []
        agent_records = [r for r in all_records if getattr(r, "resource_type", None) == ResourceType.AGENT]

        # 1. Initial retrieval across objective and each decomposed requirement
        for q in [objective] + [r.text for r in requirements]:
            for m in inventory.search(q, limit=6):
                if m.urn.endswith((":call-me", ":call_me")):
                    continue
                if getattr(m, "resource_type", None) == ResourceType.AGENT:
                    agent_candidates.setdefault(m.urn, m)
                else:
                    skill_candidates.setdefault(m.urn, m)

        # 2. Selective expansion for any requirement lacking >= 2 justified candidates
        for req in requirements:
            if len(skill_candidates) >= max_total_budget:
                break
            justified_for_req = [
                rec for rec in skill_candidates.values()
                if cls.is_capability_justified(rec, objective, [req])[0]
            ]
            if len(justified_for_req) < 2:
                for exp_limit in (15, 25):
                    if len(skill_candidates) >= max_total_budget:
                        break
                    for m in inventory.search(req.text, limit=exp_limit):
                        if m.urn.endswith((":call-me", ":call_me")):
                            continue
                        if getattr(m, "resource_type", None) != ResourceType.AGENT:
                            if m.urn not in skill_candidates and cls.is_capability_justified(m, objective, [req])[0]:
                                skill_candidates[m.urn] = m
                                if len(skill_candidates) >= max_total_budget:
                                    break
                    # Check if requirement now has >= 2 justified candidates
                    if sum(1 for rec in skill_candidates.values() if cls.is_capability_justified(rec, objective, [req])[0]) >= 2:
                        break

        # 3. Explicitly score installed agents across the objective + requirements
        if agent_records:
            for q in [objective] + [r.text for r in requirements]:
                for a in HybridSemanticRetriever.search(agent_records, q, limit=4):
                    agent_candidates.setdefault(a.urn, a)

        def _summarize_record(rec: Any) -> Dict[str, Any]:
            prov = getattr(rec, "provenance", None)
            source_path = getattr(prov, "source_path", None) if prov else None
            exec_req = getattr(rec, "execution_requirements", None)
            summary = {
                "urn": rec.urn,
                "name": rec.name,
                "resource_type": rec.resource_type.value if hasattr(rec.resource_type, "value") else str(rec.resource_type),
                "description": (rec.description or "")[:300],
                "tags": list(getattr(rec, "tags", []) or []),
                "source_path": source_path,
                "scripts": [],
                "references": [],
                "templates": [],
                "prerequisites": [],
                "limitations": [],
                "permissions": {
                    "network_required": getattr(exec_req, "network_required", False) if exec_req else False,
                    "sandbox_required": getattr(exec_req, "sandbox_required", True) if exec_req else True,
                    "security_flags": list(getattr(rec, "security_flags", []) or []),
                },
            }
            if hydration_engine:
                try:
                    hyd = hydration_engine.hydrate_capability(rec.urn)
                    for dep in getattr(hyd, "dependencies", []) or []:
                        dep_name = getattr(dep, "name", str(dep))
                        dep_type = str(getattr(dep, "resource_type", ""))
                        if "SCRIPT" in dep_type or dep_name.endswith((".py", ".sh", ".ps1")):
                            summary["scripts"].append(dep_name)
                        elif "TEMPLATE" in dep_type or "template" in dep_name.lower():
                            summary["templates"].append(dep_name)
                        elif "DOC" in dep_type or dep_name.endswith(".md"):
                            summary["references"].append(dep_name)
                        else:
                            summary["prerequisites"].append(dep_name)
                    raw_inst = getattr(hyd, "raw_instructions", None) or getattr(hyd, "instructions_preview", None) or ""
                    if raw_inst:
                        summary["instructions_excerpt"] = raw_inst[:300]
                        # Extract any explicit limitation/warning lines
                        for line in raw_inst.splitlines():
                            low = line.lower()
                            if any(k in low for k in ("limitation", "never ", "do not ", "requires ", "prerequisite")):
                                summary["limitations"].append(line.strip()[:140])
                                if len(summary["limitations"]) >= 3:
                                    break
                except Exception:
                    pass
            return summary

        effective_skill_cap = min(max_total_budget, max(max_skills, len(requirements) * 3))
        return {
            "objective": objective,
            "requirements": [asdict(r) for r in requirements],
            "candidate_skills": [_summarize_record(r) for r in list(skill_candidates.values())[:effective_skill_cap]],
            "candidate_agents": [_summarize_record(r) for r in list(agent_candidates.values())[:max_agents]],
        }

    @classmethod
    def is_capability_justified(
        cls,
        record: Any,
        objective: str,
        requirements: List[RequirementItem],
    ) -> Tuple[bool, str]:
        """
        Deterministically verifies whether a candidate capability has a defensible
        relationship to the objective or at least one explicit requirement.
        """
        r_name = (getattr(record, "name", "") or "").lower()
        r_desc = (getattr(record, "description", "") or "").lower()
        r_tags = set(t.lower() for t in (getattr(record, "tags", []) or []))

        obj_tokens = _extract_keywords(objective)
        req_tokens: List[str] = []
        for req in requirements:
            for kw in req.keywords:
                if kw not in req_tokens:
                    req_tokens.append(kw)
        all_tokens = list(dict.fromkeys(obj_tokens + req_tokens))

        expanded: Set[str] = set()
        for t in all_tokens:
            expanded.add(t)
            expanded |= stem_token(t)
            for syn in TECHNICAL_SYNONYMS.get(t, []):
                expanded.add(syn.lower())

        query_ngrams = HybridSemanticRetriever.score_record  # type: ignore
        score = HybridSemanticRetriever.score_record(
            record, objective.lower(), all_tokens, expanded, set()
        )
        # Also check best single-requirement score
        best_req_score = score
        best_req_id = requirements[0].id if requirements else "req-item-1"
        for req in requirements:
            req_exp: Set[str] = set()
            for kw in req.keywords:
                req_exp.add(kw)
                req_exp |= stem_token(kw)
                for syn in TECHNICAL_SYNONYMS.get(kw, []):
                    req_exp.add(syn.lower())
            rs = HybridSemanticRetriever.score_record(
                record, req.text.lower(), req.keywords, req_exp, set()
            )
            if rs > best_req_score:
                best_req_score = rs
                best_req_id = req.id

        if best_req_score < HybridSemanticRetriever.MIN_ABSTAIN_THRESHOLD:
            return False, f"Score {best_req_score:.1f} below relevance threshold ({HybridSemanticRetriever.MIN_ABSTAIN_THRESHOLD})"

        # Check semantic eligibility against best matching requirement, any covered requirement, or objective
        candidate_req_texts: List[str] = []
        best_req_obj = next((r for r in requirements if r.id == best_req_id), None)
        if best_req_obj:
            candidate_req_texts.append(best_req_obj.text)
        for req in requirements:
            if req.text not in candidate_req_texts:
                candidate_req_texts.append(req.text)
        if not candidate_req_texts:
            candidate_req_texts.append(objective)

        last_elig_reason = "Failed semantic eligibility check"
        elig_passed = False
        for req_txt in candidate_req_texts:
            elig = cls.assess_semantic_eligibility(
                name=r_name,
                description=r_desc,
                instructions=getattr(record, "raw_content", "") or "",
                requirement_text=req_txt,
                objective=objective,
            )
            if elig.eligible:
                elig_passed = True
                break
            if elig.contradiction_reason:
                last_elig_reason = elig.contradiction_reason
        if not elig_passed:
            return False, last_elig_reason

        return True, f"Defensible match for {best_req_id} (score={best_req_score:.1f})"

    @classmethod
    def _match_existing_agent(
        cls,
        skill_record: Any,
        req: Optional[RequirementItem],
        agent_records: List[Any],
        active_host: str = "",
    ) -> Optional[Any]:
        """Finds the best matching existing installed AGENT for a capability/requirement."""
        if not agent_records:
            return None
        from .capability_profile import extract_capability_profile

        skill_prof = extract_capability_profile(skill_record)
        query_parts = [getattr(skill_record, "name", ""), getattr(skill_record, "description", "")]
        if req:
            query_parts.append(req.text)
        query = " ".join(p for p in query_parts if p)

        q_kws = _extract_keywords(query)
        q_exp = set(q_kws)
        for k in q_kws:
            q_exp |= stem_token(k)
            for syn in TECHNICAL_SYNONYMS.get(k, []):
                q_exp.add(syn.lower())
        q_words = set(re.split(r"[^a-z0-9_+#.-]+", query.lower()))
        skill_words = set(_extract_keywords(f"{getattr(skill_record, 'name', '')} {getattr(skill_record, 'description', '')}"))

        req_lower = (req.text if req else query).lower()
        req_tokens = set(re.split(r"[^a-z0-9_+#.-]+", req_lower))
        _author_verbs = {"build", "create", "write", "implement", "scaffold", "generate", "add", "develop", "fix", "modify", "update", "render", "model", "author"}
        _review_verbs = {"review", "audit", "inspect", "analyze", "evaluate", "assess"}
        needs_write = (bool(req_tokens & _author_verbs) or skill_prof.supports_implementation) and not (
            bool(req_tokens & _review_verbs) and not bool(req_tokens & _author_verbs)
        )

        _role_suffixes = {
            "specialist", "reviewer", "architect", "engineer", "developer", "builder",
            "auditor", "analyzer", "optimizer", "guide", "assistant", "expert", "lead",
            "consultant", "ops", "orchestrator", "coordinator", "runner", "debugger",
            "tester", "researcher", "evaluator", "collector", "checker",
        }
        _generic_overlap_stop = cls._ELIGIBILITY_GENERIC_WORDS | {
            "review", "reviewer", "evaluation", "evaluate", "evidence", "pipeline",
            "audit", "check", "quality", "coverage", "analysis", "analyze", "best", "practices",
            "web", "website", "native", "platform", "platforms",
            "generator", "generate", "operator", "chief", "staff", "loop", "coach",
        }

        best_agent = None
        best_agent_score = -1.0
        for m in agent_records:
            m_name = m.name.lower()
            if "host agent" in m_name or "lcs skill agent" in m_name or "mcp server host" in m_name or m_name.startswith("lcs-"):
                continue
            if active_host and "antigravity" in active_host and m.urn.startswith("urn:lcs:agent:opencode"):
                continue

            # Permission, tool-restriction & specialist responsibility gates
            agent_prof = extract_capability_profile(m)
            if (agent_prof.read_only or agent_prof.restricted_write) and needs_write:
                continue
            # Functional domain compatibility: a software-focused agent must not absorb
            # non-software creative/legal/economic/research skills solely via generic words
            # like 'design', 'system', or 'decision'.
            m_desc_l = (getattr(m, "description", "") or "").lower()
            _sw_agent_scoped = any(
                p in m_desc_l for p in ("software architecture", "software engineer", "software developer", "codebase", "pull request", "refactoring")
            )
            _skill_or_req_sw = (
                skill_prof.supports_implementation
                or bool(re.search(r"\b(?:python|typescript|javascript|rust|go|golang|java|api|cli|sql|database|backend|frontend|software|code|microservice|architecture|devops|kubernetes|docker|react|vue|fastapi|django)\b", f"{req_lower} {getattr(skill_record, 'description', '') or ''}".lower()))
            )
            if _sw_agent_scoped and not _skill_or_req_sw:
                continue
            if agent_prof.responsibility == "error_resolution":
                _err_sanitized = re.sub(
                    r"\b(?:error|errors)[-\s]+(?:correction|correcting|mitigation|rate|rates|budget|margin|bounds?|handling|recovery|propagation|analysis|distribution|bars?|model|models)\b",
                    " ",
                    req_lower,
                )
                _err_req_tokens = set(re.split(r"[^a-z0-9_+#]+", _err_sanitized))
                if not (
                    _err_req_tokens & {"fix", "debug", "error", "errors", "fail", "failing", "failed", "broken", "crash", "resolve", "troubleshoot"}
                ):
                    continue
            if agent_prof.responsibility == "spec_extraction" and not (
                req_tokens & {"spec", "specs", "openspec", "brownfield"}
            ):
                continue
            m_name_tokens = set(re.split(r"[^a-z0-9_+#]+", m_name))
            if ("lookup" in m_name_tokens or "context7" in str(getattr(m, "raw_content", "") or "").lower()) and not (
                req_tokens & {"docs", "documentation", "usage", "example", "examples", "guide", "reference", "how"}
            ):
                continue

            # Contextual framework/domain check (with ambiguous-word corroboration)
            req_toks_ctx = set(req_tokens)
            for rt in list(req_toks_ctx):
                req_toks_ctx |= stem_token(rt)
            skill_ctx_lower = f"{getattr(skill_record, 'name', '')} {getattr(skill_record, 'description', '')} {str(getattr(skill_record, 'raw_content', '') or '')[:1200]}".lower()
            name_contradictory = m_name_tokens & cls._CONTRADICTORY_DOMAIN_MARKERS
            if name_contradictory:
                if not (name_contradictory & req_toks_ctx):
                    continue
                if "rust" in name_contradictory and not any(a in f"{req_lower} {skill_ctx_lower}" for a in ("cargo", "rustc", "crate", "clippy", "cargo.toml")):
                    continue

            skill_ctx_tokens = set(re.split(r"[^a-z0-9_+#]+", skill_ctx_lower))
            # Deterministic order from agent name (never set iteration order).
            m_name_ordered = [t for t in re.split(r"[^a-z0-9_+#]+", m_name) if t]
            m_name_anchors = [
                t for t in m_name_ordered
                if len(t) >= 2 and t not in STOPWORDS and t not in _role_suffixes and t not in _generic_overlap_stop
            ]
            if m_name_anchors:
                # Exact token matching (never raw substring!) so short anchors like
                # 'go' or 'gan' never falsely match 'good'/'logo'/'organic'/'elegant'.
                _anchor_supported = any(
                    a in q_exp or a in skill_ctx_tokens or any(s in q_exp for s in TECHNICAL_SYNONYMS.get(a, []))
                    for a in m_name_anchors
                )
                if not _anchor_supported:
                    continue
                # Check the first (most specific leading) domain anchor deterministically,
                # ignoring generic role modifiers like 'dev'/'ops'/'doc'.
                _lead_anchor = next((a for a in m_name_anchors if a not in {"dev", "ops", "doc", "docs", "ui", "ux"}), m_name_anchors[0])
                if _lead_anchor not in q_exp and _lead_anchor not in skill_ctx_tokens and not any(
                    s in q_exp for s in TECHNICAL_SYNONYMS.get(_lead_anchor, [])
                ):
                    continue

            sc = HybridSemanticRetriever.score_record(m, query.lower(), q_kws, q_exp, set())
            m_words = set(re.split(r"[^a-z0-9_+#.-]+", f"{m_name} {getattr(m, 'description', '')}".lower()))
            m_stemmed = set(m_words)
            for mw in m_words:
                m_stemmed |= stem_token(mw)
            _ov_stop = _generic_overlap_stop | STOPWORDS | {"via", "per"}
            overlap_cnt = len((q_exp - _ov_stop) & (m_stemmed - _ov_stop))
            skill_overlap = len((skill_words - _ov_stop) & (m_stemmed - _ov_stop))
            # Prevent 1-word accidental cross-domain collisions (e.g. a messaging/triage agent
            # matching a 3D camera skill on one generic word) when the agent name has no
            # domain anchor matching the skill/requirement.
            _has_matching_anchor = bool(m_name_anchors) and any(
                a in q_exp or a in skill_ctx_tokens or any(s in q_exp for s in TECHNICAL_SYNONYMS.get(a, []))
                for a in m_name_anchors
            )
            if skill_overlap < (1 if _has_matching_anchor else 2):
                continue
            if sc < 20.0 and overlap_cnt < 2:
                continue
            if overlap_cnt == 0 and sc < 30.0:
                continue
            unmatched_markers = [dm for dm in (m_words & cls._CONTRADICTORY_DOMAIN_MARKERS) if dm not in req_toks_ctx]
            if unmatched_markers:
                continue
            combined_sc = sc + skill_overlap * 25.0 + overlap_cnt * 10.0
            if combined_sc > best_agent_score:
                best_agent_score = combined_sc
                best_agent = m
        return best_agent

    _ELIGIBILITY_GENERIC_WORDS: Set[str] = {
        "clear", "accurate", "technically", "good", "best", "clean", "modern", "new",
        "existing", "basic", "simple", "advanced", "complete", "full", "fast",
        "professional", "professionally", "compelling", "visually", "designed", "design",
        "exceptional", "build", "create", "make", "write", "transform", "implement",
        "develop", "generate", "update", "using", "with", "into", "from", "module",
        "project", "service", "system", "tool", "application", "app", "file",
        "verify", "verification", "capability", "capabilities", "execute", "automate",
        "bootstrapping", "bootstrap", "synthesis", "synthesize", "bypass", "configure",
        "setup", "workflow", "workflows", "guide", "guides", "matrix", "matrices",
        "deploy", "deployment", "provision", "provisioning", "orchestrate", "manage", "operate", "run",
    }
    _ELIGIBILITY_GENERIC_NAME_PARTS: Set[str] = {
        "skill", "skills", "agent", "agents", "helper", "manager", "resolver",
        "context", "guide", "style", "genre", "mode", "ops", "cli", "mcp", "api",
        "patterns", "service", "module", "system", "app", "application", "workflow",
        "pipeline", "tool", "tools", "plugin", "builder", "writer", "author",
        "synthesizer", "analyzer", "review", "audit", "best", "practices",
        "agency", "developer", "engineer", "specialist", "architect", "designer",
        "expert", "consultant", "lead", "senior",
    }
    _CONTRADICTORY_DOMAIN_MARKERS: Set[str] = {
        "blender", "3d", "mesh", "sculpt", "retopology", "lookdev", "rigging",
        "godot", "unreal", "unity", "game", "games", "pixel", "voxel", "anime",
        "horror", "paper", "academic", "citation", "arxiv", "manuscript",
        "clinical", "patient", "hipaa", "emr", "ehr", "fhir", "dicom",
        "ios", "swiftui", "android", "kotlin", "flutter", "terraform", "kubernetes",
        "vercel", "supabase", "netlify", "firebase", "cloudflare", "scraper", "scraping", "crawler",
        "grafana", "signoz", "prometheus", "datadog", "kibana", "splunk",
        "elasticsearch", "opensearch", "aeo", "geo",
        "golang", "rust", "csharp", "dotnet", "ruby", "rails", "php", "laravel", "perl",
        "java", "maven", "gradle", "spring", "quarkus", "kotlin", "scala", "django",
        "marketing", "campaign", "copywriter", "copywriting", "seo",
        "multiplatform", "kmp", "rea",
        "rag", "ragas", "embedding", "embeddings", "chunking", "vector", "blockchain",
        "gaussdb", "mysql", "mongodb", "clickhouse", "dynamodb", "cassandra",
    }
    _PLATFORM_SPECIALIZATION_MARKERS: Set[str] = {
        "grafana", "signoz", "prometheus", "datadog", "kibana", "splunk",
        "elasticsearch", "opensearch",
        "blender", "godot", "unreal", "unity", "swiftui", "kubernetes",
        "cesium", "arcgis", "lidar", "potree", "gis", "geospatial",
    }

    @classmethod
    def assess_semantic_eligibility(
        cls,
        name: str,
        description: str,
        instructions: str,
        requirement_text: str,
        objective: str = "",
    ) -> EligibilityVerdict:
        """
        Generalized semantic eligibility gate applied consistently to local and
        external candidates before ranking, acquisition, and DAG construction.
        Prevents generic body-word overlap, popularity, or superficial keyword
        matches from compensating for missing requirement-to-capability relevance.
        """
        c_name = (name or "").strip().lower()
        c_desc = (description or "").strip().lower()
        c_inst = (instructions or "").strip().lower()

        # Extract frontmatter description + full structured instruction summary when qualifying
        fm_desc = ""
        m_fm = re.search(r"description:\s*(.+)", c_inst[:800])
        if m_fm:
            fm_desc = m_fm.group(1).strip().strip("\"'")
        desc_only_text = " ".join(p for p in [c_desc[:500], fm_desc[:400]] if p).strip()
        inst_body = re.sub(r"^---.*?---\s*", "", c_inst, count=1, flags=re.DOTALL).strip()
        if len(desc_only_text) >= 25:
            # Include description + full instruction headings/workflow summary for complete qualification
            inst_headings = " ".join(
                ln.strip().lstrip("#*- ").strip()
                for ln in inst_body.splitlines()
                if ln.strip().startswith("#") or re.match(r"^\d+\.\s+", ln.strip())
            )
            purpose_text = " ".join(p for p in [desc_only_text, c_inst[:400], inst_headings[:1200]] if p).strip()
        else:
            # Missing or sparse description: inspect full instructions body
            purpose_text = " ".join(p for p in [desc_only_text, inst_body[:4000]] if p).strip()

        # Meaningful subject tokens from requirement & objective (excluding generic filler)
        raw_req_toks = [
            re.sub(r"\.(?:md|py|ts|tsx|js|json|yaml|yml|html|css|sh)$", "", t)
            for t in _extract_keywords(requirement_text or objective)
        ]
        req_subject = [t for t in raw_req_toks if t and t not in cls._ELIGIBILITY_GENERIC_WORDS]
        if not req_subject:
            req_subject = raw_req_toks
        obj_subject_set = set(
            re.sub(r"\.(?:md|py|ts|tsx|js|json|yaml|yml|html|css|sh)$", "", t)
            for t in _extract_keywords(objective or requirement_text)
        ) - cls._ELIGIBILITY_GENERIC_WORDS
        req_vocab: Set[str] = set(req_subject) if req_subject else obj_subject_set
        for t in list(req_vocab):
            req_vocab |= stem_token(t)
            for syn in TECHNICAL_SYNONYMS.get(t, []):
                req_vocab.add(syn.lower())

        # Name anchor tokens (supporting signal, never mandatory)
        name_parts = [p for p in re.split(r"[-_:\s]+", c_name) if len(p) >= 2]
        anchors = [p for p in name_parts if p not in cls._ELIGIBILITY_GENERIC_NAME_PARTS]
        matched_anchors = [
            ap for ap in anchors
            if ap in req_vocab or any(
                len(ap) >= 5 and len(rv) >= 5 and (ap.startswith(rv) or rv.startswith(ap))
                for rv in req_vocab
            )
        ]

        # Precompute description-only tokens & genuine synonyms (do NOT treat related concepts
        # like chart/diagram/visualization or database/sql/schema/migration as interchangeable in qualification)
        _GENUINE_QUALIFICATION_SYNONYMS: Tuple[Tuple[str, ...], ...] = (
            ("video", "videos", "motion", "animation", "animated", "animate", "mp4", "storyboard"),
            ("documentation", "docs", "readme", "runbook", "manual"),
            ("3d", "three-dimensional", "webgl", "threejs"),
            ("website", "websites", "webapp", "webpage", "web", "frontend"),
            ("dashboard", "dashboards", "analytics", "metrics", "kpi", "visualization", "visualize", "chart", "charts", "interface", "ui", "frontend"),
            ("interactive", "interface", "ui", "ux", "frontend", "webapp", "component", "components", "web"),
            ("shopping", "ecommerce", "storefront", "store"),
        )
        _concept_map: Dict[str, Set[str]] = {}
        for _grp in _GENUINE_QUALIFICATION_SYNONYMS:
            _gset = set(_grp)
            for _t in _grp:
                _concept_map[_t] = _gset - {_t}

        desc_toks: Set[str] = {
            re.sub(r"\.(?:md|py|ts|tsx|js|json|yaml|yml|html|css|sh)$", "", t)
            for t in re.split(r"[^a-z0-9_+#.-]+", desc_only_text)
            if len(t) >= 2 and t not in STOPWORDS and t not in cls._ELIGIBILITY_GENERIC_WORDS
        }
        for dt in list(desc_toks):
            desc_toks |= stem_token(dt)
            desc_toks |= _concept_map.get(dt, set())

        desc_purpose_hits = [
            rt for rt in req_subject
            if rt in desc_toks
            or bool(stem_token(rt) & desc_toks)
            or bool(_concept_map.get(rt, set()) & desc_toks)
            or any(
                len(rt) >= 5 and len(dt) >= 5 and (rt.startswith(dt) or dt.startswith(rt))
                for dt in desc_toks
            )
        ]
        # Effective distinctive subject coverage in description (require majority coverage, not 2/7 partial hits)
        desc_substantial = len([w for w in re.split(r"[^a-z0-9_]+", desc_only_text) if len(w) >= 3 and w not in STOPWORDS]) >= 4
        req_subj_count = len(set(req_subject))
        strong_desc_alignment = bool(req_subject) and (
            len(set(desc_purpose_hits)) >= req_subj_count
            or (len(set(desc_purpose_hits)) >= max(2, (req_subj_count + 1) // 2))
        )

        # Contradictory domain check: inspect description/purpose markers; do not let name alone
        # exclude a skill whose description strongly aligns without contradictory domain markers.
        full_obj_norm = normalize_tech_hyphens((objective + " " + requirement_text).lower())
        full_obj_words = set(re.split(r"[^a-z0-9_+#.-]+", full_obj_norm))
        # Reject transformation/repurposing skills whose primary output modality is unrequested
        # (e.g., "Turn a project website into a launch video" when the objective asks to build a website).
        _m_transform = re.search(
            r"\b(?:turn|convert|transform)\b.{0,90}\binto\s+(?:a|an)\s+(?:[a-z0-9,-]+\s+){0,4}(video|reel|trailer|gif|pdf|presentation|carousel|podcast|audiobook)\b",
            desc_only_text,
        )
        if _m_transform:
            _target_mod = _m_transform.group(1)
            _mod_family = {
                "video": {"video", "videos", "reel", "reels", "trailer", "mp4", "promo", "filmmaking", "hyperframes"},
                "reel": {"reel", "reels", "video", "videos", "mp4"},
                "trailer": {"trailer", "video", "videos", "mp4"},
                "gif": {"gif", "gifs", "animation", "animated"},
                "pdf": {"pdf", "pdfs", "ebook"},
                "presentation": {"presentation", "slides", "deck", "pitch", "keynote"},
                "carousel": {"carousel", "carousels", "tiktok", "instagram"},
                "podcast": {"podcast", "audio", "episode"},
                "audiobook": {"audiobook", "audio", "narration"},
            }.get(_target_mod, {_target_mod})
            if not (_mod_family & full_obj_words):
                return EligibilityVerdict(
                    eligible=False,
                    matched_requirement=requirement_text,
                    purpose_alignment="output_modality_mismatch",
                    deliverable_role="none",
                    contradiction_reason=f"Capability transforms input into unrequested output modality '{_target_mod}'.",
                    relevance_score=0.0,
                )
        # Reject static mockup/image-generation playbooks when the objective requests an interactive
        # website/storefront/application rather than mockup pictures or pitch-deck visuals.
        if (
            any(mt in desc_only_text for mt in ("mockup", "mockups", "product-shots"))
            and any(wt in full_obj_words for wt in ("website", "webapp", "storefront", "application", "app"))
            and not any(mt in full_obj_words for mt in ("mockup", "mockups", "picture", "pictures", "photo", "photos", "shot", "shots", "pitch", "ad", "ads", "deck"))
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="output_modality_mismatch",
                deliverable_role="none",
                contradiction_reason="Capability produces static mockups/images rather than an interactive website/application.",
                relevance_score=0.0,
            )
        # Reject skills explicitly scoped to a platform-specific config file (e.g. wrangler.jsonc/toml)
        # when neither the tool nor its config file is mentioned in the objective.
        _config_prereqs = re.findall(
            r"\b(wrangler\.(?:jsonc|json|toml)|cargo\.toml|pubspec\.yaml|composer\.json|pom\.xml|build\.gradle|go\.mod|astro\.config|nuxt\.config|svelte\.config)\b",
            desc_only_text,
        )
        if _config_prereqs:
            _prereq_roots = {cf.split(".")[0] for cf in _config_prereqs}
            if not (_prereq_roots & full_obj_words) and not any(cf in full_obj_norm for cf in _config_prereqs):
                return EligibilityVerdict(
                    eligible=False,
                    matched_requirement=requirement_text,
                    purpose_alignment="prerequisite_mismatch",
                    deliverable_role="none",
                    contradiction_reason=f"Capability requires project configuration {sorted(set(_config_prereqs))[:2]} absent from objective.",
                    relevance_score=0.0,
                )
        # Reject installer/packaging-specific skills when the objective asks for a library/module/script
        # rather than building an executable installer/bundle.
        _installer_terms = ("pyinstaller", "installer", "installers", "nsis", "inno setup", ".dmg", ".msi", ".pkg")
        _installer_obj_terms = {"installer", "installers", "pyinstaller", "dmg", "msi", "pkg", "nsis", "exe", "executable", "standalone", "bundle", "distribute", "distribution", "package", "packaging"}
        if (
            any(t in desc_only_text for t in _installer_terms)
            and any(t in c_name for t in ("installer", "pyinstaller"))
            and not (_installer_obj_terms & full_obj_words)
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="output_modality_mismatch",
                deliverable_role="none",
                contradiction_reason="Capability produces application installers/executables not requested by the objective.",
                relevance_score=0.0,
            )
        desc_words_raw = set(re.split(r"[^a-z0-9_+#.-]+", normalize_tech_hyphens(desc_only_text)))
        purpose_words = set(re.split(r"[^a-z0-9_+#.-]+", normalize_tech_hyphens(c_name + " " + purpose_text)))
        desc_domain_markers = desc_words_raw & cls._CONTRADICTORY_DOMAIN_MARKERS
        unmatched_desc_markers = [dm for dm in desc_domain_markers if dm not in full_obj_words]
        cand_domain_markers = purpose_words & cls._CONTRADICTORY_DOMAIN_MARKERS
        unmatched_domain_markers = [dm for dm in cand_domain_markers if dm not in full_obj_words]
        cand_platform_markers = purpose_words & cls._PLATFORM_SPECIALIZATION_MARKERS
        platform_mismatch = bool(cand_platform_markers) and not bool(cand_platform_markers & full_obj_words)
        # Language-prefix mismatch guard (e.g. 'go-test' when neither 'go' nor 'golang' is in objective)
        lang_prefix_mismatch = ("go" in name_parts and "go" not in full_obj_words and "golang" not in full_obj_words)
        name_domain_mismatch = bool((set(name_parts) & cls._CONTRADICTORY_DOMAIN_MARKERS) - full_obj_words)
        if (
            platform_mismatch
            or lang_prefix_mismatch
            or (name_domain_mismatch and not (strong_desc_alignment and not unmatched_desc_markers))
            or (unmatched_domain_markers and not matched_anchors and not (strong_desc_alignment and not unmatched_desc_markers))
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="contradictory_domain",
                deliverable_role="none",
                contradiction_reason=f"Contradictory domain markers {sorted(unmatched_domain_markers)[:3]} absent from objective",
                relevance_score=0.0,
            )

        if (
            ("pytest" in c_name or "unittest" in c_name or "tdd" in c_name or "test-audit" in c_name or "test-runner" in c_name)
            and not any(w in full_obj_words for w in ("test", "tests", "testing", "pytest", "unittest", "tdd", "qa", "verify", "verification", "spec", "suite"))
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="unrequested_testing",
                deliverable_role="none",
                contradiction_reason="Testing capability is not requested by the objective.",
                relevance_score=0.0,
            )

        if (
            ("documentation-lookup" in c_name or "docs-lookup" in c_name)
            and any(w in full_obj_words for w in ("write", "author", "readme", "build", "create"))
            and not any(w in full_obj_words for w in ("lookup", "search", "find"))
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="lookup_vs_authoring",
                deliverable_role="none",
                contradiction_reason="Documentation lookup skill excluded for README/authoring objective.",
                relevance_score=0.0,
            )

        if (
            ("request permission" in purpose_text or "commands fail due to restrictions" in purpose_text)
            and not any(w in full_obj_words for w in ("permission", "permissions", "restriction", "restrictions", "auth"))
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="purpose_mismatch",
                deliverable_role="none",
                contradiction_reason="Capability concerns CLI permission escalation rather than objective deliverable.",
                relevance_score=0.0,
            )

        # Output-modality guard: bash/shell wizard generators are not UI/web/application builders
        if (
            any(ph in desc_only_text for ph in ("interactive bash", "bash wizard", "shell wizard", "bash script that walks"))
            and not any(
                w in full_obj_words
                for w in ("bash", "shell", "script", "cli", "secret", "secrets", "credential", "credentials", "provisioning", "wizard", "migration", "cutover")
            )
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="output_modality_mismatch",
                deliverable_role="none",
                contradiction_reason="Bash/shell wizard script generator does not match non-shell application objective.",
                relevance_score=0.0,
            )

        if (
            (c_name in ("readme", "license", "changelog", "contributing", "rules") or c_desc.strip() == "rules")
            and "rules" not in full_obj_words
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="repo_meta_file",
                deliverable_role="none",
                contradiction_reason="Repository meta/rules file is not an executable deliverable capability.",
                relevance_score=0.0,
            )

        if (
            "skill-router" in c_name
            or "skill_router" in c_name
            or "<rule[" in c_inst[:200]
            or any(
                meta_tok in c_name and meta_tok not in full_obj_words
                for meta_tok in ("antigravity", "agy-", "token-card", "ponytail-", "ecc-guide", "gstack")
            )
        ):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="internal_router",
                deliverable_role="none",
                contradiction_reason="Internal routing/meta-guide skill is not a deliverable capability.",
                relevance_score=0.0,
            )

        # Explicit identifier / nonexistent-entity grounding guard (skip target deliverable filenames
        # like foo_bar.py and numeric performance/measurement units like 100ms, 500mb, 1024px).
        _MEASURE_UNIT_RE = re.compile(
            r"^\d+(?:ms|s|sec|min|hr|hz|khz|mhz|ghz|b|kb|mb|gb|tb|px|em|rem|dpi|fps|rpm|db|mw|kw|mv|kv|ma|nm|um|mm|cm|km|kg|mg|deg|bps|kbps|mbps|gbps)$"
        )
        req_no_files = re.sub(r"\b[a-z0-9_.-]+\.(?:py|ts|tsx|js|jsx|md|json|yaml|yml|toml|sql|sh|rs|go|html|css)\b", " ", (requirement_text or objective).lower())
        explicit_ids = [
            tok for tok in re.split(r"[^a-z0-9_]+", req_no_files)
            if not _MEASURE_UNIT_RE.match(tok)
            and (
                ("nonexistent" in tok)
                or ("_" in tok and re.search(r"\d{2,}", tok) and len(tok) >= 6)
                or re.search(r"[a-z]+\d{3,}|\d{3,}[a-z]+", tok)
            )
        ]
        if explicit_ids:
            cand_blob = f"{c_name} {purpose_text} {c_inst[:1500]}"
            if not any(eid in cand_blob for eid in explicit_ids):
                return EligibilityVerdict(
                    eligible=False,
                    matched_requirement=requirement_text,
                    purpose_alignment="unmatched_explicit_identifier",
                    deliverable_role="none",
                    contradiction_reason=f"Explicit identifier(s) {explicit_ids[:2]} absent from candidate.",
                    relevance_score=0.0,
                )

        # Purpose token overlap (including tight concept equivalence, excluding generic filler)
        purpose_toks = {
            re.sub(r"\.(?:md|py|ts|tsx|js|json|yaml|yml|html|css|sh)$", "", t)
            for t in re.split(r"[^a-z0-9_+#.-]+", purpose_text)
            if len(t) >= 2 and t not in STOPWORDS and t not in cls._ELIGIBILITY_GENERIC_WORDS
        }
        for pt in list(purpose_toks):
            purpose_toks |= stem_token(pt)
            purpose_toks |= _concept_map.get(pt, set())
        purpose_hits = [
            rt for rt in req_subject
            if rt in purpose_toks
            or bool(stem_token(rt) & purpose_toks)
            or bool(_concept_map.get(rt, set()) & purpose_toks)
            or any(
                len(rt) >= 5 and len(pt) >= 5 and (rt.startswith(pt) or pt.startswith(rt))
                for pt in purpose_toks
            )
        ]

        # Reject misleading skill names whose substantial description has zero alignment with the requirement
        if desc_substantial and not desc_purpose_hits:
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="misleading_name_irrelevant_description",
                deliverable_role="none",
                contradiction_reason=f"Description for '{c_name}' does not support '{requirement_text}'",
                relevance_score=0.0,
            )

        # General distinctive-subject grounding guard:
        # When a requirement specifies >= 4 distinctive subject/stack tokens (excluding generic verbs),
        # reject candidates that match zero distinctive subject tokens OR only a single generic broad
        # noun (e.g. 'data', 'design', 'system', 'code') in their declared description.
        _generic_broad_nouns = {
            "data", "code", "design", "system", "systems", "model", "models",
            "process", "state", "output", "input", "result", "results",
            "scale", "format", "structure", "value", "values", "content",
        }
        if len(req_subject) >= 4:
            distinctive_hits = [
                rt for rt in req_subject
                if rt in purpose_toks
                or bool(stem_token(rt) & purpose_toks)
                or any(rt in a or a in rt for a in anchors)
            ]
            non_generic_desc_hits = [rt for rt in desc_purpose_hits if rt not in _generic_broad_nouns]
            distinct_desc_hits = len(set(desc_purpose_hits))
            distinct_req_subj = len(set(req_subject))
            single_word_weak_cov = (
                desc_substantial
                and distinct_desc_hits < 2
                and (not non_generic_desc_hits or distinct_req_subj >= 6)
            )
            if not distinctive_hits or single_word_weak_cov:
                return EligibilityVerdict(
                    eligible=False,
                    matched_requirement=requirement_text,
                    purpose_alignment="missing_distinctive_subject",
                    deliverable_role="none",
                    contradiction_reason=f"Candidate lacks any distinctive subject tokens from '{requirement_text}'",
                    relevance_score=0.0,
                )

        # Multi-anchor compound name guard: e.g. genre-open-world-sandbox ("world" alone != "hello world")
        # Never reject when description strongly aligns without contradictory description markers.
        full_subj_covered = bool(req_subject) and len(set(purpose_hits)) >= len(set(req_subject))
        req_min_hits = max(2, (req_subj_count + 1) // 2) if req_subj_count else 2
        if len(anchors) >= 2 and len(matched_anchors) <= 1 and not (full_subj_covered and not unmatched_desc_markers) and not (strong_desc_alignment and not unmatched_desc_markers):
            unmatched_anchors = [a for a in anchors if a not in matched_anchors]
            if unmatched_domain_markers or (len(matched_anchors) == 0 and len(set(purpose_hits)) < req_min_hits) or (
                len(matched_anchors) == 1 and len(unmatched_anchors) >= 2 and len(set(purpose_hits)) < req_min_hits
            ):
                return EligibilityVerdict(
                    eligible=False,
                    matched_requirement=requirement_text,
                    purpose_alignment="ungrounded_compound_anchors",
                    deliverable_role="none",
                    contradiction_reason=f"Compound anchors {unmatched_anchors} and purpose do not support '{requirement_text}'",
                    relevance_score=0.0,
                )

        # Minimum requirement-to-capability relationship bar (description/instruction alignment required).
        # Name anchors may corroborate a single strong description hit only when the name matches
        # a genuine objective token (never a skill-name synonym injected by retrieval expansion).
        min_purpose_hits = 1 if len(req_subject) <= 1 else 2
        if len(purpose_hits) < min_purpose_hits and not (matched_anchors and len(purpose_hits) >= 1):
            return EligibilityVerdict(
                eligible=False,
                matched_requirement=requirement_text,
                purpose_alignment="insufficient_alignment",
                deliverable_role="none",
                contradiction_reason=f"No meaningful description or purpose alignment for '{requirement_text}'",
                relevance_score=0.0,
            )

        score = len(set(purpose_hits)) * 30.0 + len(set(desc_purpose_hits)) * 10.0 + len(matched_anchors) * 15.0
        if req_subject and len(set(purpose_hits)) >= len(set(req_subject)):
            score += 25.0
        return EligibilityVerdict(
            eligible=True,
            matched_requirement=requirement_text,
            purpose_alignment=f"desc_hits={sorted(set(desc_purpose_hits))}, purpose_hits={sorted(set(purpose_hits))}, anchors={matched_anchors}",
            deliverable_role=c_name,
            contradiction_reason=None,
            relevance_score=round(score, 2),
        )

    @classmethod
    def _derive_deliverables_and_commands(
        cls,
        cap_name: str,
        cap_desc: str,
        covered_reqs: List[RequirementItem],
    ) -> Tuple[List[str], List[str]]:
        """
        Derives expected deliverables and verification commands from capability metadata
        and covered requirement semantics without hardcoding specific project titles.
        """
        clean_ident = cap_name.lower().replace("-", "_")
        combined_text = " ".join([cap_name.lower(), cap_desc.lower()] + [r.text.lower() for r in covered_reqs])

        deliverables: List[str] = []
        commands: List[str] = []

        is_testing = any(w in clean_ident for w in ("test", "pytest", "tdd", "qa", "verify")) or any(
            w in " ".join(r.text.lower() for r in covered_reqs)
            for w in ("pytest", "unittest", "integration suite", "test suite", "unit test", "tests")
        )
        is_frontend_html = any(w in combined_text for w in ("html", "dashboard", "frontend")) and (
            "html" in " ".join(r.text.lower() for r in covered_reqs)
        )

        req_text_l = " ".join(r.text.lower() for r in covered_reqs)
        is_python_task = any(w in req_text_l for w in ("python", ".py", "pytest", "unittest", "pip", "pyproject")) or any(
            w in cap_name.lower() for w in ("python", "pytest", "django", "fastapi")
        )
        if "telemetry" in clean_ident and is_python_task:
            deliverables.append("telemetry.py")
        elif "health" in clean_ident and is_python_task:
            deliverables.append("health.py")
        elif ("scaffold" in clean_ident or "structure" in clean_ident) and is_python_task:
            deliverables.append("app.py")
        elif ("assembly" in clean_ident or "runner" in clean_ident or "main" in clean_ident) and is_python_task:
            deliverables.append("main.py")
        elif any(w in clean_ident for w in ("test", "pytest", "tdd", "qa", "verify")) and is_python_task:
            deliverables.append("test_service.py")
            if "pytest" in combined_text:
                commands.append("python3 -m pytest")
            else:
                commands.append("python3 test_service.py")
        elif "readme" in combined_text and "python" not in req_text_l:
            deliverables.append("README.md")
        elif any(w in combined_text for w in ("research", "compare", "literature", "synthes", "citation", "report", "summarize")) and not any(
            w in combined_text for w in ("python", "cli", "api", "script", "app", "service", "code")
        ):
            deliverables.append("report.md")
        else:
            file_matches = re.findall(r"\b([A-Za-z0-9_.-]+\.(?:md|txt|json|yaml|yml|html|css|ts|tsx|js|go|rs|py|blend|svg|pdf|docx|csv|sql))\b", combined_text)
            if file_matches:
                deliverables.append(file_matches[0])
            elif is_python_task:
                deliverables.append(f"{clean_ident}.py")
            # For non-file / non-software objectives (information, design, strategy, legal, creative),
            # leave deliverables empty instead of fabricating a .py file or another universal extension.

        if is_frontend_html and ("dashboard" in clean_ident or "frontend" in clean_ident):
            if "dashboard.html" not in deliverables:
                deliverables.append("dashboard.html")

        if is_testing and not commands:
            if "test_service.py" not in deliverables:
                deliverables.append("test_service.py")
            commands.append("python3 -m pytest" if "pytest" in combined_text else "python3 test_service.py")

        return deliverables, commands

    @classmethod
    def validate_and_build_from_host_decision(
        cls,
        objective: str,
        requirements: List[RequirementItem],
        host_decision: Dict[str, Any],
        inventory: Any,
        active_host: str = "",
        host_model: Optional[str] = None,
        is_compatible_fn: Optional[Callable[[str, str], bool]] = None,
    ) -> SemanticReasoningResult:
        """
        Deterministically validates a structured host AI reasoning decision against
        verified inventory, governance, justification, and requirement coverage rules.
        Never blindly trusts host-generated capability IDs or execution instructions.
        """
        validation_errors: List[str] = []
        rejected: List[Dict[str, str]] = list(host_decision.get("rejected_candidates", []))
        selections: List[CapabilitySelection] = []
        covered_req_ids: Set[str] = set()

        all_records = inventory.list_all() if hasattr(inventory, "list_all") else []
        by_urn = {r.urn: r for r in all_records}
        by_name = {r.name.lower(): r for r in all_records}
        agent_records = [r for r in all_records if getattr(r, "resource_type", None) == ResourceType.AGENT]

        raw_selected = host_decision.get("selected_capabilities")
        if raw_selected is None:
            raw_selected = host_decision.get("selected_skills")
        if raw_selected is None:
            raw_selected = host_decision.get("selections", [])
        for item in raw_selected:
            raw_urn = item.get("urn", "")
            rec = by_urn.get(raw_urn) or by_name.get(raw_urn.lower())
            if not rec:
                validation_errors.append(f"Rejected hallucinated/unverified capability '{raw_urn}' not in inventory.")
                rejected.append({"urn": raw_urn, "reason": "Not found in verified inventory"})
                continue

            if is_compatible_fn and not is_compatible_fn(rec.urn, active_host):
                validation_errors.append(f"Rejected host-incompatible capability '{rec.urn}'.")
                rejected.append({"urn": rec.urn, "reason": "Incompatible with active host"})
                continue

            justified, just_reason = cls.is_capability_justified(rec, objective, requirements)
            if not justified:
                validation_errors.append(f"Rejected unjustified capability '{rec.urn}': {just_reason}")
                rejected.append({"urn": rec.urn, "reason": just_reason})
                continue

            # Validate optional agent assignment
            agent_rec = None
            raw_agent = item.get("agent_id") or item.get("agent_urn")
            if raw_agent:
                agent_rec = by_urn.get(raw_agent) or by_name.get(raw_agent.lower())
                if not agent_rec or getattr(agent_rec, "resource_type", None) != ResourceType.AGENT:
                    validation_errors.append(f"Unverified agent '{raw_agent}' ignored; falling back to inventory match.")
                    agent_rec = None
            if not agent_rec:
                cov_reqs = [r for r in requirements if r.id in (item.get("covers_requirements") or [])]
                req_ctx = cov_reqs[0] if cov_reqs else (
                    requirements[0] if requirements else RequirementItem(id="obj", text=objective, kind="general", keywords=_extract_keywords(objective))
                )
                agent_rec = cls._match_existing_agent(rec, req_ctx, agent_records, active_host)

            # Validate paired skills
            valid_paired: List[str] = []
            for p_urn in item.get("paired_skills", []) or []:
                p_rec = by_urn.get(p_urn) or by_name.get(p_urn.lower())
                if p_rec and (not is_compatible_fn or is_compatible_fn(p_rec.urn, active_host)):
                    valid_paired.append(p_rec.urn)

            cov_ids = list(item.get("covers_requirements") or [])
            for cid in cov_ids:
                covered_req_ids.add(cid)

            cov_reqs = [r for r in requirements if r.id in cov_ids]
            delivs, cmds = cls._derive_deliverables_and_commands(rec.name, rec.description or "", cov_reqs)
            if item.get("expected_deliverables"):
                delivs = [
                    d for d in item["expected_deliverables"]
                    if isinstance(d, str) and d.strip() and ".." not in d and ":" not in d
                ] or delivs
            if item.get("verification_commands"):
                cmds = [
                    c for c in item["verification_commands"]
                    if isinstance(c, str) and c.strip()
                ] or cmds

            selections.append(
                CapabilitySelection(
                    urn=rec.urn,
                    name=rec.name,
                    resource_type=rec.resource_type.value if hasattr(rec.resource_type, "value") else str(rec.resource_type),
                    covers_requirements=cov_ids,
                    agent_urn=agent_rec.urn if agent_rec else None,
                    agent_id=agent_rec.name if agent_rec else None,
                    agent_source=getattr(getattr(agent_rec, "provenance", None), "source_path", None) if agent_rec else None,
                    paired_skills=valid_paired,
                    justification=item.get("justification") or just_reason,
                    expected_deliverables=delivs,
                    verification_commands=cmds,
                    step_id=item.get("step_id"),
                    role=item.get("role"),
                )
            )

        gaps: List[CapabilityGap] = []
        for g in host_decision.get("missing_capabilities", []) or []:
            gaps.append(
                CapabilityGap(
                    requirement_id=g.get("requirement_id", "unknown"),
                    requirement_text=g.get("requirement_text", g.get("needed_capability", "")),
                    reason=g.get("reason", "Identified missing capability by host reasoning"),
                    discovery_query=g.get("needed_capability", g.get("requirement_text", "")),
                )
            )

        # Ensure every explicit requirement is accounted for
        gap_req_ids = {g.requirement_id for g in gaps}
        for req in requirements:
            if req.id not in covered_req_ids and req.id not in gap_req_ids:
                gaps.append(
                    CapabilityGap(
                        requirement_id=req.id,
                        requirement_text=req.text,
                        reason="Requirement not covered by any validated capability",
                        discovery_query=req.text,
                    )
                )

        if not selections and not host_decision.get("verification_only"):
            validation_errors.append(
                "Host decision produced zero valid capability selections; authoritative orchestration requires at least one verified capability."
            )

        return SemanticReasoningResult(
            objective=objective,
            reasoning_mode="host_assisted",
            host_model=host_model,
            requirements=requirements,
            selections=selections,
            rejected_candidates=rejected,
            gaps=gaps,
            coverage_complete=len(gaps) == 0 and len(selections) > 0,
            validation_errors=validation_errors,
        )

    @classmethod
    def reason_locally(
        cls,
        objective: str,
        inventory: Any,
        active_host: str = "",
        is_compatible_fn: Optional[Callable[[str, str], bool]] = None,
        max_steps: int = 8,
    ) -> SemanticReasoningResult:
        """
        Deterministic local semantic reasoning fallback:
        - Decomposes objective into explicit requirements.
        - Retrieves candidates per requirement and validates justification.
        - Rejects unrelated capabilities and detects missing capability gaps.
        - Pairs selected skills with matching existing installed specialist agents.
        """
        clean_tokens = [t for t in re.split(r"[^a-zA-Z0-9_\-]+", (objective or "").strip().lower()) if t]
        vague_pronouns = {"it", "this", "that", "something", "anything", "everything", "stuff", "thing"}
        meaningful_kws = _extract_keywords(objective or "")
        is_ambiguous = (
            not clean_tokens
            or (len(clean_tokens) <= 2 and any(t in vague_pronouns for t in clean_tokens))
            or (len(meaningful_kws) == 0)
        )
        if is_ambiguous:
            return SemanticReasoningResult(
                objective=objective,
                reasoning_mode="local_fallback",
                host_model=None,
                requirements=[],
                selections=[],
                rejected_candidates=[],
                gaps=[],
                coverage_complete=False,
                needs_clarification=True,
                clarification_questions=[
                    "What target system, language, or deliverable should be built or modified?",
                    "Are there specific verification tests or acceptance criteria required?"
                ],
                abstention_reason="ambiguous_objective",
            )

        requirements = cls.decompose_requirements(objective)
        all_records = inventory.list_all() if hasattr(inventory, "list_all") else []
        agent_records = [r for r in all_records if getattr(r, "resource_type", None) == ResourceType.AGENT]

        # Pre-compute whole-objective search once (filter incompatible hosts BEFORE truncating to top 12)
        raw_obj_matches = inventory.search(objective, limit=40) if hasattr(inventory, "search") else []
        obj_matches = [
            om for om in raw_obj_matches
            if not om.urn.endswith((":call-me", ":call_me"))
            and (not is_compatible_fn or is_compatible_fn(om.urn, active_host))
        ][:25]
        obj_tokens = _extract_keywords(objective)
        obj_exp: Set[str] = set()
        for t in obj_tokens:
            obj_exp.add(t)
            obj_exp |= stem_token(t)
            for syn in TECHNICAL_SYNONYMS.get(t, []):
                obj_exp.add(syn.lower())

        obj_scores: Dict[str, float] = {}
        for om in obj_matches:
            obj_scores[om.urn] = HybridSemanticRetriever.score_record(om, objective.lower(), obj_tokens, obj_exp, set())

        def _infer_resp_kind(r_text: str, fallback: str = "general") -> str:
            if fallback and fallback not in ("explicit", "general"):
                return fallback
            toks = set(re.split(r"[^a-z0-9]+", (r_text or "").lower()))
            if toks & {"test", "tests", "testing", "pytest", "unittest", "tdd"}:
                return "testing"
            if toks & {"review", "audit", "verify", "verification", "validate", "validation", "evaluate"}:
                return "verification"
            if toks & {"document", "documentation", "docs", "readme", "runbook", "manual", "guide"}:
                return "documentation"
            if toks & {"research", "synthesize", "compare", "analyze", "analyse", "literature", "investigate"}:
                return "research"
            return "implementation"

        selected_by_urn: Dict[str, CapabilitySelection] = {}
        extra_selections: List[CapabilitySelection] = []
        req_kind_by_id: Dict[str, str] = {r.id: _infer_resp_kind(r.text, str(r.kind or "")) for r in requirements}
        rejected: List[Dict[str, str]] = []
        gaps: List[CapabilityGap] = []
        agent_cache: Dict[str, Optional[Any]] = {}

        # Discovery capability lookup (cached from all_records, zero extra inventory scan)
        discovery_urn = None
        for d_cand in all_records:
            d_name = d_cand.name.lower()
            d_desc = (d_cand.description or "").lower()
            if "skill-scout" in d_name or ("search" in d_desc and "skill" in d_desc and "source" in d_desc):
                discovery_urn = d_cand.urn
                break

        ws_recs = [
            r for r in all_records
            if getattr(r, "resource_type", None) != ResourceType.AGENT
            and not r.urn.endswith((":call-me", ":call_me"))
            and getattr(getattr(r, "provenance", None), "precedence_tier", "") in ("WORKSPACE", "WORKSPACE_LOCAL")
            and (not is_compatible_fn or is_compatible_fn(r.urn, active_host))
        ]

        # Build merged candidate pool: whole-objective top hits + workspace skills + selective per-requirement hits
        for req in requirements:
            req_lower = req.text.lower()
            req_exp: Set[str] = set(req.keywords)
            for t in req.keywords:
                req_exp |= stem_token(t)
                for syn in TECHNICAL_SYNONYMS.get(t, []):
                    req_exp.add(syn.lower())

            strong_for_req = []
            for om in obj_matches:
                if getattr(om, "resource_type", None) == ResourceType.AGENT or om.urn.endswith((":call-me", ":call_me")):
                    continue
                req_sc = HybridSemanticRetriever.score_record(om, req_lower, req.keywords, req_exp, set())
                if req_sc >= 35.0:
                    strong_for_req.append(om)

            req_wants_testing = any(w in req_lower for w in ("test", "pytest", "unittest", "tdd", "qa", "verify", "verification", "spec", "suite"))
            # Always search inventory for this requirement if obj_matches lacks a strong hit for THIS requirement
            if len(strong_for_req) >= 2 or not hasattr(inventory, "search"):
                merged = list(obj_matches)
                seen_m = {m.urn for m in merged}
                for wr in ws_recs:
                    if wr.urn not in seen_m:
                        merged.append(wr)
                        seen_m.add(wr.urn)
            else:
                req_matches = [
                    rm for rm in inventory.search(req.text, limit=25)
                    if not is_compatible_fn or is_compatible_fn(rm.urn, active_host)
                ][:20]
                # Multi-strategy semantic expansion: also retrieve using equivalent terminology
                # so skills with obscure names or alternate descriptions are always discovered.
                alt_terms = [
                    t for t in sorted(req_exp - set(req.keywords))
                    if len(t) >= 3 and t not in STOPWORDS
                ][:6]
                alt_matches = (
                    [
                        am for am in inventory.search(" ".join(alt_terms), limit=12)
                        if not is_compatible_fn or is_compatible_fn(am.urn, active_host)
                    ]
                    if alt_terms
                    else []
                )
                merged = list(obj_matches)
                seen_m = {m.urn for m in merged}
                for rm in req_matches + alt_matches + ws_recs:
                    if rm.urn not in seen_m:
                        merged.append(rm)
                        seen_m.add(rm.urn)
                if req_wants_testing:
                    for tm in inventory.search("test", limit=12):
                        if (not is_compatible_fn or is_compatible_fn(tm.urn, active_host)) and tm.urn not in seen_m:
                            merged.append(tm)
                            seen_m.add(tm.urn)

            skill_matches = [m for m in merged if getattr(m, "resource_type", None) != ResourceType.AGENT]
            if not skill_matches and hasattr(inventory, "search"):
                exp_matches = inventory.search(req.text, limit=20)
                skill_matches = [m for m in exp_matches if getattr(m, "resource_type", None) != ResourceType.AGENT]
                if exp_matches:
                    merged = exp_matches
            ordered_matches = skill_matches if skill_matches else merged
            req_covered = False

            scored_candidates: List[Tuple[float, Any]] = []
            for m in ordered_matches:
                if m.urn.endswith((":call-me", ":call_me")):
                    continue
                if is_compatible_fn and not is_compatible_fn(m.urn, active_host):
                    continue

                obj_score = obj_scores.get(m.urn)
                if obj_score is None:
                    obj_score = HybridSemanticRetriever.score_record(m, objective.lower(), obj_tokens, obj_exp, set())
                    obj_scores[m.urn] = obj_score
                req_score = HybridSemanticRetriever.score_record(m, req_lower, req.keywords, req_exp, set())
                best_score = req_score + (0.15 * obj_score if req_score > 0 else 0.0)
                if max(obj_score, req_score) < HybridSemanticRetriever.MIN_ABSTAIN_THRESHOLD:
                    rejected.append({"urn": m.urn, "reason": f"Score {best_score:.1f} below threshold"})
                    continue

                m_lower = m.name.lower()
                is_testing_cap = any(w in m_lower for w in ("testing", "tdd", "test-audit", "test-runner", "e2e-testing"))
                if is_testing_cap and not req_wants_testing:
                    rejected.append({"urn": m.urn, "reason": f"Testing capability not requested by '{req.text}'"})
                    continue

                elig = cls.assess_semantic_eligibility(
                    name=m.name,
                    description=getattr(m, "description", "") or "",
                    instructions=getattr(m, "raw_content", "") or "",
                    requirement_text=req.text,
                    objective=objective,
                )
                if not elig.eligible:
                    rejected.append({"urn": m.urn, "reason": elig.contradiction_reason or "Failed semantic eligibility"})
                    continue
                scored_candidates.append((0.5 * best_score + elig.relevance_score, m))

            # If lexical top-k missed a compatible skill whose structured purpose aligns (>= 40.0), recover it
            has_strong_req_cand = any(sc >= 50.0 for sc, _ in scored_candidates)
            if not has_strong_req_cand:
                seen_sc = {m.urn for _, m in scored_candidates}
                ws_recs = [
                    r for r in all_records
                    if getattr(getattr(r, "provenance", None), "precedence_tier", "") in ("WORKSPACE", "WORKSPACE_LOCAL")
                ]
                if len(all_records) <= 300:
                    fallback_pool = all_records
                else:
                    adaptive_limit = min(120, max(50, len(all_records) // 10))
                    ret_pool = HybridSemanticRetriever.search(all_records, req.text, limit=adaptive_limit)
                    ret_urns = {r.urn for r in ret_pool}
                    fallback_pool = list(ret_pool) + [r for r in ws_recs if r.urn not in ret_urns]
                for m in fallback_pool:
                    if m.urn in seen_sc or getattr(m, "resource_type", None) == ResourceType.AGENT or m.urn.endswith((":call-me", ":call_me")):
                        continue
                    if is_compatible_fn and not is_compatible_fn(m.urn, active_host):
                        continue
                    elig = cls.assess_semantic_eligibility(
                        name=m.name,
                        description=getattr(m, "description", "") or "",
                        instructions=getattr(m, "raw_content", "") or "",
                        requirement_text=req.text,
                        objective=objective,
                    )
                    if elig.eligible and elig.relevance_score >= 40.0:
                        scored_candidates.append((elig.relevance_score, m))

            # Rank by best_score descending so stronger retrieval results are never pushed out by clause order
            scored_candidates.sort(key=lambda x: x[0], reverse=True)
            top_req_score = scored_candidates[0][0] if scored_candidates else 0.0
            covered_domains_for_req: Set[str] = set()
            covered_anchors_for_req: Set[str] = set()
            covered_req_tokens: Set[str] = set()
            req_subj_tokens = [
                t for t in _extract_keywords(req.text)
                if t not in cls._ELIGIBILITY_GENERIC_WORDS
            ]
            from .capability_profile import extract_capability_profile

            for best_score, m in scored_candidates:
                m_prof = extract_capability_profile(m)
                m_dom = m_prof.domains[0] if m_prof.domains else "general"
                m_anchors = {
                    ap for ap in re.split(r"[-_:\s]+", m.name.lower())
                    if len(ap) >= 3 and ap not in cls._ELIGIBILITY_GENERIC_NAME_PARTS
                }
                m_vocab = set(_extract_keywords(f"{m.name} {getattr(m, 'description', '') or ''}"))
                for mv in list(m_vocab):
                    m_vocab |= stem_token(mv)
                    if mv in TECHNICAL_SYNONYMS:
                        m_vocab.update(w.lower() for w in TECHNICAL_SYNONYMS[mv])

                m_digest = (
                    getattr(m, "content_digest", None)
                    or getattr(m, "source_digest", None)
                    or hashlib.sha256((getattr(m, "raw_content", "") or "").strip().encode("utf-8")).hexdigest()
                    if (getattr(m, "content_digest", None) or getattr(m, "source_digest", None) or (getattr(m, "raw_content", "") or "").strip())
                    else None
                )
                same_identity_sel = None
                for s in selected_by_urn.values():
                    if s.urn == m.urn:
                        same_identity_sel = s
                        break
                    s_rec = next((r for r in all_records if r.urn == s.urn), None)
                    if s_rec is not None and m_digest:
                        s_digest = (
                            getattr(s_rec, "content_digest", None)
                            or getattr(s_rec, "source_digest", None)
                            or hashlib.sha256((getattr(s_rec, "raw_content", "") or "").strip().encode("utf-8")).hexdigest()
                            if (getattr(s_rec, "content_digest", None) or getattr(s_rec, "source_digest", None) or (getattr(s_rec, "raw_content", "") or "").strip())
                            else None
                        )
                        if s_digest and s_digest == m_digest:
                            same_identity_sel = s
                            break
                if same_identity_sel is not None:
                    existing_sel = same_identity_sel
                    if req.id not in existing_sel.covers_requirements:
                        existing_kinds = {req_kind_by_id.get(rid, "general") for rid in existing_sel.covers_requirements}
                        this_kind = req_kind_by_id.get(req.id, "general")
                        cache_key = (req.id, m.urn)
                        if cache_key not in agent_cache:
                            agent_cache[cache_key] = cls._match_existing_agent(m, req, agent_records, active_host)
                        req_agent = agent_cache[cache_key]
                        distinct_existing_agent = req_agent is not None and req_agent.name != existing_sel.agent_id
                        distinct_responsibility = bool(this_kind) and this_kind not in existing_kinds and this_kind != "general"
                        if distinct_existing_agent or distinct_responsibility:
                            # Autonomous 1:N / M:N: same capability URN equips a distinct specialist
                            # responsibility (hydrated once in core_bridge, executed independently).
                            already_extra = any(
                                (es.urn == m.urn or es.urn == existing_sel.urn)
                                and req.id in es.covers_requirements
                                for es in extra_selections
                            )
                            if not already_extra:
                                dyn_role = None
                                if req_agent is None:
                                    _rdig = hashlib.sha256(f"{objective}:{existing_sel.urn}:{this_kind}".encode("utf-8")).hexdigest()[:6]
                                    dyn_role = f"dynamic-{this_kind}-specialist-{_rdig}"
                                delivs_ex, cmds_ex = cls._derive_deliverables_and_commands(m.name, m.description or "", [req])
                                extra_selections.append(
                                    CapabilitySelection(
                                        urn=existing_sel.urn,
                                        name=existing_sel.name,
                                        resource_type=existing_sel.resource_type,
                                        covers_requirements=[req.id],
                                        agent_urn=req_agent.urn if req_agent else None,
                                        agent_id=req_agent.name if req_agent else None,
                                        agent_source=getattr(getattr(req_agent, "provenance", None), "source_path", None) if req_agent else None,
                                        role=req_agent.name if req_agent else dyn_role,
                                        paired_skills=[m.urn],
                                        justification=f"Autonomous shared-capability assignment for distinct responsibility '{this_kind}' on {req.id} (score={best_score:.1f})",
                                        expected_deliverables=delivs_ex,
                                        verification_commands=cmds_ex,
                                        relevance_score=best_score,
                                    )
                                )
                        else:
                            existing_sel.covers_requirements.append(req.id)
                    existing_sel.relevance_score = max(existing_sel.relevance_score, best_score)
                    covered_domains_for_req.add(m_dom)
                    covered_anchors_for_req |= m_anchors
                    covered_req_tokens |= {rt for rt in req_subj_tokens if rt in m_vocab or bool(stem_token(rt) & m_vocab)}
                    req_covered = True
                    continue

                # Marginal contribution filter: once req is covered, allow genuinely complementary
                # skills (including within the same domain!) that cover uncovered requirement tokens,
                # while pruning true duplicate-anchor/redundant capabilities with no new contribution.
                if req_covered:
                    uncovered_toks = [rt for rt in req_subj_tokens if rt not in covered_req_tokens]
                    newly_covered = [rt for rt in uncovered_toks if rt in m_vocab or bool(stem_token(rt) & m_vocab)]
                    if not newly_covered:
                        continue
                    if (m_anchors & covered_anchors_for_req) and len(newly_covered) < 2:
                        continue
                    if len(newly_covered) < 2 and best_score < top_req_score * 0.55:
                        continue

                covered_domains_for_req.add(m_dom)
                covered_anchors_for_req |= m_anchors
                covered_req_tokens |= {rt for rt in req_subj_tokens if rt in m_vocab or bool(stem_token(rt) & m_vocab)}
                req_covered = True
                if m.urn in selected_by_urn:
                    if req.id not in selected_by_urn[m.urn].covers_requirements:
                        selected_by_urn[m.urn].covers_requirements.append(req.id)
                    selected_by_urn[m.urn].relevance_score = max(selected_by_urn[m.urn].relevance_score, best_score)
                else:
                    cache_key = (req.id, m.urn)
                    if cache_key not in agent_cache:
                        agent_cache[cache_key] = cls._match_existing_agent(m, req, agent_records, active_host)
                    agent_rec = agent_cache[cache_key]
                    delivs, cmds = cls._derive_deliverables_and_commands(m.name, m.description or "", [req])
                    selected_by_urn[m.urn] = CapabilitySelection(
                        urn=m.urn,
                        name=m.name,
                        resource_type=m.resource_type.value if hasattr(m.resource_type, "value") else str(m.resource_type),
                        covers_requirements=[req.id],
                        agent_urn=agent_rec.urn if agent_rec else None,
                        agent_id=agent_rec.name if agent_rec else None,
                        agent_source=getattr(getattr(agent_rec, "provenance", None), "source_path", None) if agent_rec else None,
                        paired_skills=[m.urn],
                        justification=f"Defensible match for {req.id} (score={best_score:.1f})",
                        expected_deliverables=delivs,
                        verification_commands=cmds,
                        relevance_score=best_score,
                    )

            if not req_covered:
                gaps.append(
                    CapabilityGap(
                        requirement_id=req.id,
                        requirement_text=req.text,
                        reason="No installed capability satisfies requirement above confidence threshold",
                        discovery_query=req.text,
                        suggested_discovery_urn=discovery_urn,
                    )
                )
            else:
                req_spec_markers = {
                    w for w in re.split(r"[^a-z0-9_+#.-]+", req.text.lower())
                    if w in cls._CONTRADICTORY_DOMAIN_MARKERS
                }
                if req_spec_markers:
                    req_sel_urns = {s.urn for s in selected_by_urn.values() if req.id in s.covers_requirements}
                    covered_spec = set()
                    for rec_sel in all_records:
                        if getattr(rec_sel, "urn", None) in req_sel_urns:
                            sel_blob = f"{getattr(rec_sel, 'name', '')} {getattr(rec_sel, 'description', '') or ''} {(getattr(rec_sel, 'raw_content', '') or '')[:1500]}".lower()
                            sel_words = set(re.split(r"[^a-z0-9_+#.-]+", sel_blob))
                            covered_spec |= (req_spec_markers & sel_words)
                    uncovered_spec = sorted(req_spec_markers - covered_spec)
                    if uncovered_spec:
                        gaps.append(
                            CapabilityGap(
                                requirement_id=req.id,
                                requirement_text=req.text,
                                reason=f"Partial coverage only: missing capability for specialized domain(s) {uncovered_spec}",
                                discovery_query=" ".join(uncovered_spec) + " " + req.text,
                                suggested_discovery_urn=discovery_urn,
                            )
                        )
                elif len(req_subj_tokens) >= 3:
                    # General partial-coverage guard: separate functional requirements from
                    # audience/context modifiers (e.g. "personal", "simple", "modern") so general
                    # qualified capabilities are not falsely blocked for contextual wording.
                    _context_modifiers = {
                        "personal", "individual", "private", "custom", "modern", "simple", "clean",
                        "beautiful", "lightweight", "smart", "daily", "weekly", "monthly", "annual",
                        "family", "team", "enterprise", "internal", "external", "local", "online",
                        "new", "quick", "easy", "minimal", "advanced", "complete", "full",
                    }
                    # When building a software/UI artifact (dashboard, app, website, tracker, etc.),
                    # an unqualified general frontend/UI/viz capability can satisfy it without naming
                    # the application's subject domain unless a specialized/regulated domain marker applies.
                    func_req_tokens = [rt for rt in req_subj_tokens if rt not in _context_modifiers]
                    eval_tokens = func_req_tokens if func_req_tokens else req_subj_tokens
                    uncovered_subj = [rt for rt in eval_tokens if rt not in covered_req_tokens]
                    cov_ratio = (len(eval_tokens) - len(uncovered_subj)) / len(eval_tokens) if eval_tokens else 1.0
                    if cov_ratio < 0.5 and uncovered_subj:
                        gaps.append(
                            CapabilityGap(
                                requirement_id=req.id,
                                requirement_text=req.text,
                                reason=f"Partial coverage only ({len(eval_tokens) - len(uncovered_subj)}/{len(eval_tokens)} functional requirement tokens covered): missing {uncovered_subj}",
                                discovery_query=" ".join(uncovered_subj) + " " + req.text,
                                suggested_discovery_urn=discovery_urn,
                            )
                        )

        # Whole-objective confidence fallback ONLY when nothing matched per-requirement;
        # never pull in unrelated whole-objective hits to mask a specific uncovered gap.
        obj_wants_testing = any(w in objective.lower() for w in ("test", "pytest", "unittest", "tdd", "qa", "verify", "verification", "spec", "suite"))
        for om in ([m for m in obj_matches if getattr(m, "resource_type", None) != ResourceType.AGENT][:3] if not selected_by_urn else []):
            if om.urn.endswith((":call-me", ":call_me")):
                continue
            if is_compatible_fn and not is_compatible_fn(om.urn, active_host):
                continue
            sc = obj_scores.get(om.urn, 0.0)
            if sc < HybridSemanticRetriever.MIN_ABSTAIN_THRESHOLD:
                continue
            is_testing_cap = any(w in om.name.lower() for w in ("testing", "tdd", "test-audit", "test-runner", "e2e-testing"))
            if is_testing_cap and not obj_wants_testing:
                continue
            elig = cls.assess_semantic_eligibility(
                name=om.name,
                description=getattr(om, "description", "") or "",
                instructions=getattr(om, "raw_content", "") or "",
                requirement_text=objective,
                objective=objective,
            )
            if not elig.eligible:
                continue
            if om.urn not in selected_by_urn and not any(s.name.lower() == om.name.lower() for s in selected_by_urn.values()):
                om_anchors = {
                    ap for ap in re.split(r"[-_:\s]+", om.name.lower())
                    if len(ap) >= 3 and ap not in cls._ELIGIBILITY_GENERIC_NAME_PARTS
                }
                existing_anchors = {
                    ap for s in selected_by_urn.values()
                    for ap in re.split(r"[-_:\s]+", s.name.lower())
                    if len(ap) >= 3 and ap not in cls._ELIGIBILITY_GENERIC_NAME_PARTS
                }
                if om_anchors & existing_anchors:
                    continue
                req0 = requirements[0] if requirements else RequirementItem(id="obj", text=objective, kind="general", keywords=_extract_keywords(objective))
                agent_rec = agent_cache.get(req0.id) if req0 and req0.id in agent_cache else cls._match_existing_agent(om, req0, agent_records, active_host)
                delivs, cmds = cls._derive_deliverables_and_commands(om.name, om.description or "", [req0] if req0 else [])
                selected_by_urn[om.urn] = CapabilitySelection(
                    urn=om.urn,
                    name=om.name,
                    resource_type=om.resource_type.value if hasattr(om.resource_type, "value") else str(om.resource_type),
                    covers_requirements=[req0.id] if req0 else [],
                    agent_urn=agent_rec.urn if agent_rec else None,
                    agent_id=agent_rec.name if agent_rec else None,
                    agent_source=getattr(getattr(agent_rec, "provenance", None), "source_path", None) if agent_rec else None,
                    paired_skills=[om.urn],
                    justification=f"Confidence-preserving whole-objective match (score={sc:.1f})",
                    expected_deliverables=delivs,
                    verification_commands=cmds,
                    relevance_score=sc,
                )

        # Starter & core engineering capability fallback ONLY for uncovered gaps when lexical retrieval missed them
        obj_l = objective.lower()
        sw_markers = ("cli", "command-line", "python", "app", "application", "service", "api", "script", "module", "package", "manager", "tracker", "storage", "json", "database", "server")
        is_sw_obj = any(w in obj_l for w in sw_markers)
        if is_sw_obj and gaps:
            by_name_compat = {}
            for r in all_records:
                if getattr(r, "resource_type", None) == ResourceType.AGENT:
                    continue
                if is_compatible_fn and not is_compatible_fn(r.urn, active_host):
                    continue
                rn = r.name.lower()
                # Prefer system starter skills or host-native skills
                if rn not in by_name_compat or r.urn.startswith("urn:lcs:skill:system:"):
                    by_name_compat[rn] = r

            gap_texts_l = " ".join(g.requirement_text.lower() for g in gaps)
            needs_impl_gap = any(
                not any(w in g.requirement_text.lower() for w in ("test", "pytest", "unittest", "readme", "doc", "install", "usage"))
                for g in gaps
            )
            needs_test_gap = obj_wants_testing and any(
                any(w in g.requirement_text.lower() for w in ("test", "pytest", "unittest", "functional"))
                for g in gaps
            )
            needs_doc_gap = any(
                any(w in g.requirement_text.lower() for w in ("readme", "doc", "install", "usage"))
                for g in gaps
            )

            starter_targets = []
            if needs_impl_gap and re.search(r"\b(?:cli|command-line|python|app|application|service|api|manager|tracker|script|storage)\b", obj_l):
                starter_targets.extend(["python-scaffold", "python-patterns", "app-assembly"])
            if needs_test_gap:
                starter_targets.extend(["test-runner", "python-testing"])
            if needs_doc_gap and any(w in gap_texts_l for w in ("readme", "documentation", "docs", "install", "usage")):
                starter_targets.append("document-generate")

            for tname in starter_targets:
                rec = by_name_compat.get(tname)
                if not rec or rec.urn in selected_by_urn or any(s.name.lower() == tname for s in selected_by_urn.values()):
                    continue
                cov_reqs = [
                    r for r in requirements
                    if any(g.requirement_id == r.id for g in gaps)
                    and (
                        (tname in ("test-runner", "python-testing") and any(w in r.text.lower() for w in ("test", "pytest", "unittest", "functional")))
                        or (tname == "document-generate" and any(w in r.text.lower() for w in ("readme", "doc", "install", "usage")))
                        or (tname in ("python-scaffold", "python-patterns", "app-assembly") and not any(w in r.text.lower() for w in ("test", "readme", "doc")))
                    )
                ]
                if not cov_reqs:
                    continue
                req0 = cov_reqs[0]
                elig = cls.assess_semantic_eligibility(
                    name=rec.name,
                    description=getattr(rec, "description", "") or "",
                    instructions=getattr(rec, "raw_content", "") or "",
                    requirement_text=req0.text,
                    objective=objective,
                )
                if not elig.eligible:
                    continue
                agent_rec = cls._match_existing_agent(rec, req0, agent_records, active_host)
                delivs, cmds = cls._derive_deliverables_and_commands(rec.name, rec.description or "", cov_reqs)
                selected_by_urn[rec.urn] = CapabilitySelection(
                    urn=rec.urn,
                    name=rec.name,
                    resource_type=rec.resource_type.value if hasattr(rec.resource_type, "value") else str(rec.resource_type),
                    covers_requirements=[r.id for r in cov_reqs],
                    agent_urn=agent_rec.urn if agent_rec else None,
                    agent_id=agent_rec.name if agent_rec else None,
                    agent_source=getattr(getattr(agent_rec, "provenance", None), "source_path", None) if agent_rec else None,
                    paired_skills=[rec.urn],
                    justification=f"Core software-engineering capability match for '{tname}'",
                    expected_deliverables=delivs,
                    verification_commands=cmds,
                    relevance_score=65.0,
                )
                covered_by_fallback = {r.id for r in cov_reqs}
                gaps = [g for g in gaps if g.requirement_id not in covered_by_fallback]

        # Never close an expertise gap solely via a shared generic action verb (e.g. 'analyze',
        # 'evaluate', 'compare', 'research'). Require substantial domain-subject overlap.
        if gaps and selected_by_urn:
            remaining_gaps = []
            for g in gaps:
                if str(g.reason or "").startswith("Partial coverage only"):
                    remaining_gaps.append(g)
                    continue
                g_words = {w for w in re.split(r"[^a-z0-9]+", g.requirement_text.lower()) if len(w) >= 3 and w not in STOPWORDS}
                g_subj = g_words - cls._ELIGIBILITY_GENERIC_WORDS
                matched_sel = None
                if g_subj:
                    min_subj_hits = max(2, (len(g_subj) + 1) // 2)
                    for sel in selected_by_urn.values():
                        rec = next((r for r in all_records if r.urn == sel.urn), None)
                        cap_words = set(re.split(r"[^a-z0-9]+", f"{sel.name} {getattr(rec, 'description', '') or ''}".lower()))
                        for cw in list(cap_words):
                            cap_words |= stem_token(cw)
                        if len(g_subj & cap_words) >= min_subj_hits:
                            matched_sel = sel
                            break
                if matched_sel is not None:
                    if g.requirement_id not in matched_sel.covers_requirements:
                        matched_sel.covers_requirements.append(g.requirement_id)
                else:
                    remaining_gaps.append(g)
            gaps = remaining_gaps

        # Rank selections by relevance score and apply max_steps only as an explicit resource safeguard,
        # recalculating gaps for any requirement left uncovered after truncation.
        all_selections = list(selected_by_urn.values()) + extra_selections
        ranked_selections = sorted(all_selections, key=lambda s: s.relevance_score, reverse=True)
        if max_steps is not None and max_steps > 0 and len(ranked_selections) > max_steps:
            dropped_selections = ranked_selections[max_steps:]
            ranked_selections = ranked_selections[:max_steps]
            kept_reqs = {rid for s in ranked_selections for rid in s.covers_requirements}
            existing_gap_ids = {g.requirement_id for g in gaps}
            for ds in dropped_selections:
                for rid in ds.covers_requirements:
                    if rid not in kept_reqs and rid not in existing_gap_ids:
                        r_obj = next((r for r in requirements if r.id == rid), None)
                        if r_obj is not None:
                            gaps.append(CapabilityGap(
                                requirement_id=rid,
                                requirement_text=r_obj.text,
                                reason=f"Resource cap (max_steps={max_steps}) excluded capability '{ds.name}' covering this requirement.",
                                discovery_query=r_obj.text,
                                suggested_discovery_urn=discovery_urn,
                            ))
                            existing_gap_ids.add(rid)

        # Re-derive deliverables/commands with full covered requirements
        req_by_id = {r.id: r for r in requirements}
        for sel in ranked_selections:
            cov_reqs = [req_by_id[rid] for rid in sel.covers_requirements if rid in req_by_id]
            rec = next((r for r in all_records if r.urn == sel.urn), None)
            delivs, cmds = cls._derive_deliverables_and_commands(
                sel.name, (rec.description if rec else "") or "", cov_reqs
            )
            sel.expected_deliverables = delivs
            sel.verification_commands = cmds

        selections = ranked_selections
        # Multi-skill composition: link complementary skills assigned to the same installed agent
        skills_by_agent: Dict[str, List[str]] = {}
        for sel in selections:
            if sel.agent_id:
                skills_by_agent.setdefault(sel.agent_id, [])
                if sel.urn not in skills_by_agent[sel.agent_id]:
                    skills_by_agent[sel.agent_id].append(sel.urn)
        for sel in selections:
            if sel.agent_id and sel.agent_id in skills_by_agent:
                sel.paired_skills = list(skills_by_agent[sel.agent_id])

        abstention_reason = None
        if not selections and gaps:
            abstention_reason = "out_of_domain_or_missing_capability"

        return SemanticReasoningResult(
            objective=objective,
            reasoning_mode="local_fallback",
            host_model=None,
            requirements=requirements,
            selections=selections,
            rejected_candidates=rejected,
            gaps=gaps,
            coverage_complete=len(gaps) == 0 and len(selections) > 0,
            abstention_reason=abstention_reason,
        )
