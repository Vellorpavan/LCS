"""
Deep Capability Intelligence — Structured Capability Profiling & Objective Classification
========================================================================================
Extracts purpose, instructions summary, resources, prerequisites, limitations,
permissions, and relationships from installed capabilities without relying on
keyword matching alone, and classifies objective intent across software,
research/informational, analysis, documentation, and hybrid tasks.
"""

from __future__ import annotations

import copy
import hashlib
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Set, Tuple

_PROFILE_CACHE: Dict[Tuple[Any, ...], "CapabilityProfile"] = {}
_PROFILE_CACHE_LOCK = threading.Lock()
_PROFILE_CACHE_MAX = 2048


@dataclass
class CapabilityProfile:
    """Structured semantic profile of a discovered capability."""

    urn: str
    name: str
    resource_type: str
    purpose: str
    domains: List[str] = field(default_factory=list)
    prerequisites: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    resources: List[str] = field(default_factory=list)
    executable_resources: List[str] = field(default_factory=list)
    workflow_steps: List[str] = field(default_factory=list)
    conditional_steps: List[str] = field(default_factory=list)
    workflow_obligation_reason: str = ""
    declared_tools: List[str] = field(default_factory=list)
    read_only: bool = False
    restricted_write: bool = False
    responsibility: str = "general"
    context_anchors: List[str] = field(default_factory=list)
    related_capabilities: List[str] = field(default_factory=list)
    supported_tasks: List[str] = field(default_factory=list)
    inputs: List[str] = field(default_factory=list)
    outputs: List[str] = field(default_factory=list)
    applicability_conditions: List[str] = field(default_factory=list)
    supports_informational: bool = False
    supports_implementation: bool = False
    supports_verification: bool = False
    supports_documentation: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "urn": self.urn,
            "name": self.name,
            "resource_type": self.resource_type,
            "purpose": self.purpose,
            "domains": self.domains,
            "prerequisites": self.prerequisites,
            "limitations": self.limitations,
            "permissions": self.permissions,
            "resources": self.resources,
            "executable_resources": self.executable_resources,
            "workflow_steps": self.workflow_steps,
            "conditional_steps": self.conditional_steps,
            "workflow_obligation_reason": self.workflow_obligation_reason,
            "declared_tools": self.declared_tools,
            "read_only": self.read_only,
            "restricted_write": self.restricted_write,
            "responsibility": self.responsibility,
            "context_anchors": self.context_anchors,
            "related_capabilities": self.related_capabilities,
            "supported_tasks": self.supported_tasks,
            "inputs": self.inputs,
            "outputs": self.outputs,
            "applicability_conditions": self.applicability_conditions,
            "supports_informational": self.supports_informational,
            "supports_implementation": self.supports_implementation,
            "supports_verification": self.supports_verification,
            "supports_documentation": self.supports_documentation,
        }


def _extract_section_bullets(text: str, headings: Tuple[str, ...]) -> List[str]:
    """Extracts bullet items under matching markdown headings."""
    if not text:
        return []
    lines = text.splitlines()
    capturing = False
    items: List[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#"):
            hdr = stripped.lstrip("#").strip().lower()
            capturing = any(h in hdr for h in headings)
            continue
        if capturing:
            if stripped.startswith(("-", "*", "•")):
                val = stripped.lstrip("-*• ").strip()
                if val:
                    items.append(val[:180])
            elif re.match(r"^\d+\.\s+", stripped):
                items.append(re.sub(r"^\d+\.\s+", "", stripped)[:180])
    return items[:8]


def extract_capability_profile(record: Any) -> CapabilityProfile:
    """Builds a structured CapabilityProfile from a UnifiedResourceRecord or compatible object."""
    urn = getattr(record, "urn", "")
    name = getattr(record, "name", urn.split(":")[-1])
    rtype = getattr(record, "resource_type", "skill")
    if hasattr(rtype, "value"):
        rtype = rtype.value
    desc = str(getattr(record, "description", "") or "").strip()
    raw = str(getattr(record, "raw_content", "") or "")
    tags = [str(t).lower() for t in (getattr(record, "tags", None) or [])]
    cats = [str(c).lower() for c in (getattr(record, "categories", None) or [])]
    # Always hash actual raw_content so stale caller-supplied digests cannot serve obsolete profiles.
    raw_sha = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest() if raw else ""
    supplied_digest = str(getattr(record, "content_digest", None) or getattr(record, "source_digest", None) or "")
    cache_key = (urn, name, str(rtype), desc, raw_sha, supplied_digest, tuple(tags), tuple(cats))
    with _PROFILE_CACHE_LOCK:
        cached = _PROFILE_CACHE.get(cache_key)
    if cached is not None:
        return copy.deepcopy(cached)

    combined = f"{desc} {raw} {name}".lower()
    fm_description = ""
    if raw.lstrip().startswith("---"):
        fm_end_idx = raw.find("\n---", 3)
        if fm_end_idx != -1:
            for fm_l in raw[3:fm_end_idx].splitlines():
                if fm_l.strip().lower().startswith("description:"):
                    fm_description = fm_l.split(":", 1)[1].strip().strip("\"'")
                    break
    first_body_line = ""
    if raw:
        body_text = raw
        if raw.lstrip().startswith("---"):
            fm_end_idx = raw.find("\n---", 3)
            if fm_end_idx != -1:
                body_text = raw[fm_end_idx + 4:]
        for bl in body_text.splitlines():
            s_bl = bl.strip().lstrip("# ").strip()
            if s_bl:
                first_body_line = s_bl
                break
    purpose = desc or fm_description or first_body_line or f"Execute {name}"

    prerequisites = _extract_section_bullets(raw, ("prerequisite", "require", "depend"))
    limitations = _extract_section_bullets(raw, ("limitation", "constraint", "caveat", "not for", "when not"))
    permissions = _extract_section_bullets(raw, ("permission", "security", "access", "tool"))
    supported_tasks = _extract_section_bullets(raw, ("task", "capabilit", "use case", "supported", "what this"))
    inputs = _extract_section_bullets(raw, ("input", "parameter", "argument"))
    outputs = _extract_section_bullets(raw, ("output", "deliverable", "return", "artifact"))
    applicability_conditions = _extract_section_bullets(raw, ("when to use", "applicab", "trigger"))
    if not applicability_conditions and desc:
        for seg in re.split(r"[.;]", desc):
            if any(m in seg.lower() for m in ("use when", "when ", "for ", "designed for", "ideal for")):
                applicability_conditions.append(seg.strip()[:160])

    # Parse frontmatter tools & read-only / execution restrictions from full instructions
    declared_tools: List[str] = []
    if raw.lstrip().startswith("---"):
        fm_end = raw.find("\n---", 3)
        if fm_end != -1:
            fm_block = raw[3:fm_end]
            for fm_line in fm_block.splitlines():
                if fm_line.strip().lower().startswith("tools:"):
                    raw_tools = fm_line.split(":", 1)[1].strip().strip("[]")
                    declared_tools = [t.strip().strip("\"'") for t in raw_tools.split(",") if t.strip()]
                    break

    raw_lower = raw.lower()
    has_write_tool = any(t.lower() in {"write", "edit", "multiedit", "create", "patch", "write_file", "edit_file"} for t in declared_tools)
    explicit_ro = any(
        phrase in raw_lower
        for phrase in (
            "read-only inspection",
            "only for read-only",
            "never write, delete",
            "do not modify files",
            "must not write or modify",
            "read-only specialist",
        )
    )
    read_only = explicit_ro or (bool(declared_tools) and not has_write_tool and any(t.lower() in {"read", "grep", "glob", "read_file"} for t in declared_tools))
    restricted_write = read_only or any(
        phrase in raw_lower
        for phrase in (
            "write` may only create",
            "write may only create",
            "bash` must stay read-only",
            "bash must stay read-only",
            "writes outside",
            "you do not refactor or rewrite",
            "fix the error only",
        )
    )

    desc_name_lower = f"{name} {desc}".lower()
    if any(p in desc_name_lower for p in ("error resolution", "build error", "when rust builds fail", "when django setup or startup fails", "fixes cargo build", "fixes pip/poetry")) or "you do not refactor or rewrite" in raw_lower:
        responsibility = "error_resolution"
    elif any(p in desc_name_lower for p in ("extracts behavioral specs", "openspec", "brownfield project to spec-driven")):
        responsibility = "spec_extraction"
    elif any(p in desc_name_lower for p in ("code reviewer", "reviews ", "audits ", "security reviewer")):
        responsibility = "review"
    else:
        responsibility = "general"

    # Extract corroborating technical context anchors from description/instructions (for ambiguous-term disambiguation)
    _anchor_candidates = (
        "cargo", "rustc", "crate", "clippy", "borrow checker",
        "django", "manage.py", "collectstatic", "runserver", "drf",
        "ragas", "vector store", "chunking", "embedding", "retrieval-augmented",
        "openspec", "brownfield", "pytest", "unittest", "fastapi", "react", "typescript",
        "blender", "pbr", "shader", "mesh", "postgresql", "sqlite", "sqlalchemy",
    )
    context_anchors = [a for a in _anchor_candidates if a in combined]

    # Extract mandatory vs conditional workflow steps from full instructions.
    # Skip fenced code blocks (templates/examples) and pure markdown reference links.
    workflow_steps: List[str] = []
    conditional_steps: List[str] = []
    _cond_markers = ("optional", "if applicable", "when needed", "if available", "if requested", "only if", "may optionally")
    _md_link_only_re = re.compile(r"^\[[^\]]+\]\([^)]+\)\.?$")
    in_wf_section = False
    in_cond_section = False
    in_code_fence = False
    for line in raw.splitlines():
        st = line.strip()
        if st.startswith(("```", "~~~")):
            in_code_fence = not in_code_fence
            continue
        if in_code_fence:
            continue
        if st.startswith("#"):
            hdr = st.lstrip("#").strip()
            hdr_l = hdr.lower()
            in_cond_section = any(cm in hdr_l for cm in _cond_markers)
            in_wf_section = any(h in hdr_l for h in ("workflow", "execution", "procedure", "steps", "how to", "protocol"))
            if re.match(r"^step\s+\d+\b", hdr_l) and not in_cond_section:
                workflow_steps.append(hdr[:120])
            continue
        is_numbered = bool(re.match(r"^\d+\.\s+", st))
        if in_wf_section and (is_numbered or st.startswith(("-", "*"))):
            item = re.sub(r"^(?:\d+\.|[-*])\s+", "", st).strip()
            if not item or _md_link_only_re.match(item):
                continue
            if in_cond_section or any(cm in item.lower() for cm in _cond_markers):
                conditional_steps.append(item[:140])
            else:
                workflow_steps.append(item[:140])
    workflow_steps = workflow_steps[:6]
    conditional_steps = conditional_steps[:6]

    # Extract referenced resource paths or scripts; distinguish executable scripts from passive references
    resources = sorted(set(re.findall(r"\b(?:scripts|references|assets|templates)/[A-Za-z0-9_./-]+\b", raw)))[:10]
    executable_resources = [
        rp for rp in resources
        if rp.startswith("scripts/") or rp.endswith((".py", ".sh", ".bash", ".js", ".ts"))
    ]
    if workflow_steps or executable_resources:
        workflow_obligation_reason = f"derived_from_instructions(steps={len(workflow_steps)}, exec_resources={len(executable_resources)})"
    else:
        workflow_obligation_reason = "declarative_guidance_only: no mandatory workflow steps or executable scripts declared"
    related = sorted(set(re.findall(r"\burn:lcs:[a-z0-9_:.-]+\b", raw)))[:10]

    desc_purpose_l = f"{desc} {purpose} {name}".lower()
    desc_tokens = set(re.split(r"[^a-z0-9_+#]+", desc_purpose_l))
    domains: Set[str] = set(tags + cats)
    if desc_tokens & {"research", "search", "literature", "fact", "source", "sources", "evidence", "clinical", "synthesis", "synthesize", "ethnographic", "anthropology", "analysis", "analyze", "study"}:
        domains.add("research")
    if desc_tokens & {"python", "typescript", "javascript", "rust", "go", "api", "cli", "scaffold", "code", "backend", "frontend", "coding", "software", "programming", "compiler", "database", "sql", "sqlite", "postgresql", "migration", "migrations", "schema", "devops", "kubernetes"}:
        domains.add("engineering")
    if desc_tokens & {"test", "tests", "testing", "pytest", "unittest", "qa", "verify", "verification", "audit", "audits", "auditing", "review", "reviews", "reviewer", "eval", "evaluation"}:
        domains.add("verification")
    if desc_tokens & {"readme", "documentation", "docs", "tutorial", "changelog", "markdown", "runbook", "runbooks", "guide", "guides", "manual", "manuals", "technical-writer"}:
        domains.add("documentation")

    # Prioritize primary domain semantically from description/purpose first, name as supporting signal
    if "engineering" in domains and (desc_tokens & {"scaffold", "assembly", "builder", "python", "typescript", "javascript", "rust", "api", "backend", "frontend", "cli", "code", "software"}):
        ordered_domains = ["engineering"] + sorted(domains - {"engineering"})
    elif "verification" in domains and (desc_tokens & {"test", "tests", "testing", "qa", "verify", "verification", "audit", "review", "reviewer"}):
        ordered_domains = ["verification"] + sorted(domains - {"verification"})
    elif "research" in domains and (desc_tokens & {"research", "literature", "evidence", "clinical", "synthesis", "synthesize", "ethnographic"}):
        ordered_domains = ["research"] + sorted(domains - {"research"})
    else:
        ordered_domains = sorted(domains)

    profile = CapabilityProfile(
        urn=urn,
        name=name,
        resource_type=str(rtype),
        purpose=purpose[:260],
        domains=ordered_domains,
        prerequisites=prerequisites,
        limitations=limitations,
        permissions=permissions,
        resources=resources,
        executable_resources=executable_resources,
        workflow_steps=workflow_steps,
        conditional_steps=conditional_steps,
        workflow_obligation_reason=workflow_obligation_reason,
        declared_tools=declared_tools,
        read_only=read_only,
        restricted_write=restricted_write,
        responsibility=responsibility,
        context_anchors=context_anchors,
        related_capabilities=related,
        supported_tasks=supported_tasks[:8],
        inputs=inputs[:6],
        outputs=outputs[:6],
        applicability_conditions=applicability_conditions[:6],
        supports_informational="research" in domains or any(w in combined for w in ("explain", "summarize", "compare", "investigate", "evaluate")),
        supports_implementation="engineering" in domains,
        supports_verification="verification" in domains,
        supports_documentation="documentation" in domains,
    )
    with _PROFILE_CACHE_LOCK:
        if len(_PROFILE_CACHE) >= _PROFILE_CACHE_MAX:
            _PROFILE_CACHE.pop(next(iter(_PROFILE_CACHE)), None)
        _PROFILE_CACHE[cache_key] = copy.deepcopy(profile)
    return profile


def classify_objective_mode(objective: str) -> Dict[str, Any]:
    """
    Classifies an objective into primary mode ('implementation', 'informational',
    'analysis', 'documentation', 'hybrid') and required artifact expectations.
    """
    obj_l = (objective or "").lower()
    impl_action_markers = (
        "build", "implement", "create", "develop", "scaffold", "write a", "fix", "refactor",
    )
    info_markers = (
        "research", "explain", "compare", "summarize", "analyze", "analyse", "investigate",
        "evaluate", "what is", "how does", "why does", "report on", "audit", "find out",
    )
    doc_markers = ("readme", "documentation", "docs", "guide", "manual")
    test_markers = ("unit test", "functional test", "pytest", "unittest", "tdd", "test suite", "integration test")

    has_impl = any(m in obj_l for m in impl_action_markers)
    has_info = any(m in obj_l for m in info_markers)
    has_doc = any(m in obj_l for m in doc_markers)
    has_test = any(m in obj_l for m in test_markers)

    if has_impl and has_info:
        mode = "hybrid"
    elif has_impl:
        mode = "implementation"
    elif has_info:
        mode = "informational"
    elif has_doc:
        mode = "documentation"
    else:
        mode = "analysis"

    return {
        "mode": mode,
        "requires_code_deliverables": has_impl,
        "requires_informational_evaluation": has_info and not has_impl,
        "requires_documentation": has_doc,
        "requires_functional_tests": has_test or has_impl,
    }
