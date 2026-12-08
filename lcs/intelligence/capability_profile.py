"""
Deep Capability Intelligence — Structured Capability Profiling & Objective Classification
========================================================================================
Extracts purpose, instructions summary, resources, prerequisites, limitations,
permissions, and relationships from installed capabilities without relying on
keyword matching alone, and classifies objective intent across software,
research/informational, analysis, documentation, and hybrid tasks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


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
    related_capabilities: List[str] = field(default_factory=list)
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
            "related_capabilities": self.related_capabilities,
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

    combined = f"{name} {desc} {raw[:1500]}".lower()
    purpose = desc or (raw.splitlines()[0].strip("# ").strip() if raw else f"Execute {name}")

    prerequisites = _extract_section_bullets(raw, ("prerequisite", "require", "depend"))
    limitations = _extract_section_bullets(raw, ("limitation", "constraint", "caveat", "not for", "when not"))
    permissions = _extract_section_bullets(raw, ("permission", "security", "access", "tool"))

    # Extract referenced resource paths or scripts
    resources = sorted(set(re.findall(r"\b(?:scripts|references|assets|templates)/[A-Za-z0-9_./-]+\b", raw)))[:10]
    related = sorted(set(re.findall(r"\burn:lcs:[a-z0-9_:.-]+\b", raw)))[:10]

    domains: Set[str] = set(tags + cats)
    if any(w in combined for w in ("research", "search", "web", "literature", "fact", "source", "evidence", "analy")):
        domains.add("research")
    if any(w in combined for w in ("python", "typescript", "javascript", "rust", "go", "api", "cli", "scaffold", "app", "code", "backend", "frontend", "assemble", "service", "entrypoint")):
        domains.add("engineering")
    if any(w in combined for w in ("test", "pytest", "unittest", "qa", "verify", "audit", "review", "eval")):
        domains.add("verification")
    if any(w in combined for w in ("readme", "documentation", "docs", "tutorial", "changelog", "markdown")):
        domains.add("documentation")

    # Prioritize primary domain semantically rather than alphabetically
    if "engineering" in domains and any(w in name.lower() for w in ("scaffold", "assembly", "builder", "python", "api", "backend", "frontend", "cli")):
        ordered_domains = ["engineering"] + sorted(domains - {"engineering"})
    elif "verification" in domains and any(w in name.lower() for w in ("test", "qa", "verify", "audit", "review")):
        ordered_domains = ["verification"] + sorted(domains - {"verification"})
    elif "research" in domains and any(w in name.lower() for w in ("research", "literature", "evidence", "synthes")):
        ordered_domains = ["research"] + sorted(domains - {"research"})
    else:
        ordered_domains = sorted(domains)

    return CapabilityProfile(
        urn=urn,
        name=name,
        resource_type=str(rtype),
        purpose=purpose[:260],
        domains=ordered_domains,
        prerequisites=prerequisites,
        limitations=limitations,
        permissions=permissions,
        resources=resources,
        related_capabilities=related,
        supports_informational="research" in domains or any(w in combined for w in ("explain", "summarize", "compare", "investigate", "evaluate")),
        supports_implementation="engineering" in domains,
        supports_verification="verification" in domains,
        supports_documentation="documentation" in domains,
    )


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
