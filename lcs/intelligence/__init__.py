"""LCS Intelligence package: host-assisted semantic reasoning and requirement coverage validation."""
from .capability_profile import (
    CapabilityProfile,
    extract_capability_profile,
    classify_objective_mode,
)
from .composer import (
    DynamicAgentSpec,
    AgentAssignment,
    SkillToAgentComposer,
)
from .semantic_reasoner import (
    RequirementItem,
    CapabilitySelection,
    CapabilityGap,
    SemanticReasoningResult,
    SemanticReasoner,
)

__all__ = [
    "CapabilityProfile",
    "extract_capability_profile",
    "classify_objective_mode",
    "DynamicAgentSpec",
    "AgentAssignment",
    "SkillToAgentComposer",
    "RequirementItem",
    "CapabilitySelection",
    "CapabilityGap",
    "SemanticReasoningResult",
    "SemanticReasoner",
]
