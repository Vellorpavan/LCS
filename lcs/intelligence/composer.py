"""
Intelligent Skill-to-Agent Composer (Dynamic Multi-Agent Team Architecture)
===========================================================================
Composes selected capabilities into an actionable multi-agent execution plan
supporting all four skill-to-agent topologies:
  - 1:1 (one skill assigned to one specialist agent)
  - N:1 (multiple complementary skills empowering one specialist agent)
  - 1:N (one shared skill empowering multiple collaborating agents)
  - M:N (multiple skills distributed across collaborating agents)

Prefers the most suitable existing installed specialist agents, and when no
suitable specialist exists, dynamically configures a task-specific native agent
specification using the relevant skill instructions, resources, objective,
tools, and constraints.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class DynamicAgentSpec:
    """Task-specific native agent configuration synthesized when no specialist exists."""

    agent_name: str
    mission: str
    assigned_skills: List[str]
    tools: List[str] = field(default_factory=list)
    constraints: List[str] = field(default_factory=list)
    resources: List[str] = field(default_factory=list)
    dynamically_configured: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_name": self.agent_name,
            "mission": self.mission,
            "assigned_skills": self.assigned_skills,
            "tools": self.tools,
            "constraints": self.constraints,
            "resources": self.resources,
            "dynamically_configured": self.dynamically_configured,
        }


@dataclass
class AgentAssignment:
    """Represents a composed specialist member and its assigned skills/steps."""

    agent_id: str
    role: str
    agent_urn: Optional[str]
    agent_source: Optional[str]
    dynamically_configured: bool
    skills: List[str] = field(default_factory=list)
    step_ids: List[str] = field(default_factory=list)
    dynamic_spec: Optional[DynamicAgentSpec] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "agent_urn": self.agent_urn,
            "agent_source": self.agent_source,
            "dynamically_configured": self.dynamically_configured,
            "skills": list(self.skills),
            "step_ids": list(self.step_ids),
            "dynamic_spec": self.dynamic_spec.to_dict() if self.dynamic_spec else None,
        }


class SkillToAgentComposer:
    """
    First-class dynamic skill-to-agent composer.
    Never hardcodes fixed agent counts, roles, or static skill-to-agent maps.
    """

    @classmethod
    def compose(
        cls,
        objective: str,
        steps: List[Dict[str, Any]],
        profiles_by_urn: Optional[Dict[str, Any]] = None,
        host_decision: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Composes steps into an adaptive specialist team supporting 1:1, N:1, 1:N, and M:N
        skill-to-agent topologies, synthesizing DynamicAgentSpec where no existing
        specialist agent is available.
        """
        profiles_by_urn = profiles_by_urn or {}
        hd_agents = (host_decision or {}).get("agent_assignments") or {}
        assignments: Dict[str, AgentAssignment] = {}
        skill_to_agents: Dict[str, List[str]] = {}

        for step in steps:
            urn = step.get("capability_urn", "")
            step_id = step.get("step_id", "")
            cap_name = step.get("display_name") or urn.split(":")[-1]
            prof = profiles_by_urn.get(urn)

            # Explicit host_decision multi-agent override (supports 1:N and M:N)
            override = hd_agents.get(step_id) or hd_agents.get(urn)
            if isinstance(override, dict) and override.get("role"):
                step["role"] = str(override["role"])
                if override.get("agent_id"):
                    step["agent_id"] = str(override["agent_id"])

            existing_agent_id = step.get("agent_id")
            existing_agent_urn = step.get("agent_urn")
            existing_agent_source = step.get("agent_source")

            if existing_agent_id and not (
                str(existing_agent_id).startswith("dynamic-") and "-specialist-" in str(existing_agent_id)
            ):
                key = existing_agent_id
                role = step.get("role") or existing_agent_id
                is_dynamic = False
                dyn_spec = None
            else:
                # Honor a distinct responsibility-scoped dynamic role assigned upstream (autonomous 1:N / M:N)
                explicit_dyn_role = str(step.get("role") or "").strip()
                has_explicit_dyn_role = explicit_dyn_role.startswith("dynamic-") and "-specialist-" in explicit_dyn_role
                if has_explicit_dyn_role:
                    role = explicit_dyn_role
                    key = role
                    existing_dyn_key = key if key in assignments else None
                else:
                    # Consolidate complementary dynamic steps sharing the same primary domain (N:1 minimum team)
                    domain = (prof.domains[0] if prof and prof.domains else "execution")
                    existing_dyn_key = next(
                        (
                            k for k, a in assignments.items()
                            if a.dynamically_configured and k.startswith(f"dynamic-{domain}-specialist-")
                        ),
                        None,
                    )
                    if existing_dyn_key:
                        key = existing_dyn_key
                        role = existing_dyn_key
                    else:
                        digest = hashlib.sha256(f"{objective}:{domain}".encode("utf-8")).hexdigest()[:6]
                        role = f"dynamic-{domain}-specialist-{digest}"
                        key = role
                if existing_dyn_key and existing_dyn_key in assignments:
                    is_dynamic = True
                    dyn_spec = assignments[existing_dyn_key].dynamic_spec
                    if dyn_spec and urn not in dyn_spec.assigned_skills:
                        dyn_spec.assigned_skills.append(urn)
                    step["role"] = role
                    step["dynamically_configured_agent"] = dyn_spec.to_dict() if dyn_spec else None
                else:
                    is_dynamic = True
                    constraints = list(prof.limitations) if prof and prof.limitations else [
                        "Stay strictly within authorized workspace boundaries.",
                        "Report objective evidence and verification outcomes truthfully.",
                    ]
                    tools = list(prof.permissions) if prof and prof.permissions else [
                        "read_file", "write_file", "edit_file", "run_command"
                    ]
                    resources = list(prof.resources) if prof and prof.resources else []
                    mission = (
                        f"Execute '{cap_name}' ({prof.purpose if prof else step.get('selection_reason', '')}) "
                        f"to advance objective: {objective[:180]}"
                    )
                    dyn_spec = DynamicAgentSpec(
                        agent_name=role,
                        mission=mission,
                        assigned_skills=list(dict.fromkeys([urn] + list(step.get("paired_skills") or []))),
                        tools=tools,
                        constraints=constraints,
                        resources=resources,
                        dynamically_configured=True,
                    )
                    step["role"] = role
                    step["dynamically_configured_agent"] = dyn_spec.to_dict()

            step["agent_composition_mode"] = "existing_specialist" if not is_dynamic else "dynamic_native_agent"

            if key not in assignments:
                assignments[key] = AgentAssignment(
                    agent_id=key,
                    role=role,
                    agent_urn=existing_agent_urn,
                    agent_source=existing_agent_source,
                    dynamically_configured=is_dynamic,
                    skills=[],
                    step_ids=[],
                    dynamic_spec=dyn_spec,
                )
            asg = assignments[key]
            if urn and urn not in asg.skills:
                asg.skills.append(urn)
            if step_id and step_id not in asg.step_ids:
                asg.step_ids.append(step_id)

            skill_to_agents.setdefault(urn, [])
            if key not in skill_to_agents[urn]:
                skill_to_agents[urn].append(key)

        # Backfill paired_skills on every step so N:1 specialists receive all complementary skills
        for step in steps:
            key = step.get("agent_id") or step.get("role")
            if key in assignments:
                step["paired_skills"] = list(dict.fromkeys(assignments[key].skills))

        # Classify observed composition topologies
        topologies: List[str] = []
        has_n_to_1 = any(len(a.skills) > 1 for a in assignments.values())
        has_1_to_n = any(len(agts) > 1 for agts in skill_to_agents.values())
        if has_n_to_1 and has_1_to_n:
            topologies.append("M:N")
        elif has_n_to_1:
            topologies.append("N:1")
        elif has_1_to_n:
            topologies.append("1:N")
        else:
            topologies.append("1:1")

        return {
            "topologies": topologies,
            "team_size": len(assignments),
            "skill_count": len(skill_to_agents),
            "dynamic_agent_count": sum(1 for a in assignments.values() if a.dynamically_configured),
            "requires_collective_sync": len(assignments) >= 2,
            "agent_team": [a.to_dict() for a in assignments.values()],
            "skill_to_agents": skill_to_agents,
        }
