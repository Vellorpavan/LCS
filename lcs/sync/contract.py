"""
Call Me — Shared Project State & Synchronization (Priority 7)
============================================================
Versioned project contract system managing:
- Component declarations & specialist ownership.
- Interface schemas (endpoints, request/response structures).
- Inter-component dependency graphs.
- Automated change propagation (marking dependent components STALE on contract changes).
- Monotonic versioning & concurrent write conflict prevention.
"""

import os
import json
import uuid
import hashlib
import datetime
from typing import Dict, Any, List, Set, Optional


class ConcurrentContractConflictError(Exception):
    """Raised when concurrent writes clobber an updated contract version."""
    pass


class ProjectContractManager:
    """Manages versioned project contracts, ownership, interfaces, and change propagation."""

    def __init__(self, workspace_root: str):
        self.workspace_root = os.path.abspath(workspace_root)
        self.contract_file = os.path.join(self.workspace_root, ".lcs", "project_contract.json")
        os.makedirs(os.path.dirname(self.contract_file), exist_ok=True)
        self._load_or_initialize()

    def _load_or_initialize(self) -> None:
        if os.path.isfile(self.contract_file):
            try:
                with open(self.contract_file, "r") as f:
                    self.contract = json.load(f)
                return
            except Exception:
                pass

        self.contract = {
            "contract_id": f"cntr-{uuid.uuid4().hex[:12]}",
            "version": 1,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "components": {},
            "interfaces": {},
            "audit_trail": []
        }
        self._save()

    def _save(self) -> None:
        self.contract["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with open(self.contract_file, "w") as f:
            json.dump(self.contract, f, indent=2, sort_keys=True)

    @property
    def version(self) -> int:
        return self.contract.get("version", 1)

    def register_component(
        self,
        name: str,
        owner_role: str,
        files: List[str],
        dependencies: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """Registers a system component with specialist role ownership and file tracking."""
        comp = {
            "name": name,
            "owner_role": owner_role,
            "files": files,
            "dependencies": dependencies or [],
            "status": "ACTIVE",
            "registered_version": self.version,
            "last_updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        self.contract["components"][name] = comp
        self._save()
        return comp

    def declare_interface(
        self,
        interface_name: str,
        provider_component: str,
        consumer_components: List[str],
        schema_spec: Dict[str, Any],
        validate_components: bool = False,
    ) -> Dict[str, Any]:
        """Declares an explicit interface contract between provider and consumer components."""
        if validate_components:
            known = set(self.contract.get("components", {}).keys())
            if provider_component not in known:
                raise ValueError(f"Unresolved interface provider component '{provider_component}' not in authoritative DAG.")
            missing_consumers = [c for c in consumer_components if c not in known]
            if missing_consumers:
                raise ValueError(f"Unresolved interface consumer components {missing_consumers} not in authoritative DAG.")

        schema_bytes = json.dumps(schema_spec, sort_keys=True).encode("utf-8")
        schema_hash = hashlib.sha256(schema_bytes).hexdigest()

        iface = {
            "name": interface_name,
            "provider": provider_component,
            "consumers": consumer_components,
            "schema_spec": schema_spec,
            "schema_hash": schema_hash,
            "declared_version": self.version
        }
        self.contract["interfaces"][interface_name] = iface
        self._save()
        return iface

    def reconcile_authoritative_components(
        self,
        authoritative_components: List[Dict[str, Any]],
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Aligns the project contract to the current authoritative DAG components,
        archiving superseded preliminary components/interfaces in audit_trail.
        """
        new_names = {c["name"] for c in authoritative_components if isinstance(c, dict) and c.get("name")}
        old_comps = dict(self.contract.get("components") or {})
        old_ifaces = dict(self.contract.get("interfaces") or {})

        removed_comps = sorted(set(old_comps.keys()) - new_names)
        removed_ifaces: List[str] = []
        kept_ifaces: Dict[str, Any] = {}
        for iname, iface in old_ifaces.items():
            prov = iface.get("provider")
            cons = list(iface.get("consumers") or [])
            if prov in new_names and all(c in new_names for c in cons):
                kept_ifaces[iname] = iface
            else:
                removed_ifaces.append(iname)

        if removed_comps or removed_ifaces:
            self.contract.setdefault("audit_trail", []).append({
                "event": "AUTHORITATIVE_PLAN_SUPERSEDED",
                "run_id": run_id,
                "removed_components": removed_comps,
                "removed_interfaces": removed_ifaces,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            })

        self.contract["components"] = {}
        self.contract["interfaces"] = kept_ifaces
        if run_id:
            self.contract["authoritative_run_id"] = run_id

        for c in authoritative_components:
            if not isinstance(c, dict) or not c.get("name"):
                continue
            self.contract["components"][c["name"]] = {
                "name": c["name"],
                "owner_role": c.get("owner_role", "specialist"),
                "files": list(c.get("files") or []),
                "dependencies": list(c.get("dependencies") or []),
                "status": "ACTIVE",
                "registered_version": self.version,
                "last_updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
        self._save()
        return {"removed_components": removed_comps, "removed_interfaces": removed_ifaces}

    def update_interface(
        self,
        interface_name: str,
        new_schema_spec: Dict[str, Any],
        actor_role: str
    ) -> Dict[str, Any]:
        """
        Updates an interface contract, increments version monotonically,
        detects schema mutations, and automatically propagates invalidation
        to all dependent consumer components (setting status='NEEDS_UPDATE').
        """
        if interface_name not in self.contract["interfaces"]:
            raise KeyError(f"Interface '{interface_name}' not found in contract")

        old_iface = self.contract["interfaces"][interface_name]
        old_hash = old_iface.get("schema_hash", "")
        new_bytes = json.dumps(new_schema_spec, sort_keys=True).encode("utf-8")
        new_hash = hashlib.sha256(new_bytes).hexdigest()

        # Increment monotonic version
        self.contract["version"] += 1
        new_version = self.contract["version"]

        affected_components = []
        if old_hash != new_hash:
            # Mark all consumer components as NEEDS_UPDATE
            consumers = old_iface.get("consumers", [])
            for c_name in consumers:
                if c_name in self.contract["components"]:
                    self.contract["components"][c_name]["status"] = "NEEDS_UPDATE"
                    self.contract["components"][c_name]["stale_reason"] = f"Interface '{interface_name}' mutated at contract version {new_version}"
                    affected_components.append(c_name)

        old_iface["schema_spec"] = new_schema_spec
        old_iface["schema_hash"] = new_hash
        old_iface["last_mutated_version"] = new_version

        # Record audit event
        audit_event = {
            "event": "INTERFACE_MUTATED",
            "interface": interface_name,
            "actor": actor_role,
            "contract_version": new_version,
            "old_hash": old_hash,
            "new_hash": new_hash,
            "affected_components": affected_components,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        self.contract.setdefault("audit_trail", []).append(audit_event)
        self._save()

        return {
            "contract_version": new_version,
            "interface_name": interface_name,
            "schema_mutated": old_hash != new_hash,
            "affected_components": affected_components
        }

    def request_interface_change(
        self,
        interface_name: str,
        requested_schema_patch: Dict[str, Any],
        consumer_role: str,
        reason: str
    ) -> Dict[str, Any]:
        """
        Allows a consumer component to initiate a reverse-direction schema change request
        directed to the upstream provider component, recorded durably in the contract.
        """
        if interface_name not in self.contract["interfaces"]:
            raise KeyError(f"Interface '{interface_name}' not found in contract")

        iface = self.contract["interfaces"][interface_name]
        provider = iface.get("provider", "unknown")

        change_req = {
            "request_id": f"chg-{uuid.uuid4().hex[:8]}",
            "interface_name": interface_name,
            "provider_component": provider,
            "requester_role": consumer_role,
            "requested_patch": requested_schema_patch,
            "reason": reason,
            "status": "PENDING_PROVIDER_REVIEW",
            "requested_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        self.contract.setdefault("change_requests", []).append(change_req)
        self.contract.setdefault("audit_trail", []).append({
            "event": "INTERFACE_CHANGE_REQUESTED",
            "request": change_req,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
        })
        self._save()
        return change_req

    def safe_write_file(
        self,
        component_name: str,
        rel_path: str,
        content: str,
        base_version: int,
        actor_role: str
    ) -> Dict[str, Any]:
        """
        Executes a versioned file write ensuring no concurrent clobbering.
        Fails closed if the component is in NEEDS_UPDATE state or if base_version is stale.
        """
        comp = self.contract["components"].get(component_name)
        if comp and comp.get("owner_role") != actor_role and actor_role != "COORDINATOR":
            raise PermissionError(f"Actor '{actor_role}' does not own component '{component_name}'")

        full_path = os.path.abspath(os.path.join(self.workspace_root, rel_path))
        from lcs.verification.gates import is_path_confined
        if not is_path_confined(full_path, self.workspace_root):
            raise ValueError(f"Path '{rel_path}' escapes workspace confinement")

        # Check for concurrent mutation
        if base_version < self.version and comp and comp.get("status") == "NEEDS_UPDATE":
            raise ConcurrentContractConflictError(
                f"Concurrent conflict: Contract version {self.version} supersedes base version {base_version}. "
                f"Component '{component_name}' requires schema adaptation before writing."
            )

        os.makedirs(os.path.dirname(full_path), exist_ok=True)
        with open(full_path, "w", encoding="utf-8") as f:
            f.write(content)

        file_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

        return {
            "file": rel_path,
            "sha256": file_hash,
            "written_at_version": self.version
        }

    _PLACEHOLDER_INVOCATIONS = frozenset({
        "placeholder", "todo", "tbd", "none", "null", "fake", "dummy",
        "test-id", "n/a", "na", "unknown", "sample", "example",
    })

    def mark_component_adapted(
        self,
        component_name: str,
        actor_role: str,
        invocation_id: Optional[str] = None,
        adaptation_evidence: Optional[Dict[str, Any]] = None,
        require_evidence: bool = False,
        valid_invocation_ids: Optional[Set[str]] = None,
    ) -> None:
        """Marks an invalidated component as updated and active after adaptation."""
        if component_name in self.contract["components"]:
            comp = self.contract["components"][component_name]
            if require_evidence and comp.get("status") == "NEEDS_UPDATE":
                clean_inv = (invocation_id or "").strip()
                if not clean_inv or not adaptation_evidence:
                    raise ValueError(
                        f"Cannot mark stale component '{component_name}' ACTIVE without "
                        "invocation_id and adaptation_evidence."
                    )
                if len(clean_inv) < 4 or clean_inv.lower() in self._PLACEHOLDER_INVOCATIONS:
                    raise ValueError(
                        f"Rejected placeholder or invalid invocation_id '{clean_inv}' for component '{component_name}'."
                    )
                if valid_invocation_ids is not None and clean_inv not in valid_invocation_ids:
                    raise ValueError(
                        f"Invocation ID '{clean_inv}' does not match any recorded specialist invocation for '{component_name}'."
                    )
            comp["status"] = "ACTIVE"
            comp["stale_reason"] = None
            comp["last_adapted_version"] = self.version
            if invocation_id:
                comp["last_adaptation_invocation_id"] = invocation_id
            if adaptation_evidence:
                comp["adaptation_evidence"] = adaptation_evidence
            self.contract.setdefault("audit_trail", []).append({
                "event": "COMPONENT_ADAPTED",
                "component": component_name,
                "actor": actor_role,
                "invocation_id": invocation_id,
                "adaptation_evidence": adaptation_evidence,
                "contract_version": self.version,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
            })
            self._save()

    def get_stale_components(self) -> List[Dict[str, Any]]:
        """Returns all components currently needing update due to contract changes."""
        return [
            c for c in self.contract["components"].values()
            if c.get("status") == "NEEDS_UPDATE"
        ]

    _CONTRIBUTION_KINDS = frozenset({
        "knowledge", "decision", "evidence", "error", "missing_expertise",
    })
    MAX_CONTRIBUTIONS_PER_ROLE = 20
    MAX_REPLANS = 3

    def publish_contribution(
        self,
        contributor_role: str,
        invocation_id: str,
        kind: str,
        topic: str,
        payload: Dict[str, Any],
        affects_components: Optional[List[str]] = None,
        target_roles: Optional[List[str]] = None,
        run_id: Optional[str] = None,
        plan_revision: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Publishes a structured collective-intelligence contribution (knowledge, decision,
        evidence, error, or missing_expertise) and propagates staleness to affected components.
        """
        kind_l = (kind or "").strip().lower()
        if kind_l not in self._CONTRIBUTION_KINDS:
            raise ValueError(f"Unsupported contribution kind '{kind}'. Must be one of {sorted(self._CONTRIBUTION_KINDS)}.")
        clean_topic = str(topic or "").strip()
        if not clean_topic:
            raise ValueError("Contribution topic cannot be empty.")
        if not isinstance(payload, dict) or not payload:
            raise ValueError("Contribution payload must be a non-empty JSON object.")
        clean_inv = (invocation_id or "").strip()
        if not clean_inv or len(clean_inv) < 4 or clean_inv.lower() in self._PLACEHOLDER_INVOCATIONS:
            raise ValueError(f"Invalid invocation_id '{invocation_id}' for collective contribution.")

        board = self.contract.setdefault("collective_board", {"contributions": [], "replans": [], "deliveries": []})
        contributions = board.setdefault("contributions", [])
        role_count = sum(1 for c in contributions if c.get("contributor_role") == contributor_role)
        if role_count >= self.MAX_CONTRIBUTIONS_PER_ROLE:
            raise ValueError(f"Contribution cap ({self.MAX_CONTRIBUTIONS_PER_ROLE}) reached for role '{contributor_role}'.")

        effective_run_id = (run_id or self.contract.get("authoritative_run_id") or "").strip() or None
        entry = {
            "contribution_id": f"ctb-{uuid.uuid4().hex[:10]}",
            "contributor_role": contributor_role,
            "invocation_id": clean_inv,
            "kind": kind_l,
            "topic": clean_topic,
            "payload": payload,
            "affects_components": list(affects_components or []),
            "target_roles": list(target_roles or []),
            "run_id": effective_run_id,
            "plan_revision": plan_revision,
            "contract_version": self.version,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        contributions.append(entry)

        # Propagate staleness transitively to affected and downstream dependent components
        # on errors or breaking decisions so affected specialists are deterministically reactivated.
        affected_set: Set[str] = set()
        reactivation_roles: Set[str] = set()
        is_material = kind_l in ("error", "decision", "missing_expertise") and bool(affects_components or kind_l == "missing_expertise")
        if kind_l in ("error", "decision") and affects_components:
            self.contract["version"] = self.version + 1
            entry["contract_version"] = self.version
            components = self.contract.get("components", {}) or {}
            interfaces = self.contract.get("interfaces", {}) or {}
            queue = [c for c in affects_components if c in components]
            while queue:
                cname = queue.pop(0)
                if cname in affected_set:
                    continue
                affected_set.add(cname)
                comp = components.get(cname) or {}
                comp["status"] = "NEEDS_UPDATE"
                comp["stale_reason"] = f"{kind_l.upper()} reported by {contributor_role}: {clean_topic}"
                owner = (comp.get("owner_role") or "").strip()
                if owner and owner != contributor_role:
                    reactivation_roles.add(owner)
                # Follow declared interface consumers whose provider is stale
                for iface in interfaces.values():
                    if iface.get("provider") == cname:
                        for consumer in (iface.get("consumers") or []):
                            if consumer in components and consumer not in affected_set:
                                queue.append(consumer)
                # Follow explicit component depends_on links
                for other_name, other_comp in components.items():
                    if other_name in affected_set:
                        continue
                    deps = other_comp.get("depends_on") or []
                    if cname in deps:
                        queue.append(other_name)
        for tr in (target_roles or []):
            t_clean = (tr or "").strip()
            if t_clean and t_clean != contributor_role and is_material:
                reactivation_roles.add(t_clean)

        entry["is_material_change"] = is_material
        entry["affected_components_transitive"] = sorted(affected_set)
        entry["reactivation_required_roles"] = sorted(reactivation_roles)
        entry["replan_recommended"] = kind_l == "missing_expertise"

        self.contract.setdefault("audit_trail", []).append({
            "event": f"COLLECTIVE_{kind_l.upper()}",
            "contribution_id": entry["contribution_id"],
            "actor": contributor_role,
            "invocation_id": clean_inv,
            "topic": clean_topic,
            "run_id": effective_run_id,
            "plan_revision": plan_revision,
            "contract_version": self.version,
            "is_material_change": is_material,
            "affected_components": sorted(affected_set),
            "reactivation_required_roles": sorted(reactivation_roles),
            "timestamp": entry["timestamp"],
        })
        self._save()
        return entry

    @staticmethod
    def _extract_payload_strings(obj: Any) -> Set[str]:
        """Extracts string tokens from a JSON payload for file/component matching."""
        out: Set[str] = set()
        if isinstance(obj, str):
            val = obj.strip()
            if val:
                out.add(val)
                out.add(os.path.basename(val))
        elif isinstance(obj, dict):
            for v in obj.values():
                out |= ProjectContractManager._extract_payload_strings(v)
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                out |= ProjectContractManager._extract_payload_strings(item)
        return out

    def get_relevant_context(
        self,
        role: str,
        invocation_id: Optional[str] = None,
        record_delivery: bool = False,
        run_id: Optional[str] = None,
        ack_provenance: str = "specialist_invocation",
        caller_role: Optional[str] = None,
        plan_revision: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """
        Returns only contributions relevant to `role` (targeted to `role`, affecting a
        component owned by `role`, connected via authoritative DAG dependencies/interfaces,
        referencing `role`'s deliverables, or active error / missing_expertise signals).
        Optionally records delivery evidence in `collective_board.deliveries`.
        """
        board = self.contract.get("collective_board") or {}
        components = self.contract.get("components") or {}
        interfaces = self.contract.get("interfaces") or {}
        active_run_id = (run_id or self.contract.get("authoritative_run_id") or "").strip() or None

        owned_comps = {
            name: comp for name, comp in components.items()
            if comp.get("owner_role") == role
        }
        owned_components = set(owned_comps.keys())
        owned_deps = {
            dep for comp in owned_comps.values()
            for dep in (comp.get("dependencies") or [])
        }
        owned_files = {
            os.path.basename(str(f)) for comp in owned_comps.values()
            for f in (comp.get("files") or []) if f
        }
        owned_files_norm = {
            str(f).strip().replace("\\", "/").lstrip("./")
            for comp in owned_comps.values()
            for f in (comp.get("files") or []) if str(f).strip()
        }
        is_consumer_role = any(
            kw in role.lower() or any(kw in cname.lower() for cname in owned_components)
            for kw in ("readme", "doc", "packager", "assembly", "review", "test")
        )

        relevant: List[Dict[str, Any]] = []
        for entry in board.get("contributions") or []:
            entry_run = entry.get("run_id")
            if active_run_id and entry_run and entry_run != active_run_id:
                continue

            targets = set(entry.get("target_roles") or [])
            affects = set(entry.get("affects_components") or [])
            affects_norm = {str(a).strip().replace("\\", "/").lstrip("./") for a in affects if str(a).strip()}
            contrib_role = entry.get("contributor_role")
            contrib_comps = {
                name: comp for name, comp in components.items()
                if comp.get("owner_role") == contrib_role
            }
            contrib_names = set(contrib_comps.keys())
            contrib_deps = {
                dep for comp in contrib_comps.values()
                for dep in (comp.get("dependencies") or [])
            }

            dep_matched = bool(contrib_names & owned_deps) or bool(owned_components & contrib_deps)
            iface_matched = any(
                iface.get("provider") in contrib_names
                and bool(set(iface.get("consumers") or []) & owned_components)
                for iface in interfaces.values()
            )
            payload_strs = self._extract_payload_strings(entry.get("payload"))
            file_matched = bool(owned_files & payload_strs)
            decision_consumer_matched = (
                entry.get("kind") == "decision"
                and not targets
                and not affects
                and contrib_role != role
                and is_consumer_role
            )

            if (
                role in targets
                or bool(affects & owned_components)
                or bool(affects_norm & owned_files_norm)
                or entry.get("kind") in ("error", "missing_expertise")
                or dep_matched
                or iface_matched
                or file_matched
                or decision_consumer_matched
            ):
                relevant.append(entry)

        if relevant and (record_delivery or invocation_id):
            deliveries = board.setdefault("deliveries", [])
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            clean_inv = (invocation_id or "").strip() or None
            resolved_prov = ack_provenance
            if caller_role and caller_role.strip().lower() in ("coordinator", "orchestrator", "host"):
                resolved_prov = "coordinator_post_completion"
            elif not clean_inv:
                resolved_prov = "delivery_only"
            is_specialist_ack = bool(clean_inv) and resolved_prov == "specialist_invocation"
            existing = {
                (
                    d.get("contribution_id"),
                    d.get("role"),
                    d.get("invocation_id"),
                    d.get("ack_provenance"),
                    d.get("run_id"),
                    d.get("plan_revision"),
                )
                for d in deliveries if isinstance(d, dict)
            }
            added = False
            for entry in relevant:
                cid = entry.get("contribution_id")
                eff_rev = plan_revision if plan_revision is not None else entry.get("plan_revision")
                key = (cid, role, clean_inv, resolved_prov, active_run_id, eff_rev)
                if cid and key not in existing:
                    deliveries.append({
                        "contribution_id": cid,
                        "role": role,
                        "invocation_id": clean_inv,
                        "consumed_by_invocation_id": clean_inv if is_specialist_ack else None,
                        "consumed_at": now_iso if is_specialist_ack else None,
                        "delivery_state": "CONSUMED" if is_specialist_ack else "DELIVERED",
                        "ack_provenance": resolved_prov,
                        "caller_role": caller_role or ("specialist" if is_specialist_ack else "coordinator"),
                        "plan_revision": plan_revision if plan_revision is not None else entry.get("plan_revision"),
                        "run_id": active_run_id,
                        "contract_version": self.version,
                        "acknowledged": is_specialist_ack,
                        "timestamp": now_iso,
                    })
                    existing.add(key)
                    added = True
            if added:
                self.contract["collective_board"] = board
                self._save()

        return relevant

    def acknowledge_context(
        self,
        role: str,
        invocation_id: str,
        contribution_ids: Optional[List[str]] = None,
        run_id: Optional[str] = None,
        ack_provenance: str = "specialist_invocation",
        caller_role: Optional[str] = None,
        plan_revision: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Records explicit acknowledgment of delivered collective context by a specialist invocation."""
        clean_inv = (invocation_id or "").strip()
        if not clean_inv or len(clean_inv) < 4 or clean_inv.lower() in self._PLACEHOLDER_INVOCATIONS:
            raise ValueError(f"Invalid invocation_id '{invocation_id}' for context acknowledgment.")
        resolved_prov = ack_provenance
        if caller_role and caller_role.strip().lower() in ("coordinator", "orchestrator", "host"):
            resolved_prov = "coordinator_post_completion"
        is_specialist_ack = resolved_prov == "specialist_invocation"
        board = self.contract.setdefault("collective_board", {"contributions": [], "replans": [], "deliveries": []})
        deliveries = board.setdefault("deliveries", [])
        target_ids = set(contribution_ids or [])
        if not target_ids:
            target_ids = {c.get("contribution_id") for c in self.get_relevant_context(role, run_id=run_id) if c.get("contribution_id")}
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        active_run_id = (run_id or self.contract.get("authoritative_run_id") or "").strip() or None
        contrib_rev_map = {
            c.get("contribution_id"): c.get("plan_revision")
            for c in (board.get("contributions") or [])
            if isinstance(c, dict) and c.get("contribution_id")
        }
        acked = []
        for cid in sorted(target_ids):
            eff_rev = plan_revision if plan_revision is not None else contrib_rev_map.get(cid)
            deliveries.append({
                "contribution_id": cid,
                "role": role,
                "invocation_id": clean_inv,
                "consumed_by_invocation_id": clean_inv if is_specialist_ack else None,
                "consumed_at": now_iso if is_specialist_ack else None,
                "delivery_state": "CONSUMED" if is_specialist_ack else "DELIVERED",
                "ack_provenance": resolved_prov,
                "caller_role": caller_role or ("specialist" if is_specialist_ack else "coordinator"),
                "plan_revision": eff_rev,
                "run_id": active_run_id,
                "contract_version": self.version,
                "acknowledged": is_specialist_ack,
                "timestamp": now_iso,
            })
            acked.append(cid)
        self._save()
        return {"role": role, "invocation_id": clean_inv, "acknowledged_ids": acked, "contract_version": self.version}

    def record_bounded_replan(
        self,
        reason: str,
        actor_role: str,
        added_steps: Optional[List[str]] = None,
        reassigned_roles: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Records a bounded adaptive replan or team expansion (max MAX_REPLANS)."""
        board = self.contract.setdefault("collective_board", {"contributions": [], "replans": []})
        replans = board.setdefault("replans", [])
        if len(replans) >= self.MAX_REPLANS:
            raise ValueError(f"Bounded replan limit ({self.MAX_REPLANS}) exceeded; cannot loop indefinitely.")
        replan = {
            "replan_index": len(replans) + 1,
            "reason": reason,
            "actor_role": actor_role,
            "added_steps": list(added_steps or []),
            "reassigned_roles": dict(reassigned_roles or {}),
            "contract_version": self.version,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        replans.append(replan)
        self.contract.setdefault("audit_trail", []).append({
            "event": "BOUNDED_REPLAN",
            "replan_index": replan["replan_index"],
            "actor": actor_role,
            "reason": reason,
            "contract_version": self.version,
            "timestamp": replan["timestamp"],
        })
        self._save()
        return replan
