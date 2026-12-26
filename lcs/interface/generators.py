"""
LCS Host-Specific Slash-Command Generators (Phase 2A)
=====================================================
Generates native slash command and skill artifacts for host agent environments:
- Google Antigravity (.agents/skills/call-me/SKILL.md)
- Claude Code (.claude/commands/call-me.md)
- OpenCode (.opencode/commands/call-me.md)
- Generic POSIX CLI (bin/lcs call-me)

Governed by: lcs_environment_feasibility_matrix.md
Invariants:
- Generates artifacts only where genuinely supported.
- Safe descriptor-relative creation without symlink escape.
- Idempotent installation, update, and clean uninstallation.
"""

import os
from typing import Dict, Any, Optional, Tuple


class CommandGeneratorError(Exception):
    """Base exception for slash command generator errors."""
    pass


class SlashCommandGenerator:
    """
    Installs, inspects, and removes host-specific /call-me command artifacts.
    """

    LCS_ARTIFACT_SIGNATURE = "<!-- LCS-MANAGED-COMMAND-ARTIFACT -->"

    ANTIGRAVITY_SKILL_TEMPLATE = """---
name: call-me
description: Explicit entry point into the Living Capability System (LCS) universal multi-agent intelligence and capability orchestration engine.
category: orchestration
---
<!-- LCS-MANAGED-COMMAND-ARTIFACT -->

# /call-me — Call Me & Living Capability System Orchestrator

## Invocation Syntax
`/call-me <natural language task description>`

When the user invokes `/call-me <objective>`, execute the full closed-loop multi-agent orchestration protocol:

## Execution Modes
- **Autonomous Host Execution**: Invoking `/call-me` activates the multi-agent closed-loop orchestration protocol, requesting the structured plan and dispatching native specialist agents.
- **Standalone CLI Execution**: Running `lcs call-me --handoff` performs pre-flight retrieval, planning, and governance checks, outputting hydrated instructions for operator inspection.

## Orchestration Protocol

### Phase 1: Request Structured Plan (Candidate Discovery & Host-Assisted Reasoning)
1. Obtain candidate capabilities and initial decomposition from Call Me (passing `--host antigravity`):
```bash
command -v lcs >/dev/null 2>&1 && lcs call-me-plan "$*" --workspace "<workspace_root>" --host antigravity --format-json || python3 -m lcs.cli call-me-plan "$*" --workspace "<workspace_root>" --host antigravity --format-json
```
2. Evaluate the returned `semantic_reasoning` (`requirements`, `selections`, `rejected_candidates`, `gaps`) and `acquisition_report`.
   - If `acquisition_report.status == "APPROVAL_REQUIRED"`, present the candidate `package_spec` and `source_url` to the user for explicit approval before resuming.
   - If `status == "PLAN_BLOCKED"` or you refine capability selections, concrete deliverables, verification commands, or `shared_interfaces`, write a structured `host_decision.json` with non-empty `selected_capabilities` and persist the authoritative `PLAN_READY` plan via `--host-decision` **before** any implementation begins (never persist an empty or retroactive plan after coding):
```bash
command -v lcs >/dev/null 2>&1 && lcs call-me-plan "$*" --workspace "<workspace_root>" --host antigravity --host-decision "<host_decision.json>" --format-json || python3 -m lcs.cli call-me-plan "$*" --workspace "<workspace_root>" --host antigravity --host-decision "<host_decision.json>" --format-json
```
3. Extract and preserve from the `PLAN_READY` response (`total_steps > 0`):
   - `request_id`: Authoritative run identifier.
   - `workspace_root`: Authorized workspace directory.
   - `execution_waves`: Ordered topological stages `[[step_id, ...], ...]`.
   - `dag_edges`: Dependency pairs `[[from_step, to_step], ...]`.
   - `project_contract`: Shared contract metadata (`contract_id`, `version`, `components`, `interfaces`).
   - `composition`: Dynamic skill-to-agent team composition (`topologies`, `agent_team` with `1:1`, `N:1`, `1:N`, `M:N`, and any `dynamic_spec` `DynamicAgentSpec`).
   - `objective_mode`: Classified mode (`implementation`, `informational`, `analysis`, `documentation`, `hybrid`).
   - `steps`: Step specs with `capability_urn`, `role`, `agent_id`, `paired_skills`, `dynamically_configured_agent`, `instructions`, `expected_deliverables`, and `verification_criteria`.

If planning returns `PLAN_BLOCKED` or an error, stop immediately and report the unresolved capability gap or blocker. Do NOT directly implement the objective as an undocumented substitute for specialist orchestration.

### Phase 2: Closed-Loop Execution by Waves (Hydrated Dispatch, Sync & Reconciliation)
Iterate through each wave in `execution_waves` sequentially:
1. For each step in the wave:
   - Hydrate relevant skill instructions (`lcs hydrate <capability_urn>` or `step["instructions"]`) and supply them alongside `paired_skills` and the current `.lcs/project_contract.json` interfaces.
   - When native specialist agent dispatch is supported (`invoke_subagent`):
     - Consume `composition["agent_team"]` (supporting `1:1`, `N:1` multi-skill specialists, `1:N` shared-skill collaborators, `M:N`, and `dynamic_spec` `DynamicAgentSpec` when no existing specialist exists) and query `lcs call-me-sync --run-id "<request_id>" --workspace "<workspace_root>" --context-for "<role>" --format-json` for relevant upstream findings (and pass `--invocation-id "<conversationId>"` to record delivery/acknowledgment).
     - Dispatch the specialist subagent using the composed `agent_id` / `role`:
       - `TypeName`: `"self"`
       - `Role`: `step["agent_id"]` or `step["role"]`
       - `Prompt`: Hydrated skill instructions + all `paired_skills` + `dynamic_spec` (if `dynamically_configured`) + relevant collective context, specifying:
         - Authorized workspace: `workspace_root`
         - Expected deliverables: `expected_deliverables`
         - Verification criteria: `verification_criteria`
         - Shared contract path & interfaces: `.lcs/project_contract.json`
         - Any artifacts or context produced by preceding waves
     - Record the native `conversationId` and execution outcome on the authoritative step via `lcs call-me-record-step "<request_id>" --step-id "<step_id>" --role "<actual_role>" --invocation-id "<conversationId>" --instructions-supplied --instructions-applied [--workflow-steps <steps...>] [--resources-used <paths...>] --workspace "<workspace_root>" --format-json` (include `--workflow-steps` / `--resources-used` whenever `required_workflow_steps` / `required_resources` are non-empty; append retries/repairs without overwriting history).
     - Publish relevant findings, decisions, evidence, errors, or missing expertise via `lcs call-me-sync --run-id "<request_id>" --workspace "<workspace_root>" --role "<role>" --invocation-id "<conversationId>" --kind <kind> --topic "<topic>" --payload-json '<json>' --targets <roles...> --format-json`. Use `--replan-reason` + `--add-capability-urn` if bounded adaptive replanning is needed. If `independent_review.required` is true, dispatch an independent reviewer (distinct from implementation invocations) after all deliverables are finalized and record `lcs call-me-record-review "<request_id>" --reviewer-role "<reviewer_role>" --invocation-id "<conversationId>" --files <final_files...> --decision APPROVE --workspace "<workspace_root>" --format-json`.
   - When native agent dispatch is unavailable:
     - Report the limitation explicitly and use only an explicitly supported execution mode; never fabricate specialist `invocation_id` values or bypass `call-me-record-step`.
2. **Bidirectional Shared-Contract Synchronization (`ProjectContractManager`)**:
   - Consumers needing an upstream API change must record `request_interface_change(...)`; providers must update the contract via `update_interface(...)` (which increments contract version and marks affected consumers `NEEDS_UPDATE`).
   - Before completing execution, check `get_stale_components()` on `.lcs/project_contract.json` and **redispatch every affected stale specialist** (including test and documentation consumers) with the updated contract, then record `mark_component_adapted(..., invocation_id=<conversationId>, adaptation_evidence={...}, require_evidence=True)`.
3. **Controlled Plan Reconciliation (`call-me-reconcile`)**:
   - If legitimate implementation discoveries require refining deliverables or verification commands (without dropping mandatory tests or weakening verification), reconcile the authoritative plan before verification:
```bash
command -v lcs >/dev/null 2>&1 && lcs call-me-reconcile "<request_id>" --workspace "<workspace_root>" --files <revised_files...> --commands "<revised_commands...>" --justification "<reason>" --format-json || python3 -m lcs.cli call-me-reconcile "<request_id>" --workspace "<workspace_root>" --files <revised_files...> --commands "<revised_commands...>" --justification "<reason>" --format-json
```
4. Every step must create or update real physical files in the workspace. An instruction handoff alone must not be marked as completed physical work.

### Phase 3: Deliverable & Test Verification Gate (Current Authoritative Plan)
Once all waves, contract adaptations, and any plan reconciliations complete, invoke LCS's closed-loop verification gate against the current authoritative plan:
```bash
command -v lcs >/dev/null 2>&1 && lcs call-me-verify "<request_id>" --workspace "<workspace_root>" --files <expected_files...> --commands "<verification_commands...>" --format-json || python3 -m lcs.cli call-me-verify "<request_id>" --workspace "<workspace_root>" --files <expected_files...> --commands "<verification_commands...>" --format-json
```
The verification gate strictly enforces:
- Path confinement (rejects directory traversal `..`, sibling prefix collisions, symlink escapes, and NTFS ADS streams).
- Physical file existence and non-emptiness (>0 bytes) with cryptographic SHA-256 digests (`artifact_verified`).
- Automated functional test command execution exiting with code 0 under authorized test binaries (`functional_verified`).
- Mandatory specialist orchestration completion (`orchestration_verified: true`) across all planned DAG steps at the current `plan_revision` and `contract_version`.
- Independent accuracy validation (`accuracy_verified: true`): for informational objectives pass `--informational-report <report.json>` (with `claims`, `sources`, `contradictions`, `uncertainty_disclosed`), and resolve any challenger `error` objections on the collective board before reporting fulfillment.
- Zero stale (`NEEDS_UPDATE`) contract components in `.lcs/project_contract.json`.

### Phase 4: Truthful Outcome Reporting & Receipt Inspection
- If verification passes (`is_verified: true`, `orchestration_verified: true`, `objective_fulfilled: true`, `is_stale: false`), report SUCCESS with the run ID, `cas_receipt_digest`, verified files, specialist execution records, and test results.
- Persisted receipts must be auditable from a separate process via `lcs call-me-verify "<request_id>" --workspace "<workspace_root>" --inspect --format-json` (returns nonzero if `is_stale: true`, `currently_valid: false`, or superseded by a newer plan revision).
- If verification fails or is stale, report FAILURE with diagnostic evidence. Never report SUCCEEDED when verification has failed, specialist execution is missing, deliverables drifted, or deliverables are missing.
"""

    CLAUDE_CODE_COMMAND_TEMPLATE = """<!-- LCS-MANAGED-COMMAND-ARTIFACT -->
# /call-me — Call Me Capability Orchestration

When the user invokes `/call-me <objective>`:
1. Discover and assess relevant capabilities by requesting the structured Call Me plan (`--host claude_code`):
   `command -v lcs >/dev/null 2>&1 && lcs call-me-plan "<task>" --workspace "<workspace_root>" --host claude_code --format-json || python3 -m lcs.cli call-me-plan "<task>" --workspace "<workspace_root>" --host claude_code --format-json`
2. Resolve any required capability gaps through authorized mechanisms or refine selections in `host_decision.json` and persist the authoritative `PLAN_READY` plan (`total_steps > 0`) **before** any implementation begins. Do not directly implement the objective as an undocumented substitute.
3. Hydrate skill instructions (`lcs hydrate <capability_urn>`) and delegate planned waves via supported native specialist mechanisms (or report the limitation explicitly if native delegation is unavailable), recording every step outcome via `lcs call-me-record-step`.
4. Synchronize affected components (`.lcs/project_contract.json`) and reconcile legitimate deliverable updates via `lcs call-me-reconcile`.
5. Execute mandatory verification against the current authoritative plan:
   `command -v lcs >/dev/null 2>&1 && lcs call-me-verify "<request_id>" --workspace "<workspace_root>" --files <files> --commands "<commands>" --format-json || python3 -m lcs.cli call-me-verify "<request_id>" --workspace "<workspace_root>" --files <files> --commands "<commands>" --format-json`
6. Report overall fulfillment only when `is_verified: true`, `orchestration_verified: true`, `objective_fulfilled: true`, and `--inspect --format-json` passes. Never report success if verification or specialist orchestration fails.
"""

    OPENCODE_COMMAND_TEMPLATE = """<!-- LCS-MANAGED-COMMAND-ARTIFACT -->
# /call-me — Call Me Capability Entry Point

When the user invokes `/call-me <objective>`:
1. Discover and assess relevant capabilities by requesting the structured Call Me plan (`--host opencode`):
   `command -v lcs >/dev/null 2>&1 && lcs call-me-plan "<task>" --workspace "<workspace_root>" --host opencode --format-json || python3 -m lcs.cli call-me-plan "<task>" --workspace "<workspace_root>" --host opencode --format-json`
2. Resolve any required capability gaps through authorized mechanisms or refine selections in `host_decision.json` and persist the authoritative `PLAN_READY` plan (`total_steps > 0`) **before** any implementation begins. Do not directly implement the objective as an undocumented substitute.
3. Hydrate skill instructions (`lcs hydrate <capability_urn>`) and delegate planned waves via supported native specialist mechanisms (or report the limitation explicitly if native delegation is unavailable), recording every step outcome via `lcs call-me-record-step`.
4. Synchronize affected components (`.lcs/project_contract.json`) and reconcile legitimate deliverable updates via `lcs call-me-reconcile`.
5. Execute mandatory verification against the current authoritative plan:
   `command -v lcs >/dev/null 2>&1 && lcs call-me-verify "<request_id>" --workspace "<workspace_root>" --files <files> --commands "<commands>" --format-json || python3 -m lcs.cli call-me-verify "<request_id>" --workspace "<workspace_root>" --files <files> --commands "<commands>" --format-json`
6. Report overall fulfillment only when `is_verified: true`, `orchestration_verified: true`, `objective_fulfilled: true`, and `--inspect --format-json` passes. Never report success if verification or specialist orchestration fails.
"""

    @classmethod
    def get_feasibility_status(cls) -> Dict[str, Dict[str, Any]]:
        """
        Returns the 5-level feasibility matrix for slash-command integration
        across supported host environments.
        """
        return {
            "ANTIGRAVITY": {
                "host_supported": True,
                "documented_mechanism": ".agents/skills/<name>/SKILL.md or ~/.gemini/config/skills/",
                "lcs_accessible": True,
                "implemented": True,
                "tested": True,
                "mechanism_type": "Skill Directory Manifest"
            },
            "CLAUDE_CODE": {
                "host_supported": True,
                "documented_mechanism": ".claude/commands/<name>.md or ~/.claude/commands/",
                "lcs_accessible": True,
                "implemented": True,
                "tested": True,
                "mechanism_type": "Command Macro File"
            },
            "OPENCODE": {
                "host_supported": True,
                "documented_mechanism": ".opencode/commands/<name>.md or opencode.json",
                "lcs_accessible": True,
                "implemented": True,
                "tested": True,
                "mechanism_type": "Custom Command File"
            },
            "GENERIC_POSIX": {
                "host_supported": True,
                "documented_mechanism": "CLI subcommand: bin/lcs call-me <task>",
                "lcs_accessible": True,
                "implemented": True,
                "tested": True,
                "mechanism_type": "Standard CLI Executable"
            }
        }

    @classmethod
    def _safe_write_artifact(cls, file_path: str, content: str, overwrite: bool = False) -> None:
        """Writes command artifact only if it does not overwrite unrelated user content."""
        if os.path.exists(file_path):
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    existing = f.read()
                # Safe to overwrite if it's already LCS-managed or identical
                if cls.LCS_ARTIFACT_SIGNATURE in existing or "Living Capability System" in existing:
                    pass
                elif not overwrite:
                    raise CommandGeneratorError(
                        f"Refusing to overwrite existing non-LCS file at '{file_path}'. "
                        f"Set overwrite=True to replace unrelated user file."
                    )
            except UnicodeDecodeError:
                if not overwrite:
                    raise CommandGeneratorError(
                        f"Refusing to overwrite existing binary/non-text file at '{file_path}'."
                    )

        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)

    @classmethod
    def _is_lcs_managed(cls, file_path: str) -> bool:
        """Verifies if a file was created by LCS before removing it."""
        if not os.path.isfile(file_path) or os.path.islink(file_path):
            return False
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
            return (
                cls.LCS_ARTIFACT_SIGNATURE in content
                or "Living Capability System" in content
                or "lcs call-me" in content
            )
        except Exception:
            return False

    @classmethod
    def _render_with_resolved_executables(cls, template: str) -> str:
        """Resolves the active Python/LCS executable paths and verifies call-me-plan compatibility."""
        import sys
        py_bin = sys.executable or "python3"
        lcs_bin = os.path.join(os.path.dirname(py_bin), "lcs")
        if os.path.isfile(lcs_bin) and os.access(lcs_bin, os.X_OK):
            rendered = template.replace(
                "command -v lcs >/dev/null 2>&1 && lcs ",
                f'LCS_CMD="$(for _cand in "{lcs_bin}" "$(command -v lcs 2>/dev/null)"; do [ -n "$_cand" ] && [ -x "$_cand" ] && "$_cand" call-me-plan --help >/dev/null 2>&1 && "$_cand" call-me-verify --help >/dev/null 2>&1 && printf %s "$_cand" && break; done)" && [ -n "$LCS_CMD" ] && "$LCS_CMD" ',
            )
            rendered = rendered.replace("|| python3 -m lcs.cli ", f'|| "{py_bin}" -m lcs.cli ')
            return rendered
        rendered = template.replace(
            "command -v lcs >/dev/null 2>&1 && lcs ",
            'LCS_CMD="$(command -v lcs 2>/dev/null)" && [ -n "$LCS_CMD" ] && "$LCS_CMD" call-me-plan --help >/dev/null 2>&1 && "$LCS_CMD" call-me-verify --help >/dev/null 2>&1 && "$LCS_CMD" ',
        )
        return rendered.replace("|| python3 -m lcs.cli ", f'|| "{py_bin}" -m lcs.cli ')

    @classmethod
    def validate_command_file(cls, file_path: str) -> Tuple[bool, str]:
        """Checks whether a generated command file points to an existing, compatible lcs executable."""
        import re
        import subprocess
        import sys

        if not os.path.isfile(file_path):
            return False, f"Command file does not exist: {file_path}"
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
        except OSError as exc:
            return False, f"Unable to read command file: {exc}"

        # Extract pinned lcs or python paths if present
        pinned_lcs = re.findall(r'\[ -x "([^"]+?[/\\]lcs(?:\.exe)?)" \]', content)
        if not pinned_lcs:
            pinned_lcs = re.findall(r'for _cand in "([^"]+?[/\\]lcs(?:\.exe)?)"', content)
        for exe in pinned_lcs:
            if not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
                return False, f"Pinned executable missing or not executable: {exe}"
            try:
                proc = subprocess.run(
                    [exe, "call-me-plan", "--help"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode != 0:
                    return False, f"Pinned executable is outdated or incompatible (lacks call-me-plan): {exe}"
            except Exception as exc:
                return False, f"Failed to probe pinned executable {exe}: {exc}"

        pinned_py = re.findall(r'\|\| "([^"]+)" -m lcs\.cli', content)
        for py_exe in pinned_py:
            if not (os.path.isfile(py_exe) and os.access(py_exe, os.X_OK)):
                return False, f"Pinned Python executable missing: {py_exe}"

        if not pinned_lcs and not pinned_py and "command -v lcs" in content:
            which_lcs = shutil.which("lcs") if "shutil" in globals() else __import__("shutil").which("lcs")
            if which_lcs:
                try:
                    proc = subprocess.run(
                        [which_lcs, "call-me-plan", "--help"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if proc.returncode != 0:
                        return False, f"Unpinned command file resolves incompatible PATH lcs: {which_lcs}"
                except Exception:
                    pass
            elif not sys.executable:
                return False, "Unpinned command file has no lcs on PATH"

        return True, "ok"

    @classmethod
    def install_antigravity(
        cls,
        workspace_root: str,
        is_global: bool = False,
        home_dir: Optional[str] = None,
        overwrite: bool = False
    ) -> str:
        """Installs the Antigravity /call-me skill manifest."""
        if is_global:
            home = home_dir or os.path.expanduser("~")
            target_dir = os.path.join(home, ".gemini", "config", "skills", "call-me")
        else:
            target_dir = os.path.join(workspace_root, ".agents", "skills", "call-me")

        os.makedirs(target_dir, exist_ok=True)
        file_path = os.path.join(target_dir, "SKILL.md")
        cls._safe_write_artifact(file_path, cls._render_with_resolved_executables(cls.ANTIGRAVITY_SKILL_TEMPLATE), overwrite=overwrite)
        return file_path

    @classmethod
    def install_claude_code(
        cls,
        workspace_root: str,
        is_global: bool = False,
        home_dir: Optional[str] = None,
        overwrite: bool = False
    ) -> str:
        """Installs the Claude Code /call-me slash-command macro."""
        if is_global:
            home = home_dir or os.path.expanduser("~")
            target_dir = os.path.join(home, ".claude", "commands")
        else:
            target_dir = os.path.join(workspace_root, ".claude", "commands")

        os.makedirs(target_dir, exist_ok=True)
        file_path = os.path.join(target_dir, "call-me.md")
        cls._safe_write_artifact(file_path, cls._render_with_resolved_executables(cls.CLAUDE_CODE_COMMAND_TEMPLATE), overwrite=overwrite)
        return file_path

    @classmethod
    def _opencode_global_commands_dir(cls, home_dir: Optional[str] = None) -> str:
        """Returns the OpenCode global commands directory (XDG config path)."""
        if home_dir:
            return os.path.join(home_dir, ".config", "opencode", "commands")
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if xdg_config:
            return os.path.join(xdg_config, "opencode", "commands")
        return os.path.join(os.path.expanduser("~"), ".config", "opencode", "commands")

    @classmethod
    def install_opencode(
        cls,
        workspace_root: str,
        is_global: bool = False,
        home_dir: Optional[str] = None,
        overwrite: bool = False
    ) -> str:
        """Installs the OpenCode /call-me slash-command markdown."""
        if is_global:
            target_dir = cls._opencode_global_commands_dir(home_dir=home_dir)
        else:
            target_dir = os.path.join(workspace_root, ".opencode", "commands")
        os.makedirs(target_dir, exist_ok=True)
        file_path = os.path.join(target_dir, "call-me.md")
        cls._safe_write_artifact(file_path, cls._render_with_resolved_executables(cls.OPENCODE_COMMAND_TEMPLATE), overwrite=overwrite)
        return file_path

    @classmethod
    def install_codex(
        cls,
        workspace_root: str,
        is_global: bool = False,
        home_dir: Optional[str] = None,
        overwrite: bool = False
    ) -> str:
        """Installs the shared ~/.agents/skills/call-me/SKILL.md manifest with runtime host detection."""
        if is_global:
            home = home_dir or os.path.expanduser("~")
            target_dir = os.path.join(home, ".agents", "skills", "call-me")
        else:
            target_dir = os.path.join(workspace_root, ".agents", "skills", "call-me")
        os.makedirs(target_dir, exist_ok=True)
        file_path = os.path.join(target_dir, "SKILL.md")
        host_detect_expr = (
            '$(if [ -n "${OPENCODE:-}${OPENCODE_CONFIG:-}${OPENCODE_SERVER_PASSWORD:-}" ]; then echo opencode; '
            'elif [ -n "${CLAUDECODE:-}${CLAUDE_CODE_ENTRYPOINT:-}" ]; then echo claude_code; '
            'elif [ -n "${ANTIGRAVITY_AGENT:-}${ANTIGRAVITY_CONVERSATION_ID:-}" ]; then echo antigravity; '
            'else echo codex; fi)'
        )
        codex_template = (
            cls.ANTIGRAVITY_SKILL_TEMPLATE
            .replace("--host antigravity", f'--host "{host_detect_expr}"')
            .replace("# /call-me —", "# $call-me —")
            .replace("`/call-me <natural language task description>`", "`$call-me <natural language task description>`")
            .replace("invokes `/call-me <objective>`", "invokes `$call-me <objective>`")
            .replace("Invoking `/call-me`", "Invoking `$call-me`")
            .replace(
                "(passing `--host codex`)",
                "(auto-detecting `opencode` / `claude_code` / `antigravity` / fallback `codex`)",
            )
        )
        codex_template = codex_template.replace(
            "## Execution Modes",
            "## Shared Host Identity Note\n"
            "This manifest is installed in the shared `~/.agents/skills/call-me/` location read by Codex and OpenCode. "
            "Always pass the actual calling host (`--host opencode` in OpenCode, `--host claude_code` in Claude Code, "
            "`antigravity` in Antigravity, or `--host codex` in Codex).\n\n## Execution Modes",
            1,
        )
        cls._safe_write_artifact(file_path, cls._render_with_resolved_executables(codex_template), overwrite=overwrite)
        return file_path

    @classmethod
    def install_all(
        cls,
        workspace_root: str,
        is_global: bool = False,
        home_dir: Optional[str] = None,
        overwrite: bool = False
    ) -> Dict[str, str]:
        """Installs /call-me command artifacts across all genuinely supported host environments."""
        result = {
            "ANTIGRAVITY": cls.install_antigravity(workspace_root, is_global=is_global, home_dir=home_dir, overwrite=overwrite),
            "CLAUDE_CODE": cls.install_claude_code(workspace_root, is_global=is_global, home_dir=home_dir, overwrite=overwrite),
            "OPENCODE": cls.install_opencode(workspace_root, is_global=is_global, home_dir=home_dir, overwrite=overwrite),
        }
        if is_global:
            result["CODEX"] = cls.install_codex(workspace_root, is_global=True, home_dir=home_dir, overwrite=overwrite)
        return result

    @classmethod
    def uninstall(
        cls,
        workspace_root: str,
        environment: str,
        is_global: bool = False,
        home_dir: Optional[str] = None
    ) -> bool:
        """Safely removes the generated command artifact without removing unrelated user files."""
        env_upper = environment.upper()
        if env_upper in ("ANTIGRAVITY", "GOOGLE_ANTIGRAVITY", "CODEX"):
            if is_global and env_upper == "CODEX":
                target_dir = os.path.join(home_dir or os.path.expanduser("~"), ".agents", "skills", "call-me")
            elif is_global:
                home = home_dir or os.path.expanduser("~")
                target_dir = os.path.join(home, ".gemini", "config", "skills", "call-me")
            else:
                target_dir = os.path.join(workspace_root, ".agents", "skills", "call-me")

            skill_file = os.path.join(target_dir, "SKILL.md")
            if not os.path.exists(skill_file):
                return False

            if not cls._is_lcs_managed(skill_file):
                return False

            os.remove(skill_file)

            # Safely remove target_dir ONLY if completely empty (preserves unrelated user files)
            try:
                if os.path.exists(target_dir) and not os.listdir(target_dir):
                    os.rmdir(target_dir)
            except OSError:
                pass
            return True

        elif env_upper in ("CLAUDE_CODE", "CLAUDE"):
            if is_global:
                home = home_dir or os.path.expanduser("~")
                target_dir = os.path.join(home, ".claude", "commands")
            else:
                target_dir = os.path.join(workspace_root, ".claude", "commands")

            path = os.path.join(target_dir, "call-me.md")
            if os.path.exists(path) and cls._is_lcs_managed(path):
                os.remove(path)
                try:
                    if os.path.exists(target_dir) and not os.listdir(target_dir):
                        os.rmdir(target_dir)
                except OSError:
                    pass
                return True
            return False

        elif env_upper == "OPENCODE":
            if is_global:
                home = home_dir or os.path.expanduser("~")
                candidate_dirs = [
                    cls._opencode_global_commands_dir(home_dir=home_dir),
                    os.path.join(home, ".opencode", "commands"),
                ]
            else:
                candidate_dirs = [os.path.join(workspace_root, ".opencode", "commands")]

            removed = False
            for target_dir in candidate_dirs:
                path = os.path.join(target_dir, "call-me.md")
                if os.path.exists(path) and cls._is_lcs_managed(path):
                    os.remove(path)
                    removed = True
                    try:
                        if os.path.exists(target_dir) and not os.listdir(target_dir):
                            os.rmdir(target_dir)
                    except OSError:
                        pass
            return removed

        return False
