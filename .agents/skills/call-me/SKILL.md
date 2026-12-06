---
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
1. Obtain candidate capabilities and initial decomposition from Call Me:
```bash
command -v lcs >/dev/null 2>&1 && lcs call-me-plan "$*" --workspace "<workspace_root>" --format-json || python3 -m lcs.cli call-me-plan "$*" --workspace "<workspace_root>" --format-json
```
2. Evaluate the returned `semantic_reasoning` (`requirements`, `selections`, `rejected_candidates`, `gaps`) and `acquisition_report`.
   - If `acquisition_report.status == "APPROVAL_REQUIRED"`, present the candidate `package_spec` and `source_url` to the user for explicit approval before resuming.
   - If you refine capability selections, concrete deliverables, verification commands, or `shared_interfaces` (e.g. `provider` -> `consumers` API schemas), write a structured `host_decision.json` and persist the authoritative plan via `--host-decision`:
```bash
command -v lcs >/dev/null 2>&1 && lcs call-me-plan "$*" --workspace "<workspace_root>" --host-decision "<host_decision.json>" --format-json || python3 -m lcs.cli call-me-plan "$*" --workspace "<workspace_root>" --host-decision "<host_decision.json>" --format-json
```
3. Extract and preserve:
   - `request_id`: Authoritative run identifier.
   - `workspace_root`: Authorized workspace directory.
   - `execution_waves`: Ordered topological stages `[[step_id, ...], ...]`.
   - `dag_edges`: Dependency pairs `[[from_step, to_step], ...]`.
   - `project_contract`: Shared contract metadata (`contract_id`, `version`, `components`, `interfaces`).
   - `steps`: Step specs with `capability_urn`, `role`, `agent_id`, `paired_skills`, `instructions`, `expected_deliverables`, and `verification_criteria`.

If planning fails or returns an error, stop immediately and report the failure.

### Phase 2: Closed-Loop Execution by Waves (Hydrated Dispatch, Sync & Reconciliation)
Iterate through each wave in `execution_waves` sequentially:
1. For each step in the wave:
   - Hydrate relevant skill instructions (`lcs hydrate <capability_urn>` or `step["instructions"]`) and supply them alongside `paired_skills` and the current `.lcs/project_contract.json` interfaces.
   - When native specialist agent dispatch is supported (`invoke_subagent`):
     - Dispatch the specialist subagent using the selected `agent_id` / `role`:
       - `TypeName`: `"self"`
       - `Role`: `step["agent_id"]` or `step["role"]`
       - `Prompt`: Hydrated skill instructions + `paired_skills`, specifying:
         - Authorized workspace: `workspace_root`
         - Expected deliverables: `expected_deliverables`
         - Verification criteria: `verification_criteria`
         - Shared contract path & interfaces: `.lcs/project_contract.json`
         - Any artifacts or context produced by preceding waves
     - Record the native `conversationId` and execution outcome on the authoritative step via `lcs call-me-record-step "<request_id>" --step-id "<step_id>" --role "<actual_role>" --invocation-id "<conversationId>" --instructions-supplied --instructions-applied --workspace "<workspace_root>" --format-json` (appending retries/repairs without overwriting history).
   - When native agent dispatch is unavailable:
     - Execute the hydrated instructions directly within the coordinator turn, strictly confined to `workspace_root` and producing the declared deliverables.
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
command -v lcs >/dev/null 2>&1 && lcs --root "<workspace_root>" call-me-verify "<request_id>" --workspace "<workspace_root>" --files <expected_files...> --commands "<verification_commands...>" --format-json || python3 -m lcs.cli --root "<workspace_root>" call-me-verify "<request_id>" --workspace "<workspace_root>" --files <expected_files...> --commands "<verification_commands...>" --format-json
```
The verification gate strictly enforces:
- Path confinement (rejects directory traversal `..`, sibling prefix collisions, symlink escapes, and NTFS ADS streams).
- Physical file existence and non-emptiness (>0 bytes) with cryptographic SHA-256 digests (`artifact_verified`).
- Automated functional test command execution exiting with code 0 under authorized test binaries (`functional_verified`).
- Objective-level fulfillment (`objective_fulfilled: true`, `fulfillment_status: "FULFILLED"`), rejecting weaker fallback substitutes, obsolete plan-revision receipts, and skipped mandatory tests.
- Zero stale (`NEEDS_UPDATE`) contract components in `.lcs/project_contract.json`.

### Phase 4: Truthful Outcome Reporting & Receipt Inspection
- If verification passes (`is_verified: true`, `objective_fulfilled: true`, `is_stale: false`), report SUCCESS with the run ID, `cas_receipt_digest`, verified files, and test results.
- Persisted receipts must be auditable from a separate process via `lcs --root "<workspace_root>" call-me-verify "<request_id>" --workspace "<workspace_root>" --inspect --format-json` (returns nonzero if `is_stale: true`, `currently_valid: false`, or superseded by a newer plan revision).
- If verification fails or is stale, report FAILURE with diagnostic evidence. Never report SUCCEEDED when verification has failed, deliverables drifted, or deliverables are missing.
