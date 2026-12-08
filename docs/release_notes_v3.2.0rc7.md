# Call Me v3.2.0rc7 — Intelligent Skill-to-Agent Composition and Collective Intelligence (Experimental Prerelease)

**Version:** `3.2.0rc7`  
**Status:** Experimental Prerelease (not a stable production certification)  
**Baseline:** `v3.2.0rc6` (`45f255e4b4df65009649ad15e676890a93a7f8c1`)

---

## Summary of Changes

1. **Intelligent Skill-to-Agent Composition & Capability Profiling**:
   - `CapabilityProfile` extraction and `SkillToAgentComposer` (`N:1` multi-skill specialists, `1:N` shared-skill composition, and `DynamicAgentSpec` formation).
   - `AccuracyEvaluator` independent outcome evaluation (`AccuracyVerified`).
2. **Collective Synchronization Integrity (`lcs/interface/entry_point.py`)**:
   - Rejects empty topics/payloads, invalid contribution kinds, fabricated or mismatched `invocation_id`s (contributor role alone never substitutes), cross-run or obsolete `plan_revision` / `contract_version` contributions, token topics, and missing mandatory recipient deliveries.
   - Enforces independent final review binding against `files_reviewed`, `file_digests`, `verdict`, and step execution chronology.
3. **Automatic Selective Context Routing & Delivery Tracking (`lcs/sync/contract.py`, `lcs/cli.py`)**:
   - Routes contributions selectively via `target_roles`, `affects_components`, `error`/`missing_expertise` signals, DAG `dependencies`, `interfaces`, payload file overlap, and consumer `decision` routing without indiscriminate broadcasting.
   - Persists delivery and acknowledgment evidence in `collective_board.deliveries` (`--context-for` / `--acknowledge`).
4. **Frozen Core Preservation**:
   - All 9 cryptographically sealed frozen core modules and schemas remain bit-for-bit identical (`scripts/verify_frozen_hashes.py`: 9/9 OK).

---

## Known Limitations & Scope Disclosures

- **Experimental Prerelease:** `v3.2.0rc7` is an experimental prerelease, not stable production certification.
- **Recall & Agent Suitability:** Current semantic recall and agent suitability remain below established evaluation targets; some irrelevant capabilities can still be selected.
- **Live `1:N` & External Find Skills:** Live `1:N` shared-skill execution remains unestablished outside automated tests, and real external Find Skills execution is not fully demonstrated end-to-end.
- **Host-Reported Evidence:** Native specialist `invocation_id` evidence remains host-reported rather than independently attested by the host runtime.
- **Universal Guarantees:** Universal synchronization and host compatibility across all host environments are not guaranteed.
- **Deferred Performance Work:** Cold discovery optimization remains deferred.
- **Acceptance Scope:** Controlled native-host acceptance (`req-afa0560f1dfa`) and ordinary installed `call-me` entry-point invocation (`req-0859341b7f47`) have different evidence scope, and acceptance executable paths were manually pinned where applicable.
