# Call Me v3.2.0rc8 — Contextual Intelligence, Scalable Retrieval and Verified Native Orchestration

> **Status:** Experimental Prerelease Candidate (not a stable `v3.2.0` production release)
> **Repository:** `Vellorpavan/LCS` · **Branch:** `feat/v3.2.0-production-readiness`
> **Regression Suite:** 694 passed, 0 failed (`pytest --ignore=inventory_app -q`)
> **Frozen Architecture:** 9/9 bit-for-bit identical (`python3 scripts/verify_frozen_hashes.py`)

---

## Highlights in `v3.2.0rc8`

1. **Contextual Semantic Eligibility & Genuine Gap Recognition (`lcs/intelligence/semantic_reasoner.py`)**
   - Prevents verb-only false fulfillment (e.g., matching generic deployment/verification verbs against unrelated missing-stack objectives) via distinctive-subject grounding and expanded generic-verb filtering.
   - Emits explicit `CapabilityGap` / `PLAN_BLOCKED` states instead of substituting loosely related capabilities when mandatory expertise is absent (`test_20_gap_recognition_and_negative_domains`).
   - Improves multi-requirement candidate recovery for workspace-local skills and prevents same-topic duplicate bleed in confidence-preserving fallbacks.

2. **Indexed Hybrid Retrieval & Cache Invalidation (`lcs/inventory/hybrid_retrieval.py`)**
   - Inverted-index candidate narrowing with differential indexed-vs-exhaustive parity (`test_21_differential_indexed_vs_exhaustive_and_cache_invalidation`).
   - Invalidation bound to record identity, URN, `raw_content_digest`, `raw_content`, `description` (including same-length edits), `name`, `lifecycle_state`, middle-record replacement, reordering, and removal.
   - 10,000-capability scaling with diverse semantically confusing distractors (`benchmark/evaluate_unseen_v3.py --scale`):
     - Indexed cold: `253.68 ms`
     - Indexed warm p50 / p95: `50.84 ms` / `101.55 ms` (vs. exhaustive `382.99 ms` / `430.99 ms`)
     - Warm planning p50 / p95: `103.13 ms` / `196.40 ms` (`22.38×` faster p95 vs. pre-index RC8 `4,395.89 ms`)
     - Process RSS: `200.08 MB`

3. **Benchmark Integrity & Frozen Unseen Evaluation**
   - `benchmark/evaluate_disjoint_v2.py` (32 cases across `dev`, `validation`, `final_unseen`, 1,172-capability catalog): `100%` precision, `100%` recall, `100%` suitability, `100%` mandatory coverage, `0` false fulfillment.
   - `benchmark/evaluate_unseen_v3.py` (12 freshly authored, frozen unseen cases, 1,130-capability catalog): `100%` precision, `100%` recall, `100%` suitability, `100%` mandatory coverage, `0` false fulfillment.
   - `benchmark/evaluate_100_plus_scale.py` (105-objective regression): `86.67%` precision, `97.14%` recall, `100%` suitability, `88.10%` requirement coverage, `0` false fulfillment.

---

## Reproducible Build Instructions

```bash
python3 -m pip wheel --no-deps --no-build-isolation -w dist .
python3 -m build --sdist -o dist
cd dist && shasum -a 256 lcs_core-3.2.0rc8-py3-none-any.whl lcs_core-3.2.0rc8.tar.gz > SHA256SUMS.txt
```

---

## Independent User Onboarding

```bash
python3 -m venv ~/.call-me/rc8-venv
source ~/.call-me/rc8-venv/bin/activate
shasum -a 256 -c SHA256SUMS.txt
pip install lcs_core-3.2.0rc8-py3-none-any.whl
lcs --version && call-me --version
lcs setup --check
```
Then invoke `/call-me <natural-language objective>` in a supported host session or `call-me plan "<objective>"` from the CLI.

---

## Known Limitations (Experimental Prerelease)

- **Not Stable Production Certified:** `v3.2.0rc8` is an experimental prerelease candidate; stable `v3.2.0` requires cross-platform PR CI and independent user validation.
- **105-Objective Benchmark Precision & Coverage Discrepancy:** Precision (`86.67%`) remains below `90%` due to global auxiliary skill overlaps (`agency-search-relevance-engineer`, `postgres-patterns`). Requirement coverage (`88.10%` vs. earlier `97.78%`) reflects secondary noun-phrase clauses with synthetic `(scenario N)` suffixes (`CLI examples (scenario 2..7)`, `citations (scenario 2..7)`, `JSON storage (scenario 2..8)`, `README guide (scenario 2..7)`) rather than missing-expertise objectives.
- **Limited Unseen Sample Size:** `frozen_unseen_v3` evaluates 12 cases (9 positive, 3 negative).
- **Host-Reported Execution Provenance:** Specialist `invocation_id` records are host-reported rather than cryptographically attested by host runtimes.
- **OpenCode & Claude Code Runtime Availability:** `opencode v2.4.5` CLI planning works (`--host opencode`), but live `opencode run` native execution was not run locally because `provider` is empty (`{}`) in `~/.config/opencode/opencode.json`. Claude Code CLI is not installed on this host, so its native runtime is untested.
- **First-Install Indexing Latency:** Cold first-install DB and CAS indexing across ~1,100+ global skills takes ~44–74 seconds.
- **Independent User Validation Pending:** External user validation of `v3.2.0rc8` is pending.
- **Historical Evidence & Local Suite Scope:** Historical native composition, concurrency, acquisition, synchronization, and independent-review evidence remains valid within its original scope. Browser-based `inventory_app` tests were excluded from the local regression suite (`pytest --ignore=inventory_app -q`, 694 passed).
- **FTS5 Native Acceptance Scope:** The live Antigravity FTS5 acceptance (`req-9e69d08b4eae`) passed deliverable and functional verification (`12/12` tests), but did not establish current orchestration fulfillment after `reconcile_plan` bumped `plan_revision` from `0` to `1` (`UNFULFILLED`, CAS `419ac1493432e1e5100917b83fbc253f8132ed2d79b80cb3ae545e78ecf95332`).
