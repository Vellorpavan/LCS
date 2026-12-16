# Call Me v3.2.0rc9 — Description-First Intelligence and Name-Independent Capability Discovery

> **Status:** Local Experimental Release Candidate (not published; `v3.2.0rc8` at `ab46c652265b74580f8bb8f9c7fc984c9354a9f6` remains the latest published GitHub prerelease)
> **Repository:** `Vellorpavan/LCS` · **Branch:** `feat/description-first-discovery`
> **Frozen Architecture:** 9/9 bit-for-bit identical (`python3 scripts/verify_frozen_hashes.py`)

---

## Highlights in `v3.2.0rc9`

1. **Description-First Semantic Discovery (`lcs/inventory/hybrid_retrieval.py`)**
   - Discovers capabilities primarily by what their descriptions and instructions do, retaining skill names as supporting identifiers rather than mandatory eligibility conditions.
   - Prevents the unmatched-anchor penalty from suppressing unfamiliar or abbreviated skill names when description coverage meets majority subject grounding (`strong_desc_hit`).
   - Expands candidate discovery via tight concept groups (`_CONCEPT_SYNONYM_GROUPS`) while reserving final functional qualification for `SemanticReasoner`.

2. **Contextual Eligibility & Full-Instruction Qualification (`lcs/intelligence/semantic_reasoner.py`, `lcs/intelligence/capability_profile.py`)**
   - Rejects misleading skill names whose substantial description has zero requirement alignment (`misleading_name_irrelevant_description`).
   - Prevents name-only domain markers and compound-anchor guards from excluding valid skills whose descriptions strongly align without contradictory description markers.
   - Hydrates full instruction headings, workflows, inputs, outputs, and applicability conditions for qualification, and avoids treating related concepts (`chart`/`diagram`/`visualization`, `database`/`sql`/`schema`/`migration`) as universally interchangeable in qualification.

3. **Generalized Requirement Decomposition (`lcs/intelligence/semantic_reasoner.py`)**
   - Preserves numbered requirements, version numbers (`v0.115`), and quantities (`10M-row`) while preventing incidental parenthetical annotations (e.g., `(scenario N)`) from inflating secondary noun-phrase clauses into ungrounded standalone requirements.
   - Resolves the 105-objective requirement-coverage gap from `88.10%` (RC8) to `100.0%` (`0` failures across all 105 cases; `93.33%` precision, `100.0%` recall, `100.0%` suitability, `0` false fulfillment).

---

## Known Limitations (Experimental Candidate)

- **Not Stable Production Certified:** `v3.2.0rc9` is an experimental candidate; cross-platform PR CI (`ubuntu-latest`, `macos-latest`, `windows-latest`) has not yet been run on `feat/description-first-discovery`.
- **Disclosed Benchmarks:** `frozen_unseen_v3` (12 cases) and `frozen_description_first_v4` (10 cases) are now disclosed regression suites (`v4-08` triggers built-in starter capabilities `python-scaffold` and `test-runner` rather than a gap).
- **Native Runtime & Host Provenance:** Specialist `invocation_id` records are host-reported; OpenCode (`provider: {}`) and Claude Code (not installed locally) native runtimes remain unverified.
- **Cold Indexing Latency & Local Suite Scope:** First-install DB/CAS indexing across ~1,150+ global skills takes ~47s; browser-based `inventory_app` tests are excluded (`--ignore=inventory_app`).
- **Independent User Validation Pending:** External user validation remains pending before any stable `v3.2.0` release.
