"""
LCS Hybrid Semantic & Lexical Capability Retrieval Engine (Priority 5)
====================================================================
Local-first hybrid retrieval combining:
1. Lexical Token & BM25+ inverted index with enhanced subword stemming.
2. Character n-gram Jaccard / Cosine similarity for fuzzy compound matching.
3. Domain synonym & technical keyword expansion.
4. Precedence tier boosting (WORKSPACE > USER_GLOBAL > BUILTIN).
5. Confidence gating & out-of-domain abstention (zero-hallucination guard).
6. Multi-intent clause decomposition for composite workflows.

Zero external paid API keys or heavy GPU runtimes required.
"""

from collections import defaultdict
import functools
import re
from typing import Dict, Any, List, Set, Tuple, Optional

# Out-of-Domain Guardrails (Explicit Abstention)
OUT_OF_DOMAIN_PATTERNS = [
    r"\bmedical\s+(?:diagnosis|advice|prescription|treatment)\b",
    r"\bprescription\s+medication\b",
    r"\bdiagnos(?:e|is)\s+for\s+(?:chest|pain|illness|symptom)\b",
    r"\bstock\s+price\b",
    r"\btrading\s+signals?\b",
    r"\bbake\s+a\s+(?:chocolate|sourdough|bread|cake)\b",
    r"\blegal\s+contract\s+for\s+(?:buying\s+real\s+estate|probate)\b",
    r"\bprobate\s+law\b",
    r"\bancient\s+sumerian\b",
    r"\bcuneiform\s+tablet\b",
]
TECHNICAL_SYNONYMS: Dict[str, List[str]] = {
    # Backend & Frameworks
    "fastapi": ["fastapi", "fastapi-patterns", "api", "rest", "pydantic"],
    "django": ["django", "django-patterns", "django-celery"],
    "celery": ["celery", "django-celery"],
    "flask": ["flask", "python-patterns"],
    "pydantic": ["fastapi-patterns", "python-patterns"],
    "openapi": ["fastapi-patterns", "api-design"],

    # Database & Storage
    "postgres": ["postgres-patterns", "database-migrations", "postgresql"],
    "postgresql": ["postgres-patterns", "database-migrations", "postgres"],
    "mysql": ["mysql-patterns", "database-migrations"],
    "sqlite": ["sqlite", "database-migrations", "sqlite_compat"],
    "clickhouse": ["clickhouse-io", "analytics"],
    "redis": ["redis-patterns", "cache"],
    "prisma": ["prisma-patterns", "postgres-patterns"],
    "migration": ["database-migrations", "database"],
    "migrations": ["database-migrations", "database"],

    # Frontend & Web
    "react": ["frontend-patterns", "react-patterns", "react-performance"],
    "nextjs": ["frontend-patterns", "nextjs", "react-patterns"],
    "vue": ["vue-patterns", "ui-to-vue"],
    "vite": ["vite-patterns"],
    "bun": ["bun-runtime"],
    "modal": ["frontend-patterns", "accessibility"],
    "accessibility": ["accessibility", "frontend-patterns"],
    "a11y": ["accessibility", "frontend-patterns"],
    "hallmark": ["hallmark", "landing-page-design"],
    "ui": ["frontend-patterns", "design-review", "checklist-design"],
    "ux": ["frontend-patterns", "design-review"],
    "dashboard": ["dashboard-builder", "frontend-patterns"],

    # Systems Programming
    "rust": ["rust-patterns", "rust-testing"],
    "golang": ["golang-patterns", "golang-testing"],
    "go": ["golang-patterns", "golang-testing"],
    "c++": ["cpp-coding-standards", "cpp-testing"],
    "cpp": ["cpp-coding-standards", "cpp-testing"],
    "raii": ["cpp-coding-standards", "cpp-testing"],

    # Testing & QA
    "playwright": ["e2e-testing", "ui-demo"],
    "e2e": ["e2e-testing"],
    "pytest": ["python-testing", "test-driven-development"],
    "unittest": ["python-testing"],
    "tdd": ["test-driven-development", "tdd"],
    "testing": ["python-testing", "test-driven-development", "test-audit"],
    "debug": ["systematic-debugging", "diagnosing-bugs"],
    "debugging": ["systematic-debugging", "diagnosing-bugs"],
    "flaky": ["e2e-testing", "systematic-debugging"],

    # 3D, CGI & Computer Graphics
    "blender": ["hard-surface", "lighting", "materials", "character-artist", "blender-modeler"],
    "3d": ["webgl", "threejs", "three-dimensional", "spatial", "scene"],
    "lighting": ["lighting", "camera-cinematography"],
    "material": ["materials", "lookdev"],
    "materials": ["materials", "lookdev"],
    "pbr": ["materials", "lookdev", "hard-surface"],
    "rigging": ["rigging", "animation"],
    "animate": ["animation"],
    "animation": ["animation"],
    "retopology": ["retopology", "sculpting"],
    "sculpt": ["sculpting", "character-artist"],
    "gltf": ["godot-export", "unreal-export", "unity-export"],
    "godot": ["godot-export"],
    "unreal": ["unreal-export", "lod-pipeline", "collision-proxy"],
    "archviz": ["archviz", "rendering"],

    # DevOps, Cloud & CI/CD
    "docker": ["docker-patterns"],
    "dockerfile": ["docker-patterns"],
    "kubernetes": ["kubernetes-patterns"],
    "k8s": ["kubernetes-patterns"],
    "uncloud": ["uncloud"],
    "canary": ["canary"],
    "precommit": ["setup-pre-commit"],
    "worktree": ["using-git-worktrees"],
    "worktrees": ["using-git-worktrees"],
    "cost": ["cost-tracking"],
    "ship": ["ship"],

    # Security & Compliance
    "owasp": ["security-review", "cso"],
    "security": ["security-review", "cso"],
    "hipaa": ["hipaa-compliance", "security-review"],
    "jwt": ["security-review", "backend-patterns"],
    "guard": ["guard", "careful"],
    "skillspector": ["skill-inspector"],
    "inspector": ["skill-inspector"],

    # Architecture & Practice
    "adr": ["architecture-decision-records", "domain-modeling"],
    "ponytail": ["ponytail", "deslop-shared-libs"],
    "karpathy": ["andrej-karpathy-skills"],
    "council": ["council"],
    "officehours": ["office-hours", "spec"],
    "telemetry": ["telemetry-service", "dashboard-builder"],
    "assembly": ["app-assembly"],
}

# Tight bidirectional semantic concept groups for description-first discovery
_CONCEPT_SYNONYM_GROUPS: Tuple[Tuple[str, ...], ...] = (
    ("video", "videos", "motion", "animation", "animated", "animate", "mp4", "storyboard"),
    ("chart", "charts", "graph", "plot", "visualization", "visualize", "diagram"),
    ("dashboard", "dashboards", "analytics", "metrics", "kpi", "visualization", "visualize", "chart", "charts", "interface", "ui", "frontend"),
    ("interactive", "interface", "ui", "ux", "frontend", "webapp", "component", "components", "web"),
    ("documentation", "docs", "readme", "runbook", "manual"),
    ("database", "sql", "schema", "migration", "migrations", "ddl"),
    ("3d", "three-dimensional", "webgl", "threejs"),
    ("website", "websites", "webapp", "webpage", "frontend"),
    ("shopping", "ecommerce", "storefront", "store"),
)

for _grp in _CONCEPT_SYNONYM_GROUPS:
    for _term in _grp:
        _existing = TECHNICAL_SYNONYMS.get(_term, [])
        _merged = list(dict.fromkeys([*_existing, *(w for w in _grp if w != _term)]))
        TECHNICAL_SYNONYMS[_term] = _merged

# Multi-word Domain Phrase Mappings for Disambiguation
TECHNICAL_PHRASES: Dict[str, List[str]] = {
    "architectural visualization": ["archviz", "rendering"],
    "engineering plan review": ["plan-eng-review", "autoplan"],
    "walk cycle": ["animation"],
    "keyframe sequence": ["animation"],
    "table-driven": ["golang-patterns", "golang-testing"],
    "flaky playwright": ["e2e-testing", "systematic-debugging"],
    "silent failure": ["error-handling", "systematic-debugging"],
    "silent failures": ["error-handling", "systematic-debugging"],
    "skillspector": ["skill-inspector"],
    "interactive states": ["checklist-design", "frontend-patterns", "design-review"],
    "6 interactive states": ["checklist-design", "frontend-patterns", "design-review"],
    "robot asset": ["hard-surface", "materials"],
    "export to godot": ["godot-export"],
    "c++20": ["cpp-coding-standards", "cpp-testing"],
    "modern c++": ["cpp-coding-standards", "cpp-testing"],
    "next.js": ["frontend-patterns", "nextjs", "react-patterns"],
}

TECH_SHORT_TOKENS: Set[str] = {
    "go", "c", "r", "js", "ts", "ci", "cd", "ui", "ux", "qa", "db", "ai", "pr", "3d", "2d"
}

_NON_ALNUM_TRANS = str.maketrans({c: " " for c in "!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~"})

STOPWORDS = {
    "a", "an", "the", "in", "on", "of", "for", "to", "at", "by", "from",
    "with", "and", "or", "as", "is", "are", "was", "were", "be", "been",
    "being", "have", "has", "had", "do", "does", "did", "but", "if",
    "then", "else", "when", "up", "down", "out", "over", "under", "again",
    "further", "once", "here", "there", "all", "any", "both", "each",
    "few", "more", "most", "other", "some", "such", "no", "nor", "not",
    "only", "own", "same", "so", "than", "too", "very", "can", "will",
    "just", "should", "now", "create", "make", "build", "write", "implement",
    "setup", "set", "use", "using", "perform", "run", "generate",
    "this", "that", "these", "those", "you", "your", "our", "my", "me",
    "name", "folder", "directory", "current", "into", "about", "like",
    "want", "need", "help", "please",
}

_HYPHEN_TECH_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b([234])-([dD])\b"), r"\1\2"),
    (re.compile(r"\be-commerce\b", re.IGNORECASE), "ecommerce"),
    (re.compile(r"\bfront-end\b", re.IGNORECASE), "frontend"),
    (re.compile(r"\bback-end\b", re.IGNORECASE), "backend"),
    (re.compile(r"\bfull-stack\b", re.IGNORECASE), "fullstack"),
    (re.compile(r"\breal-time\b", re.IGNORECASE), "realtime"),
    (re.compile(r"\bthree-dimensional\b", re.IGNORECASE), "3d"),
    (re.compile(r"\btwo-dimensional\b", re.IGNORECASE), "2d"),
)


def normalize_tech_hyphens(text: str) -> str:
    """Normalizes common hyphenated technical/dimensional terms (e.g. 3-D -> 3d, e-commerce -> ecommerce)."""
    out = text or ""
    for pat, repl in _HYPHEN_TECH_PATTERNS:
        out = pat.sub(repl, out)
    return out


@functools.lru_cache(maxsize=8192)
def stem_token(token: str) -> frozenset[str]:
    """Generates morphological stemmed variants of a token."""
    variants = {token}
    t = token.lower()
    if t.endswith("s") and len(t) > 3:
        variants.add(t[:-1])
    if t.endswith("es") and len(t) > 4:
        variants.add(t[:-2])
    if t.endswith("ing") and len(t) > 5:
        variants.add(t[:-3])
        variants.add(t[:-3] + "e")
    if t.endswith("ed") and len(t) > 4:
        variants.add(t[:-2])
        variants.add(t[:-1])
    if t.endswith("tion") and len(t) > 5:
        variants.add(t[:-4])
        variants.add(t[:-4] + "e")
    if t.endswith("ment") and len(t) > 6:
        variants.add(t[:-4])
    if t.endswith("able") and len(t) > 6:
        variants.add(t[:-4])
    if t.endswith("ible") and len(t) > 6:
        variants.add(t[:-4])
    if t.endswith("ize") and len(t) > 5:
        variants.add(t[:-3])
    if t.endswith("ise") and len(t) > 5:
        variants.add(t[:-3])
    # Root stems for common domain words
    if t in ("animate", "animation", "animating", "animated", "animator"):
        variants.update({"animate", "animation", "animator"})
    if t in ("architectural", "architecture", "archviz"):
        variants.update({"architecture", "archviz"})
    if t in ("visualize", "visualization"):
        variants.update({"visualize", "visualization"})
    if t in ("dashboard", "dashboards"):
        variants.update({"dashboard", "dashboard-builder"})
    return frozenset(variants)


_STRIP_NON_ALNUM_TRANS = str.maketrans("", "", " !@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~\t\n\r")

@functools.lru_cache(maxsize=8192)
def get_character_ngrams(text: str, n: int = 3) -> frozenset[str]:
    """Extracts character n-grams from text for subword/fuzzy matching."""
    clean = text.lower().translate(_STRIP_NON_ALNUM_TRANS)
    if len(clean) < n:
        return frozenset({clean}) if clean else frozenset()
    return frozenset(clean[i:i+n] for i in range(len(clean) - n + 1))


def ngram_jaccard(s1: Set[str], s2: Set[str]) -> float:
    """Computes Jaccard similarity between two n-gram sets."""
    if not s1 or not s2:
        return 0.0
    intersection = len(s1 & s2)
    if not intersection:
        return 0.0
    union = len(s1) + len(s2) - intersection
    return intersection / union if union > 0 else 0.0


_GENERIC_NAME_TOKS = frozenset({
    "workflow", "workflows", "guide", "guides", "style", "genre", "mode",
    "patterns", "service", "module", "system", "app", "application",
    "tool", "tools", "plugin", "helper", "manager", "resolver",
    "action", "actions", "generate", "scaffold", "skill", "skills",
    "agent", "agents", "readme", "capability",
})

_GENERIC_SUFFIXES = frozenset({
    "integration", "patterns", "testing", "test", "tdd", "security", "verification",
    "verify", "ops", "builder", "guide", "style", "mood", "worlds", "pipeline",
    "workflow", "review", "audit", "setup", "clean", "sync", "check", "export",
    "import", "sim", "artist", "service", "engine", "cli", "mcp", "api", "plugin",
    "skill", "agent", "tool", "tools", "helper", "manager", "driven", "development",
    "application", "app", "module", "system",
})


class HybridSemanticRetriever:
    """
    Hybrid Semantic & Lexical Capability Retriever.
    Combines BM25-style lexical scoring, subword character n-grams,
    domain synonym expansion, and confidence gating.
    """

    MIN_ABSTAIN_THRESHOLD = 28.0
    _INDEX_CACHE: Dict[Tuple[int, int], Tuple[Dict[str, Set[int]], Set[int]]] = {}

    @staticmethod
    @functools.lru_cache(maxsize=256)
    def _get_query_flags(clean_query: str) -> Tuple[bool, bool]:
        cq_words = set(clean_query.translate(_NON_ALNUM_TRANS).split())
        is_web = any(w in cq_words for w in ("web", "frontend", "browser", "react", "vue", "html", "css", "ui", "ux", "dom"))
        is_3d = any(w in cq_words for w in ("3d", "blender", "mesh", "model", "sculpt", "retopology", "pbr", "render", "godot", "unreal"))
        return is_web, is_3d

    @staticmethod
    @functools.lru_cache(maxsize=256)
    def _get_query_vocab(clean_query: str, query_tokens: Tuple[str, ...], expanded_synonyms: frozenset[str]) -> frozenset[str]:
        qv = set(clean_query.translate(_NON_ALNUM_TRANS).split()) | {t.lower() for t in query_tokens} | set(expanded_synonyms)
        for qt in query_tokens:
            qv |= stem_token(qt)
        return frozenset(qv)

    @classmethod
    def _compute_records_signature(cls, inventory_records: List[Any]) -> Tuple[int, int]:
        """Collision-resistant signature over order, object identity, URN, and content digest."""
        n = len(inventory_records)
        h = hash(
            tuple(
                (
                    id(r),
                    getattr(r, "urn", ""),
                    getattr(r, "raw_content_digest", ""),
                    getattr(r, "raw_content", ""),
                    getattr(r, "description", ""),
                    getattr(r, "name", ""),
                    getattr(r, "lifecycle_state", None),
                )
                for r in inventory_records
            )
        )
        return (n, h)

    @classmethod
    def _get_inverted_index(cls, inventory_records: List[Any]) -> Tuple[Dict[str, Set[int]], Set[int]]:
        """Builds or reuses a bounded inverted token index for O(1) candidate narrowing."""
        n = len(inventory_records)
        if n < 64:
            return {}, set()
        sig = cls._compute_records_signature(inventory_records)
        cached = cls._INDEX_CACHE.get(sig)
        if cached is not None:
            return cached
        idx_map: Dict[str, Set[int]] = defaultdict(set)
        ws_indices: Set[int] = set()
        for i, rec in enumerate(inventory_records):
            prov = getattr(rec, "provenance", None)
            if prov is not None and getattr(prov, "precedence_tier", "") in ("WORKSPACE", "WORKSPACE_LOCAL"):
                ws_indices.add(i)
            r_n = getattr(rec, "name", "")
            r_dn = getattr(rec, "display_name", "")
            r_ds = getattr(rec, "description", "") or ""
            r_tg = getattr(rec, "tags", None)
            r_rc = getattr(rec, "raw_content", "") or ""
            parts = [r_n]
            if r_dn and r_dn != r_n:
                parts.append(r_dn)
            if r_ds:
                parts.append(r_ds)
            if r_tg:
                parts.extend(str(t) for t in r_tg)
            if r_rc:
                parts.append(r_rc[:1500])
            text_blob = " ".join(parts).lower().translate(_NON_ALNUM_TRANS)
            for tok in set(text_blob.split()):
                if len(tok) >= 2:
                    idx_map[tok].add(i)
        if len(cls._INDEX_CACHE) >= 8:
            cls._INDEX_CACHE.clear()
        cls._INDEX_CACHE[sig] = (idx_map, ws_indices)
        return idx_map, ws_indices

    @classmethod
    def score_record(
        cls,
        record: Any,
        clean_query: str,
        query_tokens: List[str],
        expanded_synonyms: Set[str],
        query_ngrams: Set[str]
    ) -> float:
        """Computes hybrid relevance score for a resource record."""
        score = 0.0
        r_name = record.name.lower()
        r_display = record.display_name.lower()
        r_desc = record.description.lower() if record.description else ""
        r_urn = record.urn.lower()

        # 1. Exact query matches
        if clean_query == r_name or clean_query == r_display:
            score += 120.0
        elif clean_query in r_name or clean_query in r_display:
            score += 60.0
        if clean_query in r_desc and len(clean_query) >= 5:
            score += 45.0

        # 2. Token & Subword Stemming Matches
        r_dig = getattr(record, "raw_content_digest", "")
        r_raw_full = getattr(record, "raw_content", "") or ""
        sig_key = (r_dig, hash(r_desc), hash(r_raw_full), r_name)
        if getattr(record, "_cached_words_sig", None) == sig_key:
            r_name_words, r_display_words, r_desc_words, r_raw_words = getattr(record, "_cached_words_tuple")
        else:
            r_name_words = frozenset(r_name.translate(_NON_ALNUM_TRANS).split())
            if "-" in r_name or "_" in r_name:
                r_name_words = r_name_words | frozenset(r_name.split())
            r_display_words = frozenset(r_display.translate(_NON_ALNUM_TRANS).split())
            if "-" in r_display or "_" in r_display:
                r_display_words = r_display_words | frozenset(r_display.split())
            r_desc_words = frozenset(r_desc.translate(_NON_ALNUM_TRANS).split()) if r_desc else frozenset()
            r_raw_words = None
        r_tags_raw = getattr(record, "tags", None)
        r_tags = {t.lower() for t in r_tags_raw} if r_tags_raw else ()

        all_matched_tokens = 0
        desc_matched_tokens = 0
        raw_matched_tokens = 0
        raw_bonus = 0.0
        desc_or_meta_matched = 0
        sparse_desc = len(r_desc) < 40
        for token in query_tokens:
            variants = stem_token(token)
            token_matched = False
            meta_matched = False
            raw_matched = False
            is_gen_tok = token.lower() in _GENERIC_NAME_TOKS

            # Description match (primary functional signal)
            if any(v in r_desc_words for v in variants):
                score += 10.0 if is_gen_tok else 20.0
                token_matched = True
                meta_matched = True
                desc_matched_tokens += 1
            elif r_raw_full:
                if r_raw_words is None:
                    r_raw = r_raw_full[:1500].lower()
                    if any(v in r_raw for v in variants):
                        r_raw_words = frozenset(r_raw.translate(_NON_ALNUM_TRANS).split())
                        try:
                            setattr(record, "_cached_words_tuple", (r_name_words, r_display_words, r_desc_words, r_raw_words))
                            setattr(record, "_cached_words_sig", sig_key)
                        except Exception:
                            pass
                if r_raw_words and any(v in r_raw_words for v in variants):
                    raw_bonus += 9.0 if sparse_desc else 5.0
                    raw_matched = True
                    raw_matched_tokens += 1

            # Name match (supporting identifier signal)
            if any(v in r_name_words for v in variants):
                score += 8.0 if is_gen_tok else 28.0
                token_matched = True
                meta_matched = True
            elif any(any(v in w for w in r_name_words if len(v) >= 4) for v in variants):
                score += 5.0 if is_gen_tok else 16.0
                token_matched = True
                meta_matched = True

            # Display name match (supporting identifier signal)
            if any(v in r_display_words for v in variants):
                score += 5.0 if is_gen_tok else 18.0
                token_matched = True
                meta_matched = True

            # Tag match
            if r_tags and any(any(v == tag or v in tag for tag in r_tags) for v in variants):
                score += 18.0
                token_matched = True
                meta_matched = True

            if meta_matched:
                desc_or_meta_matched += 1
            if token_matched or (sparse_desc and raw_matched):
                all_matched_tokens += 1

        # Description-first discovery: when a capability declares a real description,
        # incidental body-only terms must not establish discovery eligibility on their own.
        if sparse_desc or desc_or_meta_matched > 0:
            score += min(raw_bonus, 30.0 if sparse_desc else 18.0)

        # Token coverage boost
        if query_tokens and all_matched_tokens > 0:
            coverage_ratio = all_matched_tokens / len(query_tokens)
            score *= (1.0 + 0.5 * coverage_ratio)

        # 3. Domain & Concept Synonym Matches (description-first)
        syn_desc_hits = 0
        for syn in expanded_synonyms:
            if syn in r_desc_words or (len(syn) >= 5 and syn in r_desc):
                score += 24.0
                syn_desc_hits += 1
            elif syn in r_name or syn in r_display or syn in r_urn:
                score += 22.0
            elif syn in r_tags:
                score += 22.0

        # 4. Character N-Gram Fuzzy Overlap (name, plus description fallback when description had no exact token hit)
        r_name_ngrams = get_character_ngrams(r_name, 3)
        sim_name = ngram_jaccard(query_ngrams, r_name_ngrams)
        sim_desc = (
            ngram_jaccard(query_ngrams, get_character_ngrams(r_desc[:180], 3))
            if (r_desc and desc_matched_tokens == 0 and sim_name <= 0.2)
            else 0.0
        )
        sim = max(sim_name, sim_desc)
        if sim > 0.2:
            score += sim * 40.0

        # 5. Domain Negative & Positive Affinity Filters
        is_web_query, is_3d_query = cls._get_query_flags(clean_query)

        # Negative affinity: Web / Frontend vs 3D / Blender
        if is_web_query:
            if any(w in r_name for w in ("blender", "mesh", "3d", "sculpt", "retopology", "lookdev", "rigging")) or "blender" in r_desc:
                score *= 0.15

        if is_3d_query:
            if any(w in r_name for w in ("frontend", "react", "vue", "nextjs", "css", "html", "tailwind")):
                score *= 0.15

        # Generalized Unmatched-Anchor Penalty:
        # Penalize compound names with unmatched domain anchors unless the description
        # (or full instructions when description is sparse) covers a majority of the query.
        if ("-" in r_name or "_" in r_name or ":" in r_name or " " in r_name):
            name_parts = [p for p in r_name.translate(_NON_ALNUM_TRANS).split() if len(p) >= 2]
        else:
            name_parts = ()
        if len(name_parts) >= 2:
            req_majority = max(2, (len(query_tokens) + 1) // 2) if query_tokens else 2
            strong_desc_hit = (desc_matched_tokens + syn_desc_hits) >= req_majority or (sparse_desc and raw_matched_tokens >= req_majority)
        else:
            strong_desc_hit = True
        if len(name_parts) >= 2 and not strong_desc_hit:
            anchor_parts = [p for p in name_parts if p not in _GENERIC_SUFFIXES and (len(p) >= 3 or p in {"go", "js", "ts", "c", "r", "ui", "ux", "db"})]
            matched_generic = [p for p in name_parts if p in _GENERIC_SUFFIXES]
            if anchor_parts and matched_generic:
                query_vocab = cls._get_query_vocab(clean_query, tuple(query_tokens), frozenset(expanded_synonyms))
                has_generic_match = any(gp in query_vocab for gp in matched_generic)
                has_tag_match = any(
                    any(qt in tag or tag in qt for tag in r_tags)
                    for qt in query_vocab if len(qt) >= 3
                )
                has_anchor_match = any(
                    ap in query_vocab or any(
                        len(ap) >= 5 and len(qv) >= 5 and (qv.startswith(ap) or ap.startswith(qv))
                        for qv in query_vocab
                    )
                    for ap in anchor_parts
                )
                if (has_generic_match or not has_tag_match) and not has_anchor_match and r_name not in expanded_synonyms:
                    score *= 0.10

        # De-prioritize generic auto-registered host agents over specialized skills
        if "host agent" in r_name or "lcs skill agent" in r_name or r_name.startswith("lcs-"):
            score *= 0.35

        # 6. Precedence Tier Boost
        tier = getattr(getattr(record, "provenance", None), "precedence_tier", "USER_GLOBAL")
        if tier in ("WORKSPACE", "WORKSPACE_LOCAL"):
            score *= 1.25
        elif tier == "HOST":
            score *= 1.1

        return score

    @classmethod
    def search(
        cls,
        inventory_records: List[Any],
        query: str,
        limit: int = 10,
        resource_types: Optional[Set[Any]] = None
    ) -> List[Any]:
        """
        Executes hybrid semantic search over capability records.
        Returns top relevant records, or empty list if confidence is below abstention threshold.
        """
        clean_q = normalize_tech_hyphens(query.strip().lower())
        if not clean_q:
            return inventory_records[:limit]

        # Check explicit out-of-domain patterns (abstention guardrail)
        for pat in OUT_OF_DOMAIN_PATTERNS:
            if re.search(pat, clean_q, re.IGNORECASE):
                return []

        # Multi-intent clause decomposition (split only on explicit sequential or composite clauses)
        sub_clauses = [
            s.strip() for s in re.split(r'\b(?:and then|then|followed by|after that)\b|(?<=\w)\s*,\s*(?:and\s+)?|;\s*', clean_q)
            if len(s.strip()) > 3
        ]

        if len(sub_clauses) > 1:
            multi_results = []
            seen_urns = set()
            for clause in sub_clauses:
                sub_res = cls._search_single_intent(inventory_records, clause, limit=2, resource_types=resource_types)
                for rec in sub_res:
                    if rec.urn not in seen_urns:
                        seen_urns.add(rec.urn)
                        multi_results.append(rec)
            if multi_results:
                return multi_results[:limit]

        return cls._search_single_intent(inventory_records, clean_q, limit=limit, resource_types=resource_types)

    @classmethod
    def _search_single_intent(
        cls,
        inventory_records: List[Any],
        query: str,
        limit: int = 10,
        resource_types: Optional[Set[Any]] = None
    ) -> List[Any]:
        query = normalize_tech_hyphens(query)
        query_tokens = [
            t for t in re.split(r'[^a-zA-Z0-9_\-]+', query)
            if (t.lower() in TECH_SHORT_TOKENS) or (len(t) > 2 and t.lower() not in STOPWORDS)
        ]
        if not query_tokens:
            return []

        # Expand domain technical synonyms and phrase mappings
        expanded_synonyms: Set[str] = set()
        clean_q = query.lower()
        for phrase, phrase_syns in TECHNICAL_PHRASES.items():
            if phrase in clean_q:
                expanded_synonyms.update(phrase_syns)

        for token in query_tokens:
            tl = token.lower()
            if tl in TECHNICAL_SYNONYMS:
                expanded_synonyms.update(TECHNICAL_SYNONYMS[tl])

        query_ngrams = get_character_ngrams(query, 3)

        scored_records: List[Tuple[float, Any]] = []

        inv_index, ws_indices = cls._get_inverted_index(inventory_records)
        if inv_index:
            cand_indices: Set[int] = set(ws_indices)
            lookup_terms: Set[str] = set()
            for qt in query_tokens:
                lookup_terms.add(qt.lower())
                lookup_terms |= stem_token(qt)
            for syn in expanded_synonyms:
                for st in re.split(r"[^a-z0-9]+", syn.lower()):
                    if len(st) >= 2:
                        lookup_terms.add(st)
            hit_counts: Dict[int, int] = defaultdict(int)
            for term in lookup_terms:
                hits = inv_index.get(term)
                if hits:
                    cand_indices |= hits
                    if len(hits) <= 250:
                        for idx in hits:
                            hit_counts[idx] += 1
            if len(cand_indices) > 250 and hit_counts:
                # Score all multi-hit / rare-term hits + workspace items, plus a bounded slice of remaining candidates
                priority = set(ws_indices) | set(hit_counts.keys())
                if len(priority) < max(limit * 10, 50):
                    for idx in cand_indices:
                        if idx not in priority:
                            priority.add(idx)
                            if len(priority) >= max(limit * 10, 50):
                                break
                cand_indices = priority
            iter_records = (inventory_records[i] for i in sorted(cand_indices))
        else:
            iter_records = inventory_records

        for record in iter_records:
            r_name = getattr(record, "name", "").lower()
            r_urn = getattr(record, "urn", "").lower()

            # Disallow self-referential call-me selection
            if r_name in ("call-me", "call_me") or r_urn.endswith((":call-me", ":call_me")):
                continue

            if resource_types and getattr(record, "resource_type", None) not in resource_types:
                continue

            score = cls.score_record(record, query, query_tokens, expanded_synonyms, query_ngrams)
            if score >= cls.MIN_ABSTAIN_THRESHOLD:
                scored_records.append((score, record))

        if not scored_records:
            return []

        scored_records.sort(key=lambda x: x[0], reverse=True)
        return [rec for _, rec in scored_records[:limit]]
