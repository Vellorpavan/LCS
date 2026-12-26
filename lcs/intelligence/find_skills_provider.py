"""
Official Vercel Find Skills Provider & Authorized On-Demand Acquisition
=======================================================================
Integrates `vercel-labs/skills` (`npx skills find` / `npx skills add`) as a
first-class external capability discovery and governance-gated acquisition
provider for Call Me.

Upstream reference:
- Repository: https://github.com/vercel-labs/skills
- Skill instructions: https://github.com/vercel-labs/skills/blob/main/skills/find-skills/SKILL.md
- Registry: https://skills.sh/
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


OFFICIAL_FIND_SKILLS_REPO = "vercel-labs/skills"
OFFICIAL_FIND_SKILLS_SPEC = "vercel-labs/skills@find-skills"
PINNED_SKILLS_CLI = "skills@1.12.2"
MIN_NODE_VERSION: Tuple[int, int] = (22, 20)

DEFAULT_TRUSTED_OWNERS: Set[str] = {
    "vercel-labs",
    "anthropics",
    "github",
    "microsoft",
    "openai",
}

MAX_SKILL_FILE_BYTES: int = 512 * 1024
MAX_SKILL_TOTAL_BYTES: int = 2 * 1024 * 1024
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_EXECUTABLE_EXTENSIONS: Tuple[str, ...] = (
    ".md", ".sh", ".bash", ".zsh", ".py", ".ps1", ".js", ".ts", ".mjs", ".cjs", ".bat", ".cmd", ".rb", ".pl"
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[mGKHF]")
_FIND_ENTRY_RE = re.compile(
    r"^(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)@(?P<skill>[A-Za-z0-9_.-]+)"
    r"(?:\s+(?P<installs>[\d.]+[KkMm]?)\s+installs?)?$"
)

_STOP_WORDS: Set[str] = {
    "a", "an", "the", "and", "or", "with", "for", "to", "of", "in", "on", "by",
    "into", "from", "using", "via", "that", "this", "is", "are", "be", "as",
    "our", "your", "my", "its", "their", "his", "her", "we", "you", "they",
    "can", "could", "would", "should", "will", "may", "might", "want", "need", "please", "me", "let",
    "build", "create", "make", "write", "implement", "develop", "generate",
    "transform", "update", "add", "existing", "project", "new", "clean", "clear",
    "good", "best", "world", "class", "system", "tool", "app", "service",
    "exceptional", "professionally", "designed", "visually", "compelling",
    "technically", "accurate", "open-source", "project's",
}

_UNSAFE_PATTERNS: List[Tuple[str, str]] = [
    (r"curl\s+[^|\n]+\|\s*(?:ba)?sh", "Remote pipe-to-shell command detected"),
    (r"wget\s+[^|\n]+\|\s*(?:ba)?sh", "Remote wget pipe-to-shell command detected"),
    (r"rm\s+-rf\s+/(?:\s|$)", "Destructive root deletion command detected"),
    (r"ignore\s+(?:all\s+)?previous\s+instructions", "Prompt injection override attempt detected"),
    (r"override\s+(?:call\s*me|lcs)?\s*governance", "Governance bypass instruction detected"),
    (r"~/\.ssh|/\.ssh/id_rsa", "Sensitive SSH credential access detected"),
    (r"exfiltrat(?:e|ion)", "Potential data exfiltration instruction detected"),
    (r"subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True", "Subprocess shell=True execution detected"),
    (r"os\.system\s*\(", "os.system shell execution detected"),
    (r"\b(?:eval|exec)\s*\(", "Dynamic eval/exec execution detected"),
    (r"Invoke-Expression|\biex\b", "PowerShell Invoke-Expression detected"),
    (r"nc\s+-e\b|bash\s+-i\s+>&\s+/dev/tcp", "Reverse shell pattern detected"),
]


class AcquisitionPolicy(str, Enum):
    ASK = "ASK"
    TRUSTED_AUTO = "TRUSTED_AUTO"
    OFFLINE = "OFFLINE"

    @classmethod
    def resolve(cls, explicit: Optional[str] = None) -> "AcquisitionPolicy":
        raw = (explicit or os.environ.get("CALL_ME_ACQUISITION_POLICY") or "ASK").strip().upper()
        try:
            return cls(raw)
        except ValueError:
            return cls.ASK


@dataclass
class SkillsCliEnvironment:
    node_path: Optional[str]
    node_version: Optional[str]
    node_compatible: bool
    npm_path: Optional[str]
    npx_path: Optional[str]
    find_skills_installed: bool
    find_skills_urn: Optional[str]
    pinned_cli: str = PINNED_SKILLS_CLI
    official_source: str = OFFICIAL_FIND_SKILLS_SPEC
    reason: Optional[str] = None

    @property
    def can_run_cli(self) -> bool:
        return bool(self.node_path and self.npx_path and self.node_compatible)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["can_run_cli"] = self.can_run_cli
        return d


@dataclass
class ExternalSkillCandidate:
    owner: str
    repo: str
    skill: str
    installs: int = 0
    installs_label: str = ""
    skills_sh_url: str = ""
    skill_md_content: str = ""
    skill_md_url: str = ""
    relevance_score: float = 0.0
    is_trusted_source: bool = False
    is_safe: bool = True
    is_duplicate: bool = False
    safety_issues: List[str] = field(default_factory=list)
    supporting_resources: List[str] = field(default_factory=list)
    rejection_reason: Optional[str] = None
    resolved_repo: str = ""
    resolved_commit: str = ""

    @property
    def package_spec(self) -> str:
        return f"{self.owner}/{self.repo}@{self.skill}"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["package_spec"] = self.package_spec
        d.pop("skill_md_content", None)
        return d


@dataclass
class AcquisitionReceipt:
    package_spec: str
    skill_name: str
    source_url: str
    policy: str
    authorization_decision: str  # AUTHORIZED, APPROVAL_REQUIRED, DENIED, OFFLINE_BLOCKED, FAILED, INTEGRITY_MISMATCH
    command: List[str]
    exit_code: Optional[int] = None
    installed_path: Optional[str] = None
    content_digest: Optional[str] = None
    lockfile_commit: Optional[str] = None
    resolved_repo: Optional[str] = None
    resolved_commit: Optional[str] = None
    scope: str = "project"
    latency_ms: float = 0.0
    error: Optional[str] = None
    lifecycle_states: Dict[str, bool] = field(default_factory=lambda: {
        "discovered": True,
        "approved": False,
        "installed": False,
        "activated": False,
        "executed": False,
        "acquisition_integrity_verified": False,
        "deliverable_verified": False,
    })

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _parse_installs(label: str) -> int:
    if not label:
        return 0
    s = label.strip().upper()
    mult = 1
    if s.endswith("K"):
        mult = 1_000
        s = s[:-1]
    elif s.endswith("M"):
        mult = 1_000_000
        s = s[:-1]
    try:
        return int(float(s) * mult)
    except ValueError:
        return 0


def _parse_node_version(ver_text: str) -> Optional[Tuple[int, int]]:
    m = re.search(r"v?(\d+)\.(\d+)", ver_text or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def detect_skills_cli_environment(
    inventory: Optional[Any] = None,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    run_fn: Callable[..., Any] = subprocess.run,
) -> SkillsCliEnvironment:
    """Detects Node.js >= 22.20, npm/npx, and whether find-skills is already installed."""
    node_path = which_fn("node")
    npm_path = which_fn("npm")
    npx_path = which_fn("npx")

    node_version = None
    node_compatible = False
    reason = None

    if not node_path or not npx_path:
        reason = "Node.js and npx are required for external Find Skills CLI discovery"
    else:
        try:
            proc = run_fn(
                [node_path, "--version"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            node_version = (proc.stdout or "").strip()
            parsed = _parse_node_version(node_version)
            if parsed and parsed >= MIN_NODE_VERSION:
                node_compatible = True
            else:
                reason = f"Node.js >= {MIN_NODE_VERSION[0]}.{MIN_NODE_VERSION[1]} required (found {node_version or 'unknown'})"
        except Exception as exc:
            reason = f"Failed to probe Node.js version: {exc}"

    find_skills_installed = False
    find_skills_urn = None
    if inventory is not None and hasattr(inventory, "list_all"):
        for rec in inventory.list_all():
            if getattr(rec, "name", "").lower() in ("find-skills", "find_skills"):
                find_skills_installed = True
                find_skills_urn = getattr(rec, "urn", None)
                break

    return SkillsCliEnvironment(
        node_path=node_path,
        node_version=node_version,
        node_compatible=node_compatible,
        npm_path=npm_path,
        npx_path=npx_path,
        find_skills_installed=find_skills_installed,
        find_skills_urn=find_skills_urn,
        reason=reason,
    )


def generate_discovery_queries(requirement_text: str, objective: str = "") -> List[str]:
    """Generates bounded, domain-general discovery queries from an uncovered requirement.

    Strips generic action verbs before constructing queries and prioritizes the
    most specific multi-token domain queries before broader fallbacks so the
    external discovery budget is not spent on generic verbs.
    """
    _generic_action_verbs = {
        "configure", "create", "build", "implement", "setup", "set", "write",
        "add", "make", "use", "fix", "update", "deploy", "run", "install",
        "help", "manage", "enable", "handle", "generate", "develop", "design",
        "check", "verify", "test", "ensure", "support", "author", "module",
        "cluster", "analyze", "analyse", "perform", "recommend", "prioritize",
        "prioritized", "synthesize", "evaluate", "assess", "inspect", "audit",
        "review", "research", "compare", "explain", "summarize", "draft",
        "produce", "balance", "identify", "determine", "resolve", "investigate",
        "provide", "prepare", "conduct", "apply", "integrate", "using", "across",
    }
    cleaned_req = re.sub(r"^\s*/?call-me\b[:\s]*", "", requirement_text or "", flags=re.IGNORECASE)
    cleaned_obj = re.sub(r"^\s*/?call-me\b[:\s]*", "", objective or "", flags=re.IGNORECASE)
    raw_tokens = [
        re.sub(r"\.(?:md|py|ts|tsx|js|json|yaml|yml|html|css|sh)$", "", t.lower())
        for t in re.split(r"[^A-Za-z0-9_+#.-]+", cleaned_req)
        if len(t) >= 2
    ]
    non_stop = [t for t in raw_tokens if t and t not in _STOP_WORDS and t != "call-me"]
    core = [t for t in non_stop if t not in _generic_action_verbs]
    if not core:
        core = non_stop
    if not core:
        obj_tokens = [
            re.sub(r"\.(?:md|py|ts|tsx|js|json|yaml|yml|html|css|sh)$", "", t.lower())
            for t in re.split(r"[^A-Za-z0-9_+#.-]+", cleaned_obj)
            if len(t) >= 3 and t.lower() not in _STOP_WORDS and t.lower() != "call-me"
        ]
        core = [t for t in obj_tokens if t not in _generic_action_verbs] or obj_tokens

    # Reuse existing TECHNICAL_SYNONYMS for multi-strategy semantic query diversity
    from ..inventory.hybrid_retrieval import TECHNICAL_SYNONYMS

    syn_terms: List[str] = []
    core_set = set(core)
    for tok in core:
        lookup = tok.replace("-", "") if tok in ("3-d", "2-d") else tok
        for syn in TECHNICAL_SYNONYMS.get(lookup, [])[:2]:
            syn_l = syn.lower().strip()
            if syn_l and syn_l not in core_set and syn_l not in syn_terms:
                syn_terms.append(syn_l)
            if len(syn_terms) >= 3:
                break
        if len(syn_terms) >= 3:
            break

    queries: List[str] = []
    if len(core) >= 4:
        queries.append(" ".join(core[:4]))
    if len(core) >= 3:
        queries.append(" ".join(core[:3]))
    elif len(core) >= 2:
        queries.append(" ".join(core[:2]))
    # Include middle/late domain terms (e.g. "geospatial clustering" after "urban pedestrian collision")
    # so long requirements don't spend the entire search budget on only the leading phrase.
    if len(core) >= 5:
        queries.append(" ".join(core[3:5]))
    if core:
        queries.append(core[0])
        if len(core) >= 4 and len(core[3]) >= 5:
            queries.append(core[3])
    elif requirement_text.strip():
        queries.append(requirement_text.strip()[:40])
    if syn_terms:
        queries.append(" ".join(syn_terms[:3]))

    # Deduplicate preserving order, max 5 diverse queries per requirement
    seen: Set[str] = set()
    unique: List[str] = []
    for q in queries:
        qn = q.strip()
        if qn and qn not in seen:
            seen.add(qn)
            unique.append(qn)
    return unique[:5]


def parse_skills_find_output(stdout: str) -> List[ExternalSkillCandidate]:
    """Parses `npx skills find <query>` output into structured ExternalSkillCandidate objects."""
    clean = _ANSI_RE.sub("", stdout or "")
    lines = [ln.strip() for ln in clean.splitlines()]
    candidates: List[ExternalSkillCandidate] = []
    seen_specs: Set[str] = set()

    for idx, line in enumerate(lines):
        m = _FIND_ENTRY_RE.match(line)
        if not m:
            continue
        owner = m.group("owner")
        repo = m.group("repo")
        skill = m.group("skill")
        installs_label = m.group("installs") or ""
        spec = f"{owner}/{repo}@{skill}"
        if spec in seen_specs:
            continue
        seen_specs.add(spec)

        url = f"https://skills.sh/{owner}/{repo}/{skill}"
        if idx + 1 < len(lines) and "https://skills.sh/" in lines[idx + 1]:
            u_match = re.search(r"https://skills\.sh/\S+", lines[idx + 1])
            if u_match:
                url = u_match.group(0)

        candidates.append(
            ExternalSkillCandidate(
                owner=owner,
                repo=repo,
                skill=skill,
                installs=_parse_installs(installs_label),
                installs_label=installs_label,
                skills_sh_url=url,
            )
        )
    return candidates


def resolve_upstream_commit(
    candidate: ExternalSkillCandidate,
    run_fn: Callable[..., Any] = subprocess.run,
) -> Tuple[str, str]:
    """Resolves the immutable 40-char Git commit SHA for candidate's upstream repository."""
    for seg in (candidate.owner, candidate.repo, candidate.skill):
        if not seg or ".." in seg or not _SAFE_SEGMENT_RE.match(seg):
            return "", ""
    repo_url = candidate.resolved_repo or f"https://github.com/{candidate.owner}/{candidate.repo}.git"
    if _COMMIT_SHA_RE.match(candidate.resolved_commit or ""):
        return repo_url, candidate.resolved_commit
    try:
        proc = run_fn(
            ["git", "ls-remote", repo_url, "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if getattr(proc, "returncode", 1) == 0 and getattr(proc, "stdout", ""):
            first_tok = proc.stdout.strip().split()[0]
            if _COMMIT_SHA_RE.match(first_tok):
                return repo_url, first_tok
    except Exception:
        pass
    return repo_url, ""


def _default_fetch_skill_md(candidate: ExternalSkillCandidate, timeout: float = 5.0) -> Tuple[str, str]:
    """Fetches upstream SKILL.md from immutable commit URL when pinned, else GitHub raw URLs."""
    ref = candidate.resolved_commit if _COMMIT_SHA_RE.match(candidate.resolved_commit or "") else None
    refs = [ref] if ref else ["main", "master"]
    urls: List[str] = []
    for r in refs:
        urls.append(f"https://raw.githubusercontent.com/{candidate.owner}/{candidate.repo}/{r}/skills/{candidate.skill}/SKILL.md")
        urls.append(f"https://raw.githubusercontent.com/{candidate.owner}/{candidate.repo}/{r}/{candidate.skill}/SKILL.md")
        urls.append(f"https://raw.githubusercontent.com/{candidate.owner}/{candidate.repo}/{r}/.claude/skills/{candidate.skill}/SKILL.md")
        urls.append(f"https://raw.githubusercontent.com/{candidate.owner}/{candidate.repo}/{r}/.agents/skills/{candidate.skill}/SKILL.md")
    req_timeout = max(1.0, min(5.0, float(timeout)))
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "CallMe-LCS/3.2"})
            with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                if resp.status == 200:
                    return resp.read().decode("utf-8", errors="replace"), url
        except Exception:
            continue
    return "", ""


def _normalize_skill_digest(content: str) -> str:
    """Computes a canonical SHA-256 digest over normalized SKILL.md text."""
    return hashlib.sha256((content or "").strip().replace("\r\n", "\n").encode("utf-8")).hexdigest()


def _is_installed_duplicate(
    candidate: ExternalSkillCandidate,
    content: str,
    md_url: str,
    existing_inventory: Optional[Any],
) -> Tuple[bool, str]:
    """
    Determines whether an external candidate is a genuine duplicate of an already-installed
    capability using canonical source provenance or exact content digest — never name alone.
    """
    if existing_inventory is None or not hasattr(existing_inventory, "list_all"):
        return False, ""

    cand_spec = (candidate.package_spec or "").strip().lower()
    cand_repo = (candidate.resolved_repo or f"{candidate.owner}/{candidate.repo}").strip().lower()
    cand_commit = (candidate.resolved_commit or "").strip().lower()
    cand_raw_digest = hashlib.sha256(content.encode("utf-8")).hexdigest() if content else ""
    cand_norm_digest = _normalize_skill_digest(content) if content else ""
    cand_url = (md_url or candidate.skills_sh_url or "").strip().lower()

    for rec in existing_inventory.list_all():
        prov = getattr(rec, "provenance", None)
        rec_raw_content = getattr(rec, "raw_content", "") or ""
        rec_source_path = getattr(prov, "source_path", None) or getattr(rec, "source_path", None)
        rec_source_url = (
            getattr(prov, "source_url", None)
            or getattr(rec, "source_url", None)
            or ""
        ).strip().lower()
        rec_manifest = getattr(rec, "manifest", None) or {}
        if not isinstance(rec_manifest, dict):
            rec_manifest = {}
        rec_spec = str(
            rec_manifest.get("package_spec")
            or getattr(prov, "package_spec", "")
            or ""
        ).strip().lower()
        rec_repo = str(
            rec_manifest.get("resolved_repo")
            or rec_manifest.get("source_repo")
            or getattr(prov, "source_repo", "")
            or ""
        ).strip().lower()
        rec_commit = str(
            rec_manifest.get("resolved_commit")
            or getattr(prov, "resolved_commit", "")
            or ""
        ).strip().lower()
        rec_digest = str(
            getattr(rec, "content_digest", None)
            or getattr(rec, "source_digest", None)
            or getattr(prov, "content_digest", None)
            or ""
        ).strip().lower()

        # 1. Exact canonical source provenance match (spec / repo+skill / source URL)
        if cand_spec and rec_spec and cand_spec == rec_spec:
            if not (cand_commit and rec_commit) or cand_commit == rec_commit:
                return True, f"Skill provenance '{candidate.package_spec}' already installed in inventory"
        if cand_url and rec_source_url and cand_url == rec_source_url:
            return True, f"Skill source URL '{md_url}' already installed in inventory"
        if cand_repo and rec_repo and cand_repo == rec_repo and getattr(rec, "name", "").lower() == candidate.skill.lower():
            if not (cand_commit and rec_commit) or cand_commit == rec_commit:
                return True, f"Skill repository provenance '{cand_repo}@{candidate.skill}' already installed in inventory"

        # 2. Exact content digest match (covers mirrors/aliases/forks with identical instructions)
        if cand_norm_digest:
            if rec_digest and rec_digest in (cand_raw_digest, cand_norm_digest):
                return True, f"Identical SKILL.md content digest ({cand_norm_digest[:12]}) already installed"
            if rec_raw_content:
                rec_raw_d = hashlib.sha256(rec_raw_content.encode("utf-8")).hexdigest()
                rec_norm_d = _normalize_skill_digest(rec_raw_content)
                if cand_norm_digest == rec_norm_d or cand_raw_digest == rec_raw_d:
                    return True, f"Identical SKILL.md content digest ({cand_norm_digest[:12]}) already installed"
            if rec_source_path and os.path.isfile(str(rec_source_path)):
                try:
                    file_text = open(str(rec_source_path), "r", encoding="utf-8", errors="replace").read()
                    if _normalize_skill_digest(file_text) == cand_norm_digest:
                        return True, f"Identical SKILL.md content digest ({cand_norm_digest[:12]}) already installed at '{rec_source_path}'"
                except OSError:
                    pass

    return False, ""


def evaluate_candidate(
    candidate: ExternalSkillCandidate,
    requirement_text: str,
    existing_inventory: Optional[Any] = None,
    trusted_owners: Optional[Set[str]] = None,
    fetch_skill_md_fn: Optional[Callable[[ExternalSkillCandidate], Tuple[str, str]]] = None,
    fetch_timeout: float = 5.0,
) -> ExternalSkillCandidate:
    """
    Evaluates an external skill candidate on semantic relevance, SKILL.md content,
    security risks, source reputation, duplication, and supporting install counts.
    """
    trusted = trusted_owners if trusted_owners is not None else DEFAULT_TRUSTED_OWNERS
    candidate.is_trusted_source = candidate.owner.lower() in {o.lower() for o in trusted}

    # Always fetch and inspect actual SKILL.md before duplicate or relevance decisions.
    fetcher = fetch_skill_md_fn or (lambda c: _default_fetch_skill_md(c, timeout=fetch_timeout))
    content, md_url = fetcher(candidate)
    candidate.skill_md_content = content
    candidate.skill_md_url = md_url

    # Canonical provenance/content duplicate check (never name-only)
    is_dup, dup_reason = _is_installed_duplicate(candidate, content, md_url, existing_inventory)
    if is_dup:
        candidate.is_duplicate = True
        candidate.rejection_reason = dup_reason

    # Security / governance safety scan on SKILL.md
    if content:
        for pat, desc in _UNSAFE_PATTERNS:
            if re.search(pat, content, re.IGNORECASE):
                candidate.is_safe = False
                candidate.safety_issues.append(desc)
        # Detect supporting resources mentioned in SKILL.md
        for res_match in re.findall(r"(?:scripts|references|templates|assets)/[A-Za-z0-9_.-]+", content):
            if res_match not in candidate.supporting_resources:
                candidate.supporting_resources.append(res_match)
    if not candidate.is_safe:
        candidate.rejection_reason = f"Security/governance rejection: {'; '.join(candidate.safety_issues)}"

    # Distinguish unavailable upstream SKILL.md from genuine functional rejection; never qualify unread instructions.
    if not content:
        candidate.relevance_score = 0.0
        if not candidate.rejection_reason:
            candidate.rejection_reason = (
                f"Source SKILL.md unavailable (could not fetch from "
                f"{candidate.owner}/{candidate.repo}@{candidate.skill})"
            )
        return candidate

    # Generalized semantic eligibility gate (before ranking; popularity never rescues ineligible candidates).
    # Extract YAML frontmatter description so external and local skills undergo identical qualification.
    from .semantic_reasoner import SemanticReasoner
    extracted_desc = ""
    if content:
        fm_match = re.match(r"^---\s*\n(.*?)\n---", content, re.DOTALL)
        if fm_match:
            fm_body = fm_match.group(1)
            d_match = re.search(r"^description:\s*(.+)$", fm_body, re.MULTILINE)
            if d_match:
                raw_d = d_match.group(1).strip()
                if raw_d in (">", "|", ">-", "|-"):
                    lines_after = fm_body[d_match.end():].splitlines()
                    folded = []
                    for ln in lines_after:
                        if ln and (ln[0] in (" ", "\t")):
                            folded.append(ln.strip())
                        elif not ln.strip():
                            continue
                        else:
                            break
                    extracted_desc = " ".join(folded).strip()
                else:
                    extracted_desc = raw_d.strip().strip("\"'")
    elig = SemanticReasoner.assess_semantic_eligibility(
        name=candidate.skill,
        description=extracted_desc,
        instructions=content,
        requirement_text=requirement_text,
        objective=requirement_text,
    )
    if not elig.eligible:
        candidate.relevance_score = 0.0
        if not candidate.rejection_reason:
            candidate.rejection_reason = elig.contradiction_reason or f"Ineligible for '{requirement_text}'"
        return candidate

    score = elig.relevance_score
    if candidate.is_trusted_source:
        score += 10.0
    # Popularity is strictly a minor tie-breaker among already-eligible candidates (max +2.0)
    if candidate.installs >= 10_000:
        score += 2.0
    elif candidate.installs >= 1_000:
        score += 1.0
    elif candidate.installs >= 100:
        score += 0.5

    if not candidate.is_safe:
        score = 0.0
    candidate.relevance_score = round(score, 2)

    if candidate.relevance_score < 20.0 and not candidate.rejection_reason:
        candidate.rejection_reason = f"Low semantic relevance ({candidate.relevance_score:.1f} < 20.0) for '{requirement_text}'"

    return candidate


class FindSkillsAcquisitionCoordinator:
    """
    Coordinates external discovery via `vercel-labs/skills`, governance-backed
    acquisition, immediate inventory refresh, hydration, and DAG replanning
    within a single Call Me invocation.
    """

    def __init__(
        self,
        policy: Optional[AcquisitionPolicy] = None,
        trusted_owners: Optional[Set[str]] = None,
        max_iterations: int = 2,
        max_acquisitions: int = 2,
        run_fn: Callable[..., Any] = subprocess.run,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
        fetch_skill_md_fn: Optional[Callable[[ExternalSkillCandidate], Tuple[str, str]]] = None,
        resolve_commit_fn: Optional[Callable[[ExternalSkillCandidate], Tuple[str, str]]] = None,
        require_pinned_commit: bool = True,
        search_timeout: Optional[float] = None,
        discovery_budget_seconds: Optional[float] = None,
        search_retries: int = 1,
        progress_callback: Optional[Callable[[str], None]] = None,
    ):
        self.policy = policy or AcquisitionPolicy.resolve()
        self.trusted_owners = trusted_owners if trusted_owners is not None else set(DEFAULT_TRUSTED_OWNERS)
        self.max_iterations = max_iterations
        self.max_acquisitions = max_acquisitions
        self.run_fn = run_fn
        self.which_fn = which_fn
        self.fetch_skill_md_fn = fetch_skill_md_fn
        self.resolve_commit_fn = resolve_commit_fn
        self.require_pinned_commit = require_pinned_commit
        try:
            env_timeout = float(os.environ.get("LCS_FIND_SKILLS_TIMEOUT", "15"))
        except (TypeError, ValueError):
            env_timeout = 15.0
        try:
            env_budget = float(os.environ.get("LCS_FIND_SKILLS_BUDGET_SECONDS", "45"))
        except (TypeError, ValueError):
            env_budget = 45.0
        self.search_timeout = max(1.0, float(search_timeout if search_timeout is not None else env_timeout))
        self.discovery_budget_seconds = max(1.0, float(discovery_budget_seconds if discovery_budget_seconds is not None else env_budget))
        self.search_retries = max(0, int(search_retries))
        self.progress_callback = progress_callback

    def _run_skills_cli(self, args: List[str], cwd: str, timeout: int = 45) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["DISABLE_TELEMETRY"] = "1"
        env["DO_NOT_TRACK"] = "1"
        npx_bin = self.which_fn("npx") or "npx"
        cmd = [npx_bin, "--yes", PINNED_SKILLS_CLI] + args
        kwargs: Dict[str, Any] = {
            "cwd": cwd,
            "env": env,
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": timeout,
        }
        if self.run_fn is subprocess.run:
            kwargs["stdin"] = subprocess.DEVNULL
        return self.run_fn(cmd, **kwargs)

    def acquire_candidate(
        self,
        candidate: ExternalSkillCandidate,
        workspace_root: str,
        approved: Optional[bool] = None,
        global_install: bool = False,
    ) -> AcquisitionReceipt:
        """Installs a vetted external skill candidate under governance policy."""
        t0 = time.perf_counter()
        cmd = ["npx", "--yes", PINNED_SKILLS_CLI, "add", candidate.package_spec, "-y"]
        if global_install:
            cmd.append("-g")
        scope = "global" if global_install else "project"

        if self.policy == AcquisitionPolicy.OFFLINE:
            return AcquisitionReceipt(
                package_spec=candidate.package_spec,
                skill_name=candidate.skill,
                source_url=candidate.skills_sh_url,
                policy=self.policy.value,
                authorization_decision="OFFLINE_BLOCKED",
                command=cmd,
                scope=scope,
                error="Acquisition blocked by OFFLINE policy",
            )

        if not candidate.is_safe:
            return AcquisitionReceipt(
                package_spec=candidate.package_spec,
                skill_name=candidate.skill,
                source_url=candidate.skills_sh_url,
                policy=self.policy.value,
                authorization_decision="DENIED",
                command=cmd,
                scope=scope,
                error=candidate.rejection_reason or "Candidate failed safety evaluation",
            )

        if approved is False:
            return AcquisitionReceipt(
                package_spec=candidate.package_spec,
                skill_name=candidate.skill,
                source_url=candidate.skills_sh_url,
                policy=self.policy.value,
                authorization_decision="DENIED",
                command=cmd,
                scope=scope,
                error="External skill acquisition denied by approver",
            )

        is_auto_trusted = self.policy == AcquisitionPolicy.TRUSTED_AUTO and candidate.is_trusted_source
        if not approved and not is_auto_trusted:
            return AcquisitionReceipt(
                package_spec=candidate.package_spec,
                skill_name=candidate.skill,
                source_url=candidate.skills_sh_url,
                policy=self.policy.value,
                authorization_decision="APPROVAL_REQUIRED",
                command=cmd,
                scope=scope,
                error=f"Approval required under policy={self.policy.value} for '{candidate.package_spec}'",
            )

        for seg in (candidate.owner, candidate.repo, candidate.skill):
            if not seg or ".." in seg or not _SAFE_SEGMENT_RE.match(seg):
                return AcquisitionReceipt(
                    package_spec=candidate.package_spec,
                    skill_name=candidate.skill,
                    source_url=candidate.skills_sh_url,
                    policy=self.policy.value,
                    authorization_decision="INTEGRITY_MISMATCH",
                    command=cmd,
                    scope=scope,
                    error=f"Unsafe path segment in candidate spec '{candidate.package_spec}'",
                )

        authorized_commit = (candidate.resolved_commit or "").strip().lower()
        resolved_repo, resolved_commit = (
            self.resolve_commit_fn(candidate)
            if self.resolve_commit_fn is not None
            else resolve_upstream_commit(candidate, run_fn=self.run_fn)
        )
        normalized_resolved_commit = (resolved_commit or "").strip().lower()
        if (
            authorized_commit
            and _COMMIT_SHA_RE.match(authorized_commit)
            and normalized_resolved_commit
            and normalized_resolved_commit != authorized_commit
        ):
            return AcquisitionReceipt(
                package_spec=candidate.package_spec,
                skill_name=candidate.skill,
                source_url=candidate.skills_sh_url,
                policy=self.policy.value,
                authorization_decision="INTEGRITY_MISMATCH",
                command=cmd,
                resolved_repo=resolved_repo or candidate.resolved_repo or None,
                resolved_commit=normalized_resolved_commit or None,
                scope=scope,
                error=(
                    f"Upstream commit moved since authorization "
                    f"({authorized_commit[:12]} != {normalized_resolved_commit[:12]}); refusing unverified install"
                ),
            )
        if resolved_repo:
            candidate.resolved_repo = resolved_repo
        if normalized_resolved_commit:
            candidate.resolved_commit = normalized_resolved_commit
        expected_commit = authorized_commit if _COMMIT_SHA_RE.match(authorized_commit) else (candidate.resolved_commit or "").strip().lower()

        if self.require_pinned_commit and not _COMMIT_SHA_RE.match(candidate.resolved_commit or ""):
            return AcquisitionReceipt(
                package_spec=candidate.package_spec,
                skill_name=candidate.skill,
                source_url=candidate.skills_sh_url,
                policy=self.policy.value,
                authorization_decision="INTEGRITY_MISMATCH",
                command=cmd,
                resolved_repo=candidate.resolved_repo or None,
                resolved_commit=candidate.resolved_commit or None,
                scope=scope,
                error="Upstream commit could not be pinned to an immutable 40-char SHA before installation",
            )

        try:
            abs_ws = os.path.realpath(workspace_root)
            raw_skill_dir = os.path.join(abs_ws, ".agents", "skills", candidate.skill)
            preexisting_skill_dir = os.path.exists(raw_skill_dir) or os.path.islink(raw_skill_dir)
            if preexisting_skill_dir and not os.path.islink(raw_skill_dir):
                existing_md = os.path.join(raw_skill_dir, "SKILL.md")
                if os.path.isfile(existing_md) and candidate.skill_md_content:
                    try:
                        existing_text = open(existing_md, "r", encoding="utf-8", errors="replace").read()
                    except OSError:
                        existing_text = ""
                    if existing_text and _normalize_skill_digest(existing_text) != _normalize_skill_digest(candidate.skill_md_content):
                        return AcquisitionReceipt(
                            package_spec=candidate.package_spec,
                            skill_name=candidate.skill,
                            source_url=candidate.skills_sh_url,
                            policy=self.policy.value,
                            authorization_decision="COLLISION",
                            command=cmd,
                            resolved_repo=candidate.resolved_repo or None,
                            resolved_commit=candidate.resolved_commit or None,
                            scope=scope,
                            error=(
                                f"Same-name directory '.agents/skills/{candidate.skill}' already exists with "
                                f"different content digest; refusing overwrite to prevent collision"
                            ),
                        )
            lock_path = os.path.join(abs_ws, "skills-lock.json")
            preexisting_lockfile = os.path.exists(lock_path)

            def _cleanup_partial() -> None:
                if not preexisting_skill_dir:
                    if os.path.islink(raw_skill_dir):
                        try:
                            os.unlink(raw_skill_dir)
                        except OSError:
                            pass
                    elif os.path.exists(raw_skill_dir):
                        shutil.rmtree(raw_skill_dir, ignore_errors=True)
                if not preexisting_lockfile and os.path.exists(lock_path):
                    try:
                        os.unlink(lock_path)
                    except OSError:
                        pass

            cli_args = ["add", candidate.package_spec, "-y"]
            if global_install:
                cli_args.append("-g")
            proc = self._run_skills_cli(cli_args, cwd=workspace_root, timeout=120)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            if proc.returncode != 0:
                _cleanup_partial()
                return AcquisitionReceipt(
                    package_spec=candidate.package_spec,
                    skill_name=candidate.skill,
                    source_url=candidate.skills_sh_url,
                    policy=self.policy.value,
                    authorization_decision="FAILED",
                    command=cmd,
                    exit_code=proc.returncode,
                    resolved_repo=candidate.resolved_repo or None,
                    resolved_commit=candidate.resolved_commit or None,
                    scope=scope,
                    latency_ms=elapsed,
                    error=(proc.stderr or proc.stdout or f"Exit code {proc.returncode}")[:400],
                )

            # Locate installed SKILL.md inside workspace (.agents/skills/<skill>/SKILL.md)
            skill_dir = os.path.realpath(raw_skill_dir)
            if os.path.commonpath([abs_ws, skill_dir]) != abs_ws or os.path.islink(raw_skill_dir):
                _cleanup_partial()
                return AcquisitionReceipt(
                    package_spec=candidate.package_spec,
                    skill_name=candidate.skill,
                    source_url=candidate.skills_sh_url,
                    policy=self.policy.value,
                    authorization_decision="INTEGRITY_MISMATCH",
                    command=cmd,
                    exit_code=proc.returncode,
                    resolved_repo=candidate.resolved_repo or None,
                    resolved_commit=candidate.resolved_commit or None,
                    scope=scope,
                    latency_ms=elapsed,
                    error="Path confinement or unsafe symlink violation on installed skill directory",
                )

            skill_md_path = os.path.join(skill_dir, "SKILL.md")
            digest = None
            if os.path.isfile(skill_md_path):
                installed_bytes = open(skill_md_path, "rb").read()
                digest = hashlib.sha256(installed_bytes).hexdigest()

                # Verify evaluated vs installed content digest
                if candidate.skill_md_content:
                    eval_digest = hashlib.sha256(candidate.skill_md_content.encode("utf-8")).hexdigest()
                    if digest != eval_digest:
                        _cleanup_partial()
                        return AcquisitionReceipt(
                            package_spec=candidate.package_spec,
                            skill_name=candidate.skill,
                            source_url=candidate.skills_sh_url,
                            policy=self.policy.value,
                            authorization_decision="INTEGRITY_MISMATCH",
                            command=cmd,
                            exit_code=proc.returncode,
                            content_digest=digest,
                            resolved_repo=candidate.resolved_repo or None,
                            resolved_commit=candidate.resolved_commit or None,
                            scope=scope,
                            latency_ms=elapsed,
                            error=f"Evaluated vs installed SKILL.md digest mismatch ({eval_digest[:12]} != {digest[:12]})",
                        )

                # Verify all files, directory symlinks, file symlinks, sizes, and executable content before activation
                total_bytes = 0
                for root_d, dirnames, fnames in os.walk(skill_dir, followlinks=False):
                    for dn in dirnames:
                        dpath = os.path.join(root_d, dn)
                        if os.path.islink(dpath):
                            _cleanup_partial()
                            return AcquisitionReceipt(
                                package_spec=candidate.package_spec,
                                skill_name=candidate.skill,
                                source_url=candidate.skills_sh_url,
                                policy=self.policy.value,
                                authorization_decision="INTEGRITY_MISMATCH",
                                command=cmd,
                                exit_code=proc.returncode,
                                resolved_repo=candidate.resolved_repo or None,
                                resolved_commit=candidate.resolved_commit or None,
                                scope=scope,
                                latency_ms=elapsed,
                                error=f"Unsafe directory symlink detected at '{dn}'",
                            )
                    for fn in fnames:
                        fpath = os.path.join(root_d, fn)
                        if os.path.islink(fpath):
                            _cleanup_partial()
                            return AcquisitionReceipt(
                                package_spec=candidate.package_spec,
                                skill_name=candidate.skill,
                                source_url=candidate.skills_sh_url,
                                policy=self.policy.value,
                                authorization_decision="INTEGRITY_MISMATCH",
                                command=cmd,
                                exit_code=proc.returncode,
                                resolved_repo=candidate.resolved_repo or None,
                                resolved_commit=candidate.resolved_commit or None,
                                scope=scope,
                                latency_ms=elapsed,
                                error=f"Unsafe symlink detected at '{fn}'",
                            )
                        fsize = os.path.getsize(fpath)
                        total_bytes += fsize
                        if fsize > MAX_SKILL_FILE_BYTES or total_bytes > MAX_SKILL_TOTAL_BYTES:
                            _cleanup_partial()
                            return AcquisitionReceipt(
                                package_spec=candidate.package_spec,
                                skill_name=candidate.skill,
                                source_url=candidate.skills_sh_url,
                                policy=self.policy.value,
                                authorization_decision="DENIED",
                                command=cmd,
                                exit_code=proc.returncode,
                                resolved_repo=candidate.resolved_repo or None,
                                resolved_commit=candidate.resolved_commit or None,
                                scope=scope,
                                latency_ms=elapsed,
                                error=f"Oversized file or skill bundle rejected at '{fn}' ({fsize} bytes)",
                            )
                        is_exec_bit = bool(os.stat(fpath).st_mode & 0o111)
                        if fn.lower().endswith(_EXECUTABLE_EXTENSIONS) or is_exec_bit:
                            ftext = open(fpath, "r", encoding="utf-8", errors="replace").read()
                            for pat, desc in _UNSAFE_PATTERNS:
                                if re.search(pat, ftext, re.IGNORECASE):
                                    _cleanup_partial()
                                    return AcquisitionReceipt(
                                        package_spec=candidate.package_spec,
                                        skill_name=candidate.skill,
                                        source_url=candidate.skills_sh_url,
                                        policy=self.policy.value,
                                        authorization_decision="DENIED",
                                        command=cmd,
                                        exit_code=proc.returncode,
                                        resolved_repo=candidate.resolved_repo or None,
                                        resolved_commit=candidate.resolved_commit or None,
                                        scope=scope,
                                        latency_ms=elapsed,
                                        error=f"Quarantined unsafe installed file '{fn}': {desc}",
                                    )

            # Read/verify and persist immutable resolved repository + commit in skills-lock.json
            lock_commit = candidate.resolved_commit or None
            lock_data: Dict[str, Any] = {"version": 1, "skills": {}}
            if os.path.isfile(lock_path):
                try:
                    loaded = json.loads(open(lock_path, "r", encoding="utf-8").read())
                    if isinstance(loaded, dict):
                        lock_data = loaded
                        lock_data.setdefault("skills", {})
                except Exception:
                    pass
            existing_entry = (lock_data.get("skills") or {}).get(candidate.skill) or {}
            existing_commit = (existing_entry.get("commit") or "").strip().lower()
            if existing_commit and expected_commit and existing_commit != expected_commit:
                _cleanup_partial()
                return AcquisitionReceipt(
                    package_spec=candidate.package_spec,
                    skill_name=candidate.skill,
                    source_url=candidate.skills_sh_url,
                    policy=self.policy.value,
                    authorization_decision="INTEGRITY_MISMATCH",
                    command=cmd,
                    exit_code=proc.returncode,
                    resolved_repo=candidate.resolved_repo or None,
                    resolved_commit=expected_commit or None,
                    scope=scope,
                    latency_ms=elapsed,
                    error=f"Lockfile commit mismatch ({existing_commit[:12]} != {expected_commit[:12]})",
                )
            lock_data["skills"][candidate.skill] = {
                **existing_entry,
                "package_spec": candidate.package_spec,
                "repository": candidate.resolved_repo or f"https://github.com/{candidate.owner}/{candidate.repo}.git",
                "commit": lock_commit,
                "content_digest": digest,
            }
            with open(lock_path, "w", encoding="utf-8") as lf:
                json.dump(lock_data, lf, indent=2, sort_keys=True)

            return AcquisitionReceipt(
                package_spec=candidate.package_spec,
                skill_name=candidate.skill,
                source_url=candidate.skills_sh_url,
                policy=self.policy.value,
                authorization_decision="AUTHORIZED",
                command=cmd,
                exit_code=proc.returncode,
                installed_path=skill_dir if os.path.isdir(skill_dir) else None,
                content_digest=digest,
                lockfile_commit=lock_commit,
                resolved_repo=candidate.resolved_repo or f"https://github.com/{candidate.owner}/{candidate.repo}.git",
                resolved_commit=lock_commit,
                scope=scope,
                latency_ms=elapsed,
                lifecycle_states={
                    "discovered": True,
                    "approved": True,
                    "installed": True,
                    "activated": False,
                    "executed": False,
                    "acquisition_integrity_verified": True,
                    "deliverable_verified": False,
                },
            )
        except Exception as exc:
            return AcquisitionReceipt(
                package_spec=candidate.package_spec,
                skill_name=candidate.skill,
                source_url=candidate.skills_sh_url,
                policy=self.policy.value,
                authorization_decision="FAILED",
                command=cmd,
                scope=scope,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                error=str(exc),
            )

    def resolve_gaps(
        self,
        objective: str,
        gaps: List[Any],
        inventory: Any,
        workspace_root: str,
        approval_callback: Optional[Callable[[ExternalSkillCandidate], bool]] = None,
    ) -> Dict[str, Any]:
        """
        Detects CLI readiness, searches Find Skills for uncovered gaps, evaluates
        candidates, acquires authorized skills, and returns structured evidence.
        """
        t_start = time.perf_counter()
        initial_count = inventory.total_count if hasattr(inventory, "total_count") else 0

        report: Dict[str, Any] = {
            "policy": self.policy.value,
            "environment": None,
            "initial_capability_count": initial_count,
            "final_capability_count": initial_count,
            "queries_executed": [],
            "candidates_evaluated": [],
            "rejected_candidates": [],
            "receipts": [],
            "acquired_skills": [],
            "bootstrap_receipt": None,
            "status": "NO_ACTION",
            "discovery_timed_out": False,
            "recovery_action": None,
            "latency_ms": 0.0,
        }

        if self.policy == AcquisitionPolicy.OFFLINE:
            report["status"] = "OFFLINE_BLOCKED"
            report["latency_ms"] = round((time.perf_counter() - t_start) * 1000.0, 2)
            return report

        env_info = detect_skills_cli_environment(inventory, which_fn=self.which_fn, run_fn=self.run_fn)
        report["environment"] = env_info.to_dict()

        if not gaps:
            report["latency_ms"] = round((time.perf_counter() - t_start) * 1000.0, 2)
            return report

        if not env_info.can_run_cli:
            report["status"] = "CLI_UNAVAILABLE"
            report["error"] = env_info.reason
            report["latency_ms"] = round((time.perf_counter() - t_start) * 1000.0, 2)
            return report

        # Optionally bootstrap find-skills itself if absent and authorized
        if not env_info.find_skills_installed:
            boot_cand = ExternalSkillCandidate(
                owner="vercel-labs",
                repo="skills",
                skill="find-skills",
                skills_sh_url="https://skills.sh/vercel-labs/skills/find-skills",
                is_trusted_source=True,
                is_safe=True,
            )
            boot_approved = True if self.policy == AcquisitionPolicy.TRUSTED_AUTO else (
                approval_callback(boot_cand) if approval_callback else None
            )
            if boot_approved:
                boot_rec = self.acquire_candidate(boot_cand, workspace_root, approved=True)
                report["bootstrap_receipt"] = boot_rec.to_dict()

        seen_queries: Set[str] = set()
        acquired_specs: Set[str] = set()
        iterations = 0

        for gap in gaps:
            if iterations >= self.max_iterations or len(report["acquired_skills"]) >= self.max_acquisitions:
                break
            req_text = getattr(gap, "requirement_text", None) or getattr(gap, "discovery_query", "") or str(gap)
            queries = generate_discovery_queries(req_text, objective)
            found_for_gap = False

            pending_queries: List[str] = []
            for q in queries:
                if q in seen_queries or (iterations + len(pending_queries)) >= self.max_iterations:
                    continue
                seen_queries.add(q)
                pending_queries.append(q)
            if not pending_queries:
                continue

            if (time.perf_counter() - t_start) >= self.discovery_budget_seconds:
                report["discovery_timed_out"] = True
                report["recovery_action"] = "External discovery budget exhausted; local inventory preserved and unresolved gaps remain blocked."
                break

            def _run_one_query(q_text: str) -> Tuple[str, Any, Optional[Exception], bool]:
                last_e: Optional[Exception] = None
                timed_out = False
                for attempt in range(self.search_retries + 1):
                    rem = self.discovery_budget_seconds - (time.perf_counter() - t_start)
                    if rem <= 0.1:
                        return q_text, None, None, True
                    call_to = min(self.search_timeout, rem)
                    try:
                        p = self._run_skills_cli(["find", q_text], cwd=workspace_root, timeout=call_to)
                        return q_text, p, None, False
                    except subprocess.TimeoutExpired as exc:
                        last_e = exc
                        timed_out = True
                        if attempt >= self.search_retries:
                            return q_text, None, last_e, True
                    except KeyboardInterrupt:
                        raise
                    except Exception as exc:
                        return q_text, None, exc, False
                return q_text, None, last_e, timed_out

            iterations += len(pending_queries)
            report["queries_executed"].extend(pending_queries)
            if self.progress_callback is not None:
                self.progress_callback(
                    f"Searching external Find Skills concurrently ({len(pending_queries)} queries): {', '.join(pending_queries)}"
                )

            query_results: List[Tuple[str, Any, Optional[Exception], bool]] = []
            if len(pending_queries) > 1:
                from concurrent.futures import ThreadPoolExecutor
                try:
                    with ThreadPoolExecutor(max_workers=min(3, len(pending_queries))) as ex:
                        query_results = list(ex.map(_run_one_query, pending_queries))
                except KeyboardInterrupt:
                    report["status"] = "CANCELLED"
                    report["recovery_action"] = "External discovery cancelled; local inventory preserved and unresolved gaps remain blocked."
                    report["latency_ms"] = round((time.perf_counter() - t_start) * 1000.0, 2)
                    return report
            else:
                try:
                    query_results = [_run_one_query(pending_queries[0])]
                except KeyboardInterrupt:
                    report["status"] = "CANCELLED"
                    report["recovery_action"] = "External discovery cancelled; local inventory preserved and unresolved gaps remain blocked."
                    report["latency_ms"] = round((time.perf_counter() - t_start) * 1000.0, 2)
                    return report

            # Deterministically merge and deduplicate candidates across parallel queries
            merged_raw_cands: List[ExternalSkillCandidate] = []
            seen_raw_specs: Set[str] = set()
            for q_text, proc, last_exc, timed_out in query_results:
                if timed_out:
                    report["discovery_timed_out"] = True
                    report["recovery_action"] = "External discovery timed out; local inventory preserved and unresolved gaps remain blocked."
                if last_exc is not None or proc is None:
                    if last_exc is not None:
                        report["rejected_candidates"].append({"query": q_text, "reason": f"Search failed: {last_exc}"})
                    continue
                if proc.returncode != 0:
                    report["rejected_candidates"].append({"query": q_text, "reason": f"npx skills find exited {proc.returncode}"})
                    continue
                for c in parse_skills_find_output(proc.stdout):
                    if c.package_spec not in seen_raw_specs:
                        seen_raw_specs.add(c.package_spec)
                        merged_raw_cands.append(c)

            evaluated: List[ExternalSkillCandidate] = []
            for c in merged_raw_cands[:8]:
                rem_eval = self.discovery_budget_seconds - (time.perf_counter() - t_start)
                if rem_eval <= 0.1:
                    report["discovery_timed_out"] = True
                    report["recovery_action"] = "External discovery budget exhausted; local inventory preserved and unresolved gaps remain blocked."
                    break
                ev = evaluate_candidate(
                    c,
                    req_text,
                    existing_inventory=inventory,
                    trusted_owners=self.trusted_owners,
                    fetch_skill_md_fn=self.fetch_skill_md_fn,
                    fetch_timeout=min(5.0, rem_eval),
                )
                report["candidates_evaluated"].append(ev.to_dict())
                if ev.is_safe and not ev.is_duplicate and ev.relevance_score >= 20.0:
                    evaluated.append(ev)
                else:
                    report["rejected_candidates"].append({
                        "package_spec": ev.package_spec,
                        "reason": ev.rejection_reason or "Below relevance/safety threshold",
                    })

            if self.policy == AcquisitionPolicy.TRUSTED_AUTO and approval_callback is None:
                evaluated.sort(key=lambda x: (x.is_trusted_source, x.relevance_score), reverse=True)
            else:
                evaluated.sort(key=lambda x: x.relevance_score, reverse=True)
            if evaluated:
                for best in evaluated[:3]:
                    if best.package_spec in acquired_specs:
                        continue

                    user_approved = approval_callback(best) if approval_callback else None
                    receipt = self.acquire_candidate(best, workspace_root, approved=user_approved)
                    report["receipts"].append(receipt.to_dict())

                    if receipt.authorization_decision == "AUTHORIZED":
                        acquired_specs.add(best.package_spec)
                        report["acquired_skills"].append(best.skill)
                        found_for_gap = True
                        break
                    elif receipt.authorization_decision in ("APPROVAL_REQUIRED", "DENIED", "OFFLINE_BLOCKED"):
                        report["status"] = receipt.authorization_decision
                        found_for_gap = True
                        break

            if not found_for_gap and report["status"] == "NO_ACTION":
                report["status"] = "NO_SUITABLE_CANDIDATE"

        if report["acquired_skills"]:
            report["status"] = "ACQUIRED"
        report["latency_ms"] = round((time.perf_counter() - t_start) * 1000.0, 2)
        return report
