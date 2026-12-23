"""Optional Formal Verification Adapter (Rattle / AnTT Research Boundary).

Integrates formal specifications, invariants, and proof-evidence records with
Call Me's existing verification architecture without replacing or weakening
ordinary functional, orchestration, synchronization, security, or review checks.

Status:
- Experimental, **disabled by default** (opt in via LCS_ENABLE_FORMAL_VERIFICATION=1).
- Targets upstream https://github.com/anthropics/rattle at pinned commit
  3237c1496bb7566637d2bacf51c67d8c984d4e56 (Apache-2.0, unaudited research preview).
- Execution requires an isolated, explicitly authorized x86_64 Linux environment
  with the Rattle/AnTT toolchain installed. On unsupported platforms (e.g. macOS
  arm64, Windows) or when disabled/absent, this adapter reports NOT_APPLICABLE
  or UNSUPPORTED gracefully and never fabricates proofs.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple


UPSTREAM_RATTLE_REPO = "https://github.com/anthropics/rattle"
UPSTREAM_RATTLE_COMMIT = "3237c1496bb7566637d2bacf51c67d8c984d4e56"
UPSTREAM_LICENSE = "Apache-2.0"

DEFAULT_ASSUMPTIONS: List[str] = [
    "Upstream Rattle is an unaudited research preview (not production-qualified).",
    "Proofs end at a model of x86-64 and Linux; kernel/hardware match is tested, not proved.",
    "No guarantees apply to programs built without proofs or with forged/shared caches.",
    "Do not execute or verify untrusted external skill code with this toolchain.",
    "Formal model evidence complements, and never replaces, production Python verification.",
]

DEFAULT_LIMITATIONS: List[str] = [
    "Requires an isolated x86-64 Linux host with Rattle/AnTT toolchain installed.",
    "Unsupported on macOS (arm64/x86_64) and Windows; reports UNSUPPORTED gracefully.",
    "A verified specification or model is not a formal proof of the CPython runtime.",
]


class FormalVerificationStatus(str, Enum):
    PROVED = "PROVED"
    PROOF_FAILED = "PROOF_FAILED"
    INCOMPLETE = "INCOMPLETE"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass(frozen=True)
class FormalSpecification:
    """Declarative mathematical specification for a deterministic CALL ME target."""

    target_id: str
    title: str
    description: str
    preconditions: List[str]
    postconditions: List[str]
    invariants: List[str]
    source_module: str
    spec_text: str

    def digest(self) -> str:
        payload = "\n".join(
            [
                self.target_id,
                self.source_module,
                "|".join(self.preconditions),
                "|".join(self.postconditions),
                "|".join(self.invariants),
                self.spec_text,
            ]
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


@dataclass
class FormalVerificationEvidence:
    """Machine-readable receipt record attachable to existing verification receipts."""

    target_id: str
    status: FormalVerificationStatus
    spec_digest: str
    source_digest: str
    toolchain_repo: str = UPSTREAM_RATTLE_REPO
    toolchain_revision: str = UPSTREAM_RATTLE_COMMIT
    toolchain_license: str = UPSTREAM_LICENSE
    platform: str = field(default_factory=lambda: f"{platform.system()} {platform.machine()}")
    enabled: bool = False
    bypasses_production_verification: bool = False
    assumptions: List[str] = field(default_factory=lambda: list(DEFAULT_ASSUMPTIONS))
    limitations: List[str] = field(default_factory=lambda: list(DEFAULT_LIMITATIONS))
    differential_checked: int = 0
    differential_passed: int = 0
    counterexample: Optional[Dict[str, Any]] = None
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        out["status"] = self.status.value
        return out


# Canonical initial tractable target: Call Me Fulfillment Gate Evaluation.
# Mathematical model (separate from CPython runtime proof):
#   fulfilled(d, f, o, s, r, a) <=> d ∧ f ∧ o ∧ s ∧ r ∧ a
# No single failed or missing obligation may yield fulfilled = True.
FULFILLMENT_GATE_SPEC = FormalSpecification(
    target_id="call-me.fulfillment-gate.v1",
    title="Call Me Fulfillment Gate Evaluation",
    description=(
        "Deterministic boolean conjunction invariant ensuring objective fulfillment "
        "is True if and only if deliverable, functional, orchestration, synchronization, "
        "independent review, and accuracy gates all hold."
    ),
    preconditions=[
        "All six gate inputs are well-typed booleans: (d, f, o, s, r, a) in Bool^6.",
    ],
    postconditions=[
        "fulfilled(d, f, o, s, r, a) == (d and f and o and s and r and a).",
        "If any single gate input is False, fulfilled MUST evaluate to False.",
    ],
    invariants=[
        "Monotonicity: flipping any gate from True to False never changes fulfilled from False to True.",
        "Zero bypass: no subset of five True gates can compensate for one False gate.",
        "Production correspondence (entry_point.py:863-871): production additionally conjuncts "
        "(not substitute_detected) and (not skipped_test_detected), while enforcing independent review "
        "upstream via res.is_verified.",
    ],
    source_module="lcs/interface/entry_point.py",
    spec_text=(
        "def fulfilled(d: bool, f: bool, o: bool, s: bool, r: bool, a: bool) -> bool:\n"
        "    return bool(d and f and o and s and r and a)\n"
    ),
)


def evaluate_fulfillment_gate_model(
    deliverable_verified: bool,
    functional_verified: bool,
    orchestration_verified: bool,
    sync_verified: bool,
    review_approved: bool,
    accuracy_verified: bool,
) -> bool:
    """Reference mathematical specification for the fulfillment gate invariant."""
    return bool(
        deliverable_verified
        and functional_verified
        and orchestration_verified
        and sync_verified
        and review_approved
        and accuracy_verified
    )


def differential_check_fulfillment_gate(
    candidate_fn: Callable[[bool, bool, bool, bool, bool, bool], bool],
) -> Tuple[int, int, Optional[Dict[str, Any]]]:
    """Exhaustively checks candidate_fn across all 2^6 = 64 boolean input combinations."""
    checked = 0
    passed = 0
    counterexample: Optional[Dict[str, Any]] = None
    for mask in range(64):
        args = tuple(bool((mask >> i) & 1) for i in range(6))
        expected = evaluate_fulfillment_gate_model(*args)
        actual = bool(candidate_fn(*args))
        checked += 1
        if actual == expected:
            passed += 1
        elif counterexample is None:
            counterexample = {
                "inputs": {
                    "deliverable_verified": args[0],
                    "functional_verified": args[1],
                    "orchestration_verified": args[2],
                    "sync_verified": args[3],
                    "review_approved": args[4],
                    "accuracy_verified": args[5],
                },
                "expected": expected,
                "actual": actual,
            }
    return checked, passed, counterexample


def is_formal_verification_enabled(env: Optional[Dict[str, str]] = None) -> bool:
    """Disabled by default; requires explicit opt-in via LCS_ENABLE_FORMAL_VERIFICATION=1."""
    source = os.environ if env is None else env
    return str(source.get("LCS_ENABLE_FORMAL_VERIFICATION", "")).strip() == "1"


def detect_rattle_platform_support(
    system_name: Optional[str] = None,
    machine_arch: Optional[str] = None,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
) -> Tuple[bool, str]:
    """Reports whether the isolated x86-64 Linux Rattle/AnTT toolchain is available."""
    sys_n = (system_name if system_name is not None else platform.system()).lower()
    mach = (machine_arch if machine_arch is not None else platform.machine()).lower()
    if sys_n != "linux" or mach not in ("x86_64", "amd64"):
        return (
            False,
            f"Unsupported host platform '{sys_n} {mach}'; Rattle/AnTT research toolchain requires isolated x86-64 Linux.",
        )
    rattle_bin = which_fn("rattle")
    antt_bin = which_fn("antt")
    if not rattle_bin or not antt_bin:
        return (
            False,
            "Rattle/AnTT toolchain binaries ('rattle', 'antt') are not installed on this x86-64 Linux host.",
        )
    return True, f"Toolchain detected: rattle={rattle_bin}, antt={antt_bin}"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class FormalVerificationAdapter:
    """Safe, optional boundary for Rattle/AnTT formal verification evidence."""

    def __init__(
        self,
        spec: FormalSpecification = FULFILLMENT_GATE_SPEC,
        source_digest: Optional[str] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
        system_name: Optional[str] = None,
        machine_arch: Optional[str] = None,
    ) -> None:
        self.spec = spec
        self.source_digest = source_digest or _sha256_text(spec.spec_text)
        self.which_fn = which_fn
        self.system_name = system_name
        self.machine_arch = machine_arch

    def verify(
        self,
        candidate_fn: Optional[Callable[[bool, bool, bool, bool, bool, bool], bool]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> FormalVerificationEvidence:
        """Evaluates the optional formal verification boundary without fabricating proofs."""
        if not is_formal_verification_enabled(env):
            return FormalVerificationEvidence(
                target_id=self.spec.target_id,
                status=FormalVerificationStatus.NOT_APPLICABLE,
                spec_digest=self.spec.digest(),
                source_digest=self.source_digest,
                enabled=False,
                reason="Optional formal verification is disabled by default (set LCS_ENABLE_FORMAL_VERIFICATION=1 to opt in).",
            )

        checked = 0
        passed = 0
        counterexample: Optional[Dict[str, Any]] = None
        if candidate_fn is not None:
            checked, passed, counterexample = differential_check_fulfillment_gate(candidate_fn)
            if counterexample is not None:
                return FormalVerificationEvidence(
                    target_id=self.spec.target_id,
                    status=FormalVerificationStatus.PROOF_FAILED,
                    spec_digest=self.spec.digest(),
                    source_digest=self.source_digest,
                    enabled=True,
                    differential_checked=checked,
                    differential_passed=passed,
                    counterexample=counterexample,
                    reason="Candidate implementation violated the fulfillment gate mathematical specification.",
                )

        supported, detail = detect_rattle_platform_support(
            system_name=self.system_name,
            machine_arch=self.machine_arch,
            which_fn=self.which_fn,
        )
        if not supported:
            return FormalVerificationEvidence(
                target_id=self.spec.target_id,
                status=FormalVerificationStatus.UNSUPPORTED,
                spec_digest=self.spec.digest(),
                source_digest=self.source_digest,
                enabled=True,
                differential_checked=checked,
                differential_passed=passed,
                reason=detail,
            )

        # Even when binaries exist on x86-64 Linux, proof execution is not fabricated here;
        # real proof-checking invocation must run inside an isolated authorized sandbox.
        return FormalVerificationEvidence(
            target_id=self.spec.target_id,
            status=FormalVerificationStatus.INCOMPLETE,
            spec_digest=self.spec.digest(),
            source_digest=self.source_digest,
            enabled=True,
            differential_checked=checked,
            differential_passed=passed,
            reason=f"{detail} | Sandboxed AnTT proof-checking runner not invoked; no proof claimed.",
        )
